"""FastAPI gateway exposing PII scanning, PBKDF2-checked JWT auth, masked SQL execution, and audit logs."""

from __future__ import annotations

from contextlib import asynccontextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Dict, List, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, status
from pydantic import BaseModel, Field

from config.settings import settings
from src.api.auth import (
    UserAccount,
    build_demo_credential_store,
    create_access_token,
    get_current_user,
    list_demo_users_sorted,
    load_demo_users,
    require_admin,
    verify_password,
)
from src.audit.logger import AuditEntry, AuditLogger
from src.db.checksum import compute_database_snapshot
from src.db.connector import DatabaseConnector
from src.engine import MaskingEngine, MaskingEngineError
from src.policy.registry import PolicyEngine
from src.scanner.detector import PIIScanner, ScanReport


class LoginRequest(BaseModel):
    username: str = Field(..., description="Username from users.csv")
    password: str = Field(..., min_length=1, description="User credential")


class QueryRequest(BaseModel):
    sql: str = Field(..., description="Read-only SQL SELECT query")
    backend: str = Field(default=settings.default_backend, description="sqlite | postgres | mysql")


class ScanRequest(BaseModel):
    backend: str = Field(default=settings.default_backend)


class TagOverrideRequest(BaseModel):
    table: str
    column: str
    tag: str


class AppState:
    """In-memory runtime container holding connectors, scanner, policy engine, and audit logger."""

    def __init__(self) -> None:
        self.connectors: Dict[str, DatabaseConnector] = {}
        self.scanner = PIIScanner()
        self.policy_engine = PolicyEngine()
        self.audit_logger = AuditLogger()
        self.credential_hashes = build_demo_credential_store()
        self.last_scan_report: Optional[ScanReport] = None

    def get_connector(self, backend: str) -> DatabaseConnector:
        key = DatabaseConnector._normalize_backend(backend)
        if key not in self.connectors:
            self.connectors[key] = DatabaseConnector(backend=key)
        return self.connectors[key]

    def run_scan(self, backend: str = "sqlite") -> ScanReport:
        connector = self.get_connector(backend)
        report = self.scanner.scan_database(connector)
        self.policy_engine.load_scan_tags(report.to_tag_map())
        self.last_scan_report = report
        return report


def create_app() -> FastAPI:
    """Create and configure the FastAPI gateway application."""
    state = AppState()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            state.run_scan(settings.default_backend)
        except Exception:
            pass
        yield
        for conn in state.connectors.values():
            conn.close()

    app = FastAPI(
        title="Smart Data Masking System (BFSI-01)",
        version="1.0.0",
        description="Dynamic AST-based SQL PII masking proxy for Saffron Bank Ltd.",
        lifespan=lifespan,
    )
    app.state.masking_state = state

    @app.get("/health")
    def health(backend: str = Query(default=settings.default_backend)) -> Dict[str, Any]:
        connector = state.get_connector(backend)
        connector.ping()
        schema = connector.get_schema()
        return {
            "status": "ok",
            "backend": connector.backend,
            "tables": len(schema),
            "roles": state.policy_engine.list_roles(),
            "scanned_columns": len(state.last_scan_report.findings) if state.last_scan_report else 0,
            "auth_mode": "pbkdf2_demo_credentials",
        }

    @app.get("/auth/users")
    def auth_users(_admin: UserAccount = Depends(require_admin)) -> List[Dict[str, str]]:
        return [asdict(u) for u in list_demo_users_sorted()]

    @app.post("/auth/login")
    def auth_login(payload: LoginRequest) -> Dict[str, Any]:
        users = load_demo_users()
        user = users.get(payload.username)
        stored_hash = state.credential_hashes.get(payload.username)
        if not user or not stored_hash or not verify_password(payload.password, stored_hash):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password.",
            )
        token = create_access_token(user)
        return {
            "access_token": token,
            "token_type": "bearer",
            "user": asdict(user),
        }

    @app.get("/auth/me")
    def auth_me(user: UserAccount = Depends(get_current_user)) -> Dict[str, str]:
        """Return the identity and role from the currently valid signed token."""
        return asdict(user)

    @app.post("/scan")
    def run_scan(
        payload: ScanRequest,
        _user: UserAccount = Depends(get_current_user),
    ) -> Dict[str, Any]:
        report = state.run_scan(payload.backend)
        return report.to_dict()

    @app.get("/policies")
    def get_policies(_user: UserAccount = Depends(get_current_user)) -> Dict[str, Any]:
        return {
            "default_action": state.policy_engine.default_action,
            "roles": state.policy_engine.roles,
            "manual_overrides": state.policy_engine.manual_overrides,
            "tag_map": state.policy_engine.tag_map,
        }

    @app.put("/policies/override")
    def set_policy_override(
        payload: TagOverrideRequest,
        _admin: UserAccount = Depends(require_admin),
    ) -> Dict[str, Any]:
        state.policy_engine.set_tag_override(payload.table, payload.column, payload.tag)
        return {
            "status": "updated",
            "table": payload.table,
            "column": payload.column,
            "tag": payload.tag,
        }

    @app.delete("/policies/override")
    def delete_policy_override(
        table: str,
        column: str,
        _admin: UserAccount = Depends(require_admin),
    ) -> Dict[str, Any]:
        removed = state.policy_engine.clear_tag_override(table, column)
        return {"removed": removed, "table": table, "column": column}

    @app.post("/query")
    def execute_masked_query(
        payload: QueryRequest,
        user: UserAccount = Depends(get_current_user),
    ) -> Dict[str, Any]:
        try:
            connector = state.get_connector(payload.backend)
            connector.ping()
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"Database backend '{payload.backend}' is unreachable: {exc}",
            ) from exc

        if not state.policy_engine.tag_map:
            state.run_scan(connector.backend)

        engine = MaskingEngine(connector=connector, policy_engine=state.policy_engine)
        now_iso = datetime.now(timezone.utc).isoformat()

        try:
            result = engine.execute_query(sql=payload.sql, role=user.role)
        except MaskingEngineError as exc:
            state.audit_logger.log_event(
                AuditEntry(
                    ts_utc=now_iso,
                    username=user.username,
                    role=user.role,
                    backend=connector.backend,
                    status="BLOCKED",
                    error_code=exc.code,
                    error_message=str(exc),
                    original_sql=payload.sql,
                    tags_triggered=[],
                )
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"code": exc.code, "message": str(exc)},
            ) from exc

        tags_triggered = sorted({d.tag for d in result.decisions})
        state.audit_logger.log_event(
            AuditEntry(
                ts_utc=now_iso,
                username=user.username,
                role=user.role,
                backend=result.backend,
                status="ALLOWED",
                original_sql=result.original_sql,
                rewritten_sql=result.rewritten_sql,
                tags_triggered=tags_triggered,
                row_count=result.row_count,
                latency_ms=result.total_ms,
            )
        )

        return {
            "role": result.role,
            "backend": result.backend,
            "original_sql": result.original_sql,
            "rewritten_sql": result.rewritten_sql,
            "columns": result.columns,
            "rows": result.rows,
            "row_count": result.row_count,
            "decisions": [asdict(d) for d in result.decisions],
            "metrics": {
                "rewrite_ms": result.rewrite_ms,
                "db_ms": result.db_ms,
                "total_ms": result.total_ms,
            },
        }

    @app.get("/audit")
    def get_audit_logs(
        limit: int = Query(default=100, ge=1, le=500),
        event_status: Optional[str] = Query(default=None, alias="status"),
        role: Optional[str] = Query(default=None),
        _user: UserAccount = Depends(get_current_user),
    ) -> Dict[str, Any]:
        return {
            "summary": state.audit_logger.get_summary(),
            "events": state.audit_logger.get_recent_events(
                limit=limit,
                status=event_status,
                role=role,
            ),
        }

    @app.get("/integrity")
    def check_integrity(
        backend: str = Query(default=settings.default_backend),
        _user: UserAccount = Depends(get_current_user),
    ) -> Dict[str, Any]:
        connector = state.get_connector(backend)
        snapshot = compute_database_snapshot(connector)
        return snapshot.to_dict()

    return app


app = create_app()
