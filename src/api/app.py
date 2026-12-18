"""FastAPI gateway exposing encrypted hierarchical JWT auth, masked SQL proxy, ML/privacy jobs, and guardrailed AI Bot."""

from __future__ import annotations

import os
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Deque, Dict, List, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from config.settings import settings
from src.ai import AIGuardrailError, BFSIReadOnlyAIBot, LLMConfigurationError
from src.analytics.ticket_service import TicketAnalyticsService
from src.api.auth import (
    create_access_token,
    create_refresh_token,
    decode_token_claims,
    get_current_user,
    require_admin,
)
from src.api.tickets_router import router as tickets_router
from src.api.user_store import UserAccount, UserStore
from src.audit.logger import AuditEntry, AuditLogger
from src.db.checksum import compute_database_snapshot
from src.db.connections_registry import CompanyConnectionRegistry
from src.db.connector import DatabaseConnector
from src.engine import MaskingEngine, MaskingEngineError
from src.nlp.analyzer import analyze_table_sentiment
from src.policy.registry import PolicyEngine
from src.privacy.jobs import EquivalenceJobRunner
from src.privacy.risk_metrics import evaluate_privacy_risk
from src.scanner.detector import PIIScanner, ScanReport


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64, description="Authenticated employee username")
    password: str = Field(..., min_length=1, max_length=256, description="User credential")
    purpose: str = Field(default="", max_length=256, description="Optional session purpose / justification")


class RefreshRequest(BaseModel):
    refresh_token: str = Field(..., min_length=10, max_length=4096)


class CreateUserRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    display_name: str = Field(..., min_length=2, max_length=120)
    email: str = Field(default="", max_length=254)
    password: str = Field(..., min_length=8, max_length=256)
    role: str = Field(default="Support", min_length=2, max_length=40)
    department: str = Field(default="Customer Operations", max_length=120)
    manager_username: Optional[str] = Field(default=None, max_length=64)
    clearance_level: int = Field(default=1, ge=1, le=5)
    purpose_scope: str = Field(default="Standard BFSI Operations", max_length=256)


class UpdateUserRequest(BaseModel):
    display_name: Optional[str] = None
    email: Optional[str] = None
    role: Optional[str] = None
    department: Optional[str] = None
    manager_username: Optional[str] = "__UNCHANGED__"
    clearance_level: Optional[int] = Field(default=None, ge=1, le=5)
    purpose_scope: Optional[str] = None
    is_active: Optional[bool] = None
    new_password: Optional[str] = Field(default=None, min_length=8)


class RolePolicyUpsertRequest(BaseModel):
    role_name: str = Field(..., min_length=2, max_length=40)
    description: str = Field(default="")
    allow_filter_on_masked: bool = Field(default=False)
    allow_unknown_columns: bool = Field(default=False)
    policies: Dict[str, str]


class QueryRequest(BaseModel):
    sql: str = Field(..., min_length=1, max_length=20000, description="Read-only SQL SELECT query")
    backend: str = Field(default=settings.default_backend, description="sqlite | postgres | mysql")
    purpose: str = Field(default="", max_length=256, description="Business justification (Why)")
    connection_id: Optional[str] = Field(default=None, max_length=64, description="Optional registered company DB ID")


class ScanRequest(BaseModel):
    backend: str = Field(default=settings.default_backend)
    connection_id: Optional[str] = Field(default=None, max_length=64)


class TagOverrideRequest(BaseModel):
    table: str = Field(..., min_length=1, max_length=128)
    column: str = Field(..., min_length=1, max_length=128)
    tag: str = Field(..., min_length=1, max_length=64)


class ConnectionCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    backend: str = Field(..., description="sqlite | postgres | mysql")
    dsn: str = Field(..., min_length=5, description="SQLAlchemy connection URL")
    allow_private: Optional[bool] = Field(
        default=None,
        description="Explicitly allow RFC1918/localhost URLs (cloud metadata remains blocked)",
    )


class ProbeConnectionRequest(BaseModel):
    backend: str = Field(..., description="sqlite | postgres | mysql")
    dsn: str = Field(..., min_length=5, description="SQLAlchemy connection URL")
    allow_private: bool = Field(default=False)
    execute_ping: bool = Field(default=True)


class EquivalenceJobRequest(BaseModel):
    table_name: str = Field(...)
    quasi_identifiers: List[str] = Field(default_factory=list)
    sensitive_column: Optional[str] = Field(default=None)
    target_k: int = Field(default=5, ge=2, le=100)
    generalize_map: Dict[str, str] = Field(default_factory=dict)
    backend: str = Field(default=settings.default_backend)
    connection_id: Optional[str] = Field(default=None)
    sample_limit: int = Field(default=2000, ge=50, le=10000)


class AIChatRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=2000)
    backend: str = Field(default=settings.default_backend)
    connection_id: Optional[str] = Field(default=None)
    context_sql: Optional[str] = Field(default=None)
    context_rows: Optional[List[Dict[str, Any]]] = Field(default=None)
    provider: Optional[str] = Field(default=None)
    mode: str = Field(default="auto")


class SentimentAnalysisRequest(BaseModel):
    backend: str = Field(default=settings.default_backend)
    table_name: str = Field(default="support_tickets")
    text_column: str = Field(default="ticket_text")
    limit: int = Field(default=25, ge=1, le=200)


class LoginRateLimiter:
    """Sliding-window failed-login throttle keyed by (client_ip, username)."""

    def __init__(self, max_failures: int = 10, window_seconds: float = 60.0) -> None:
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self._failures: Dict[str, Deque[float]] = defaultdict(deque)

    def _prune(self, key: str, now: float) -> Deque[float]:
        bucket = self._failures[key]
        cutoff = now - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        return bucket

    def is_blocked(self, client_ip: str, username: str) -> bool:
        key = f"{client_ip}:{username.strip().lower()}"
        return len(self._prune(key, time.monotonic())) >= self.max_failures

    def record_failure(self, client_ip: str, username: str) -> None:
        key = f"{client_ip}:{username.strip().lower()}"
        now = time.monotonic()
        bucket = self._prune(key, now)
        bucket.append(now)

    def reset(self, client_ip: str, username: str) -> None:
        self._failures.pop(f"{client_ip}:{username.strip().lower()}", None)


def _allowed_cors_origins() -> List[str]:
    raw = os.getenv(
        "CORS_ALLOW_ORIGINS",
        "http://127.0.0.1:8501,http://localhost:8501",
    )
    origins = [origin.strip() for origin in raw.split(",") if origin.strip() and origin.strip() != "*"]
    return origins or ["http://127.0.0.1:8501"]


class AppState:
    """Runtime container holding encrypted auth/DB registries, scanner, policy engine, audit logger, and job runner."""

    def __init__(self) -> None:
        self.connectors: Dict[str, DatabaseConnector] = {}
        self.scanner = PIIScanner()
        self.policy_engine = PolicyEngine()
        self.audit_logger = AuditLogger()
        self.user_store = UserStore()
        self.connections_registry = CompanyConnectionRegistry()
        self.job_runner = EquivalenceJobRunner()
        self.ticket_analytics = TicketAnalyticsService()
        self.login_limiter = LoginRateLimiter()
        self.last_scan_report: Optional[ScanReport] = None

    def get_connector(
        self,
        backend: str,
        connection_id: Optional[str] = None,
    ) -> DatabaseConnector:
        if connection_id:
            return self.connections_registry.build_connector(connection_id)
        key = DatabaseConnector._normalize_backend(backend)
        if key not in self.connectors:
            self.connectors[key] = DatabaseConnector(backend=key)
        return self.connectors[key]

    def run_scan(
        self,
        backend: str = "sqlite",
        connection_id: Optional[str] = None,
    ) -> ScanReport:
        connector = self.get_connector(backend, connection_id=connection_id)
        try:
            report = self.scanner.scan_database(connector)
            self.policy_engine.load_scan_tags(report.to_tag_map())
            self.last_scan_report = report
            return report
        finally:
            if connection_id:
                connector.close()


def _log_user_event(
    state: AppState,
    *,
    user: Optional[UserAccount],
    username_fallback: str,
    backend: str,
    status_val: str,
    summary_text: str,
    event_category: str,
    purpose: str = "",
    error_code: Optional[str] = None,
    error_message: Optional[str] = None,
    tags: Optional[List[str]] = None,
    row_count: int = 0,
    latency_ms: float = 0.0,
    rewritten_sql: Optional[str] = None,
    risk_score: float = 0.0,
    client_ip: str = "",
) -> None:
    state.audit_logger.log_event(
        AuditEntry(
            ts_utc=datetime.now(timezone.utc).isoformat(),
            username=user.username if user else username_fallback,
            role=user.role if user else "ANONYMOUS",
            backend=backend,
            status=status_val,
            original_sql=summary_text,
            rewritten_sql=rewritten_sql,
            error_code=error_code,
            error_message=error_message,
            tags_triggered=tags or [],
            row_count=row_count,
            latency_ms=latency_ms,
            department=user.department if user else "",
            manager_username=(user.manager_username or "") if user else "",
            purpose=purpose or (user.purpose_scope if user else ""),
            event_category=event_category,
            risk_score=risk_score,
            client_ip=client_ip,
        )
    )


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
        version="2.0.0",
        description="Sub-50ms AST SQL Masking Proxy, Hierarchical Auth, Privacy ML & Guardrailed AI Bot.",
        lifespan=lifespan,
    )
    app.state.masking_state = state

    app.add_middleware(
        CORSMiddleware,
        allow_origins=_allowed_cors_origins(),
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next: Any) -> Any:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
        )
        if request.url.path not in {"/docs", "/redoc", "/openapi.json"}:
            response.headers.setdefault(
                "Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"
            )
        if request.url.path.startswith(("/auth", "/admin", "/query", "/audit", "/analytics")):
            response.headers.setdefault("Cache-Control", "no-store")
            response.headers.setdefault("Pragma", "no-cache")
        return response

    @app.get("/health")
    def health(backend: str = Query(default=settings.default_backend)) -> Dict[str, Any]:
        try:
            connector = state.get_connector(backend)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        connector.ping()
        schema = connector.get_schema()
        return {
            "status": "ok",
            "backend": connector.backend,
            "tables": len(schema),
            "roles": state.policy_engine.list_roles(),
            "scanned_columns": len(state.last_scan_report.findings) if state.last_scan_report else 0,
            "auth_mode": "jwt_hierarchical_pbkdf2",
            "registered_connections": len(state.connections_registry.list_connections()),
        }

    @app.get("/health/detailed")
    def health_detailed(
        backend: str = Query(default=settings.default_backend),
        user: UserAccount = Depends(get_current_user),
    ) -> Dict[str, Any]:
        if user.role not in {"Admin", "Analyst"}:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin or Analyst role required for detailed system health checks.",
            )
        t0 = time.perf_counter()
        db_ok = False
        db_tables = 0
        db_err = ""
        active_backend = backend
        try:
            connector = state.get_connector(backend)
            connector.ping()
            db_tables = len(connector.get_schema())
            db_ok = True
            active_backend = connector.backend
        except Exception as exc:
            db_err = str(exc)[:180]
        db_ping_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        chain_ok, chain_len = state.audit_logger.verify_hash_chain()
        conns = state.connections_registry.list_connections()
        connected_conns = sum(1 for c in conns if c.last_status == "CONNECTED_RO")
        error_conns = sum(1 for c in conns if c.last_status.startswith("ERROR"))

        ticket_eval_status = "ready"
        ticket_acc = None
        try:
            ev = state.ticket_service.get_model_evaluation(include_confusion_matrix=False)
            ticket_acc = round(float(ev.get("accuracy", 0.0)), 4)
        except Exception:
            ticket_eval_status = "model_missing"

        overall_ok = db_ok and chain_ok
        return {
            "status": "HEALTHY" if overall_ok else "DEGRADED",
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "database": {
                "ok": db_ok,
                "backend": active_backend,
                "tables": db_tables,
                "ping_ms": db_ping_ms,
                "error": db_err,
            },
            "audit_integrity": {
                "ok": chain_ok,
                "chain_length": chain_len,
            },
            "ticket_ml": {
                "status": ticket_eval_status,
                "accuracy": ticket_acc,
            },
            "company_connections": {
                "total": len(conns),
                "connected": connected_conns,
                "errors": error_conns,
            },
            "scale_guardrails": {
                "max_rows_cap": 1000,
                "postgres_statement_timeout_ms": 8000,
                "equivalence_sample_limit": 2000,
                "ssrf_metadata_blocked": True,
            },
        }

    @app.post("/auth/login")
    def auth_login(payload: LoginRequest, request: Request) -> Dict[str, Any]:
        client_ip = request.client.host if request.client else ""
        if state.login_limiter.is_blocked(client_ip, payload.username):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed login attempts. Please try again later.",
            )
        user = state.user_store.authenticate(payload.username, payload.password)
        if not user:
            state.login_limiter.record_failure(client_ip, payload.username)
            _log_user_event(
                state,
                user=None,
                username_fallback=payload.username,
                backend="auth",
                status_val="BLOCKED",
                summary_text=f"LOGIN_FAILED user={payload.username}",
                event_category="AUTH",
                purpose=payload.purpose or "Authentication attempt",
                error_code="AUTH_FAILED",
                error_message="Invalid username, password, or inactive account.",
                risk_score=65.0,
                client_ip=client_ip,
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username, password, or inactive account.",
            )
        state.login_limiter.reset(client_ip, payload.username)
        access_token = create_access_token(user)
        refresh_token = create_refresh_token(user)
        _log_user_event(
            state,
            user=user,
            username_fallback=user.username,
            backend="auth",
            status_val="ALLOWED",
            summary_text=f"LOGIN_SUCCESS role={user.role}",
            event_category="AUTH",
            purpose=payload.purpose or user.purpose_scope,
            client_ip=client_ip,
        )
        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "bearer",
            "user": asdict(user),
        }

    @app.post("/auth/refresh")
    def auth_refresh(payload: RefreshRequest) -> Dict[str, Any]:
        user, claims = decode_token_claims(
            payload.refresh_token,
            expected_type="refresh",
            user_store=state.user_store,
        )
        return {
            "access_token": create_access_token(user),
            "token_type": "bearer",
            "refreshed_from_jti": claims.get("jti", ""),
            "user": asdict(user),
        }

    @app.post("/auth/logout")
    def auth_logout(
        request: Request,
        user: UserAccount = Depends(get_current_user),
    ) -> Dict[str, Any]:
        claims = getattr(request.state, "jwt_claims", {})
        jti = str(claims.get("jti", ""))
        if jti:
            state.user_store.revoke_token(jti, user.username, reason="user_logout")
        _log_user_event(
            state,
            user=user,
            username_fallback=user.username,
            backend="auth",
            status_val="ALLOWED",
            summary_text=f"LOGOUT user={user.username}",
            event_category="AUTH",
            purpose="Session sign out",
        )
        return {"status": "signed_out"}

    @app.get("/auth/me")
    def auth_me(user: UserAccount = Depends(get_current_user)) -> Dict[str, Any]:
        return asdict(user)

    @app.get("/auth/users")
    def auth_users(_admin: UserAccount = Depends(require_admin)) -> List[Dict[str, Any]]:
        return [asdict(u) for u in state.user_store.list_users()]

    @app.get("/admin/hierarchy")
    def admin_hierarchy(_admin: UserAccount = Depends(require_admin)) -> Dict[str, Any]:
        return {"tree": state.user_store.get_hierarchy_tree()}

    @app.post("/admin/users", status_code=status.HTTP_201_CREATED)
    def admin_create_user(
        payload: CreateUserRequest,
        admin: UserAccount = Depends(require_admin),
    ) -> Dict[str, Any]:
        if payload.role not in state.policy_engine.list_roles():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown RBAC role '{payload.role}'.",
            )
        try:
            created = state.user_store.create_user(
                username=payload.username,
                display_name=payload.display_name,
                email=payload.email,
                password=payload.password,
                role=payload.role,
                department=payload.department,
                manager_username=payload.manager_username,
                clearance_level=payload.clearance_level,
                purpose_scope=payload.purpose_scope,
                created_by=admin.username,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        _log_user_event(
            state,
            user=admin,
            username_fallback=admin.username,
            backend="auth",
            status_val="ALLOWED",
            summary_text=f"CREATE_USER target={created.username} role={created.role} mgr={created.manager_username}",
            event_category="USER_ADMIN",
            purpose="Admin provisioned employee access",
        )
        return {"user": asdict(created)}

    @app.patch("/admin/users/{username}")
    def admin_update_user(
        username: str,
        payload: UpdateUserRequest,
        admin: UserAccount = Depends(require_admin),
    ) -> Dict[str, Any]:
        if payload.role is not None and payload.role not in state.policy_engine.list_roles():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown RBAC role '{payload.role}'.",
            )
        try:
            updated = state.user_store.update_user(
                username,
                display_name=payload.display_name,
                email=payload.email,
                role=payload.role,
                department=payload.department,
                manager_username=payload.manager_username,
                clearance_level=payload.clearance_level,
                purpose_scope=payload.purpose_scope,
                is_active=payload.is_active,
                new_password=payload.new_password,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        _log_user_event(
            state,
            user=admin,
            username_fallback=admin.username,
            backend="auth",
            status_val="ALLOWED",
            summary_text=f"UPDATE_USER target={updated.username} role={updated.role} active={updated.is_active}",
            event_category="USER_ADMIN",
            purpose="Admin updated employee hierarchy/access",
        )
        return {"user": asdict(updated)}

    @app.post("/scan")
    def run_scan(
        payload: ScanRequest,
        _user: UserAccount = Depends(get_current_user),
    ) -> Dict[str, Any]:
        try:
            report = state.run_scan(payload.backend, connection_id=payload.connection_id)
        except Exception as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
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
        admin: UserAccount = Depends(require_admin),
    ) -> Dict[str, Any]:
        state.policy_engine.set_tag_override(payload.table, payload.column, payload.tag)
        _log_user_event(
            state,
            user=admin,
            username_fallback=admin.username,
            backend="policy",
            status_val="ALLOWED",
            summary_text=f"TAG_OVERRIDE {payload.table}.{payload.column} -> {payload.tag}",
            event_category="POLICY_CHANGE",
            purpose="Admin tag classification override",
        )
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

    @app.put("/admin/policies/role")
    def upsert_role_policy(
        payload: RolePolicyUpsertRequest,
        admin: UserAccount = Depends(require_admin),
    ) -> Dict[str, Any]:
        try:
            cfg = state.policy_engine.upsert_role_policy(
                payload.role_name,
                description=payload.description,
                policies=payload.policies,
                allow_filter_on_masked=payload.allow_filter_on_masked,
                allow_unknown_columns=payload.allow_unknown_columns,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        _log_user_event(
            state,
            user=admin,
            username_fallback=admin.username,
            backend="policy",
            status_val="ALLOWED",
            summary_text=f"UPSERT_ROLE_POLICY role={payload.role_name}",
            event_category="POLICY_CHANGE",
            purpose="Admin updated RBAC masking policy",
        )
        return {"role": payload.role_name, "config": cfg}

    @app.post("/query")
    def execute_masked_query(
        payload: QueryRequest,
        request: Request,
        user: UserAccount = Depends(get_current_user),
    ) -> Dict[str, Any]:
        client_ip = request.client.host if request.client else ""
        connector: Optional[DatabaseConnector] = None
        try:
            connector = state.get_connector(payload.backend, connection_id=payload.connection_id)
            connector.ping()
        except Exception as exc:
            if payload.connection_id and connector is not None:
                connector.close()
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"Database backend '{payload.backend}' is unreachable: {exc}",
            ) from exc

        try:
            if payload.connection_id:
                report = state.scanner.scan_database(connector)
                temp_policy = PolicyEngine()
                temp_policy.load_scan_tags(report.to_tag_map())
                engine = MaskingEngine(connector=connector, policy_engine=temp_policy)
            else:
                if not state.policy_engine.tag_map:
                    state.run_scan(connector.backend)
                engine = MaskingEngine(connector=connector, policy_engine=state.policy_engine)

            try:
                result = engine.execute_query(sql=payload.sql, role=user.role)
            except MaskingEngineError as exc:
                _log_user_event(
                    state,
                    user=user,
                    username_fallback=user.username,
                    backend=payload.connection_id or connector.backend,
                    status_val="BLOCKED",
                    summary_text=payload.sql,
                    event_category="SQL_QUERY",
                    purpose=payload.purpose,
                    error_code=exc.code,
                    error_message=str(exc),
                    risk_score=75.0,
                    client_ip=client_ip,
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail={"code": exc.code, "message": str(exc)},
                ) from exc

            tags_triggered = sorted({d.tag for d in result.decisions})
            _log_user_event(
                state,
                user=user,
                username_fallback=user.username,
                backend=payload.connection_id or result.backend,
                status_val="ALLOWED",
                summary_text=result.original_sql,
                rewritten_sql=result.rewritten_sql,
                event_category="SQL_QUERY",
                purpose=payload.purpose,
                tags=tags_triggered,
                row_count=result.row_count,
                latency_ms=result.total_ms,
                risk_score=10.0 if any(t != "PUBLIC_NON_PII" for t in tags_triggered) else 0.0,
                client_ip=client_ip,
            )

            return {
                "role": result.role,
                "backend": result.backend,
                "original_sql": result.original_sql,
                "rewritten_sql": result.rewritten_sql,
                "columns": result.columns,
                "rows": result.rows,
                "row_count": result.row_count,
                "truncated": result.truncated,
                "applied_limit": result.applied_limit,
                "decisions": [asdict(d) for d in result.decisions],
                "metrics": {
                    "validate_ms": result.validate_ms,
                    "guard_ms": result.guard_ms,
                    "rewrite_ms": result.rewrite_ms,
                    "db_ms": result.db_ms,
                    "total_ms": result.total_ms,
                },
            }
        finally:
            if payload.connection_id and connector is not None:
                connector.close()

    @app.get("/audit")
    def get_audit_logs(
        limit: int = Query(default=100, ge=1, le=500),
        event_status: Optional[str] = Query(default=None, alias="status"),
        role: Optional[str] = Query(default=None),
        username: Optional[str] = Query(default=None),
        event_category: Optional[str] = Query(default=None),
        search: Optional[str] = Query(default=None),
        user: UserAccount = Depends(get_current_user),
    ) -> Dict[str, Any]:
        # Non-Admins can view only their own audit events; Admin sees full org trail.
        effective_username = username if user.role == "Admin" else user.username
        effective_role = role if user.role == "Admin" else user.role
        return {
            "summary": state.audit_logger.get_summary(),
            "events": state.audit_logger.get_recent_events(
                limit=limit,
                status=event_status,
                role=effective_role,
                username=effective_username,
                event_category=event_category,
                search_text=search,
            ),
        }

    @app.get("/audit/stats")
    def get_admin_stats(_admin: UserAccount = Depends(require_admin)) -> Dict[str, Any]:
        stats = state.audit_logger.get_admin_statistics()
        stats["active_users"] = sum(1 for u in state.user_store.list_users() if u.is_active)
        stats["total_users"] = len(state.user_store.list_users())
        stats["registered_connections"] = len(state.connections_registry.list_connections())
        stats["equivalence_jobs"] = len(state.job_runner.list_jobs(limit=200))
        return stats

    @app.get("/integrity")
    def check_integrity(
        backend: str = Query(default=settings.default_backend),
        _user: UserAccount = Depends(get_current_user),
    ) -> Dict[str, Any]:
        try:
            connector = state.get_connector(backend)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        snapshot = compute_database_snapshot(connector)
        return snapshot.to_dict()

    @app.get("/admin/connections")
    def list_company_connections(_admin: UserAccount = Depends(require_admin)) -> Dict[str, Any]:
        return {"connections": [c.to_dict() for c in state.connections_registry.list_connections()]}

    @app.post("/admin/connections", status_code=status.HTTP_201_CREATED)
    def register_company_connection(
        payload: ConnectionCreateRequest,
        admin: UserAccount = Depends(require_admin),
    ) -> Dict[str, Any]:
        try:
            conn = state.connections_registry.register_connection(
                name=payload.name,
                backend=payload.backend,
                dsn=payload.dsn,
                created_by=admin.username,
                allow_private=payload.allow_private,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        return {"connection": conn.to_dict()}

    @app.post("/admin/connections/probe")
    def probe_company_connection_url(
        payload: ProbeConnectionRequest,
        _admin: UserAccount = Depends(require_admin),
    ) -> Dict[str, Any]:
        try:
            return state.connections_registry.probe_url_security(
                backend=payload.backend,
                dsn=payload.dsn,
                allow_private=payload.allow_private,
                execute_ping=payload.execute_ping,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    @app.post("/admin/connections/{conn_id}/test")
    def test_company_connection(
        conn_id: str,
        _admin: UserAccount = Depends(require_admin),
    ) -> Dict[str, Any]:
        try:
            conn = state.connections_registry.test_connection(conn_id)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        return {"connection": conn.to_dict()}

    @app.delete("/admin/connections/{conn_id}")
    def delete_company_connection(
        conn_id: str,
        _admin: UserAccount = Depends(require_admin),
    ) -> Dict[str, Any]:
        deleted = state.connections_registry.delete_connection(conn_id)
        if not deleted:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connection not found.")
        return {"deleted": True, "conn_id": conn_id}

    @app.post("/jobs/equivalence")
    def run_equivalence_job(
        payload: EquivalenceJobRequest,
        user: UserAccount = Depends(get_current_user),
    ) -> Dict[str, Any]:
        if user.role not in ("Admin", "Analyst"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin or Analyst role required to run equivalence jobs.",
            )
        connector: Optional[DatabaseConnector] = None
        try:
            connector = state.get_connector(payload.backend, connection_id=payload.connection_id)
            target_name = payload.connection_id or connector.backend
            record = state.job_runner.run_job(
                connector,
                target_name=target_name,
                table_name=payload.table_name,
                quasi_identifiers=payload.quasi_identifiers,
                sensitive_column=payload.sensitive_column,
                target_k=payload.target_k,
                generalize_map=payload.generalize_map,
                created_by=user.username,
                sample_limit=payload.sample_limit,
            )
        except Exception as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        finally:
            if payload.connection_id and connector is not None:
                connector.close()

        _log_user_event(
            state,
            user=user,
            username_fallback=user.username,
            backend=payload.connection_id or payload.backend,
            status_val="ALLOWED",
            summary_text=f"EQUIVALENCE_JOB table={record.table_name} k={record.min_k}/{record.target_k} grade={record.privacy_grade}",
            event_category="EQUIVALENCE_JOB",
            purpose="Privacy risk & equivalence partitioning evaluation",
            latency_ms=record.duration_ms,
            risk_score=record.prosecutor_risk_pct,
        )
        return record.to_dict()

    @app.get("/jobs/equivalence")
    def list_equivalence_jobs(
        limit: int = Query(default=25, ge=1, le=200),
        user: UserAccount = Depends(get_current_user),
    ) -> Dict[str, Any]:
        if user.role not in ("Admin", "Analyst"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin or Analyst role required to view equivalence jobs.",
            )
        return {"jobs": [j.to_dict() for j in state.job_runner.list_jobs(limit=limit)]}

    @app.post("/nlp/sentiment")
    def run_nlp_sentiment(
        payload: SentimentAnalysisRequest,
        user: UserAccount = Depends(get_current_user),
    ) -> Dict[str, Any]:
        try:
            connector = state.get_connector(payload.backend)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        if not state.policy_engine.tag_map:
            state.run_scan(connector.backend)
        engine = MaskingEngine(connector=connector, policy_engine=state.policy_engine)
        schema = connector.get_schema()
        exact_table = next((t for t in schema if t.lower() == payload.table_name.lower()), None)
        if not exact_table:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Table not found.")
        exact_text_col = next(
            (c.name for c in schema[exact_table].columns if c.name.lower() == payload.text_column.lower()),
            None,
        )
        if not exact_text_col:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Column '{payload.text_column}' does not exist on table '{exact_table}'.",
            )
        cols = [c.name for c in schema[exact_table].columns[:6]]
        if exact_text_col not in cols:
            cols.append(exact_text_col)
        sql = f"SELECT {', '.join(cols)} FROM {exact_table} LIMIT {payload.limit}"
        try:
            res = engine.execute_query(sql=sql, role=user.role)
        except MaskingEngineError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
        return analyze_table_sentiment(res.rows, text_column=exact_text_col)

    @app.post("/ai/chat")
    def ai_chat(
        payload: AIChatRequest,
        user: UserAccount = Depends(get_current_user),
    ) -> Dict[str, Any]:
        connector: Optional[DatabaseConnector] = None
        try:
            connector = state.get_connector(payload.backend, connection_id=payload.connection_id)
            if not state.policy_engine.tag_map:
                state.run_scan(connector.backend)
            bot = BFSIReadOnlyAIBot(
                connector=connector,
                policy_engine=state.policy_engine,
                provider_override=payload.provider,
            )
            response = bot.answer_and_summarize(
                payload.prompt,
                role=user.role,
                context_rows=payload.context_rows,
                context_sql=payload.context_sql,
            )
            _log_user_event(
                state,
                user=user,
                username_fallback=user.username,
                backend=payload.connection_id or connector.backend,
                status_val="ALLOWED",
                summary_text=f"AI_CHAT intent={response.intent} prompt={payload.prompt[:120]}",
                rewritten_sql=response.rewritten_sql,
                event_category="AI_BOT",
                purpose="AI Summarizer & Automator query",
                row_count=response.row_count,
                latency_ms=response.latency_ms,
            )
            return response.to_dict()
        except AIGuardrailError as exc:
            _log_user_event(
                state,
                user=user,
                username_fallback=user.username,
                backend=payload.backend,
                status_val="AI_BLOCKED",
                summary_text=payload.prompt,
                event_category="AI_BOT",
                purpose="Blocked AI guardrail violation",
                error_code=exc.code,
                error_message=str(exc),
                risk_score=90.0,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"code": exc.code, "message": str(exc)},
            ) from exc
        except LLMConfigurationError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={"code": "LLM_NOT_CONFIGURED", "message": str(exc)},
            ) from exc
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Internal server error while processing AI request.",
            )
        finally:
            if payload.connection_id and connector is not None:
                connector.close()

    @app.post("/ai/assist")
    def ai_assist(
        payload: AIChatRequest,
        user: UserAccount = Depends(get_current_user),
    ) -> Dict[str, Any]:
        connector: Optional[DatabaseConnector] = None
        try:
            connector = state.get_connector(payload.backend, connection_id=payload.connection_id)
            if not state.policy_engine.tag_map:
                state.run_scan(connector.backend)
            bot = BFSIReadOnlyAIBot(
                connector=connector,
                policy_engine=state.policy_engine,
                provider_override=payload.provider,
            )
            tel = state.audit_logger.get_admin_statistics() if user.role == "Admin" else None
            response = bot.assist_workspace(
                payload.prompt,
                role=user.role,
                mode=payload.mode,
                context_rows=payload.context_rows,
                context_sql=payload.context_sql,
                telemetry=tel,
            )
            _log_user_event(
                state,
                user=user,
                username_fallback=user.username,
                backend=payload.connection_id or connector.backend,
                status_val="ALLOWED",
                summary_text=f"AI_ASSIST mode={response.agent_mode} prompt={payload.prompt[:120]}",
                rewritten_sql=response.rewritten_sql,
                event_category="AI_BOT",
                purpose="AI Agent Guider/Cleaner/SQL assist",
                row_count=response.row_count,
                latency_ms=response.latency_ms,
            )
            return response.to_dict()
        except AIGuardrailError as exc:
            _log_user_event(
                state,
                user=user,
                username_fallback=user.username,
                backend=payload.backend,
                status_val="AI_BLOCKED",
                summary_text=payload.prompt,
                event_category="AI_BOT",
                purpose="Blocked AI guardrail violation",
                error_code=exc.code,
                error_message=str(exc),
                risk_score=90.0,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"code": exc.code, "message": str(exc)},
            ) from exc
        finally:
            if payload.connection_id and connector is not None:
                connector.close()

    app.include_router(tickets_router)
    return app


app = create_app()
