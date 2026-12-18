"""Shared runtime helpers, strict JWT session plumbing, and service adapters for Streamlit pages."""

from __future__ import annotations

from contextlib import contextmanager
import os
import sys
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

import requests
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import settings
from src.ai import AIGuardrailError, BFSIReadOnlyAIBot, LLMConfigurationError
from src.analytics.ticket_service import (
    TicketAnalyticsService,
    format_report_csv,
    format_report_markdown,
)
from src.api.auth import create_access_token, decode_token_claims
from src.api.user_store import UserAccount, UserStore
from src.audit.logger import AuditEntry, AuditLogger
from src.db.checksum import compute_database_snapshot
from src.db.connections_registry import CompanyConnectionRegistry
from src.db.connector import DatabaseConnector
from src.engine import MaskingEngine, MaskingEngineError
from src.engine.guard import enforce_inference_guard
from src.engine.rewriter import rewrite_query_ast
from src.engine.validator import validate_and_normalize_sql
from src.nlp.analyzer import analyze_table_sentiment
from src.policy.registry import PolicyEngine
from src.privacy.jobs import EquivalenceJobRunner
from src.scanner.detector import PIIScanner

PRESET_QUERIES: Dict[str, str] = {
    "Customer + Card + Balance (RBAC Overview)": (
        "SELECT c.customer_id, c.cust_nm, c.mob_no, c.emailid, "
        "a.account_no, a.curr_bal, cd.CARD_NO, cd.CARD_STATUS "
        "FROM customers c "
        "JOIN accounts a ON c.customer_id = a.customer_id "
        "JOIN cards cd ON a.account_no = cd.LINKED_ACCT "
        "LIMIT 10"
    ),
    "KYC & Hidden PAN Column (col_7)": (
        "SELECT l.app_id, l.customer_id, l.loan_type, l.declared_income_inr, "
        "l.credit_score, l.col_7, l.decision "
        "FROM loan_applications l "
        "WHERE l.decision = 'REJECTED' "
        "LIMIT 10"
    ),
    "KYC Records & JSON Meta (PAN, Aadhaar, JSON)": (
        "SELECT k.kyc_id, k.customer_id, k.pan_no, k.aadhaar_no, k.kyc_status, k.kyc_meta "
        "FROM kyc_records k "
        "LIMIT 10"
    ),
    "Support Tickets (Inline Hinglish/Card/Phone Scrubbing)": (
        "SELECT t.ticket_id, t.customer_id, t.category, t.priority, t.ticket_text, t.notes "
        "FROM support_tickets t "
        "WHERE t.category = 'Card - Lost/Stolen' "
        "LIMIT 10"
    ),
    "NRI International Customers (SSN & US Contact)": (
        "SELECT i.customer_id, i.ssn, i.us_addr, i.us_city, i.us_state, i.us_phone, i.residency_status "
        "FROM international_customers i "
        "LIMIT 10"
    ),
    "Analyst Join & Aggregation (HMAC Consistency Check)": (
        "SELECT c.customer_id, c.city, COUNT(a.account_no) AS acct_count "
        "FROM customers c "
        "JOIN accounts a ON c.customer_id = a.customer_id "
        "GROUP BY c.customer_id, c.city "
        "LIMIT 10"
    ),
    "Select Wildcard Expansion (SELECT * FROM cards)": (
        "SELECT * FROM cards LIMIT 10"
    ),
    "Blocked Attack Test: Inference Filter on Balance": (
        "SELECT customer_id, account_no, curr_bal FROM accounts WHERE curr_bal > 100000 LIMIT 10"
    ),
    "Blocked Attack Test: SQL Injection / DDL": (
        "SELECT * FROM customers; DROP TABLE customers;"
    ),
}


def resolve_secret_value(key: str, default: str = "") -> str:
    env_val = os.getenv(key, "").strip()
    if env_val:
        return env_val
    try:
        if key in st.secrets:
            val = str(st.secrets[key]).strip()
            if val:
                return val
    except Exception:
        pass
    return default


def resolve_secret_db_url(backend: str) -> Optional[str]:
    key = {"postgres": "POSTGRES_URL", "mysql": "MYSQL_URL"}.get(backend)
    if not key:
        return None
    val = resolve_secret_value(key)
    return val or None


@st.cache_resource
def get_embedded_stores() -> Dict[str, Any]:
    """Shared encrypted identity, audit, connection registry, and job runner stores for embedded mode."""
    return {
        "user_store": UserStore(),
        "audit_logger": AuditLogger(),
        "connections_registry": CompanyConnectionRegistry(),
        "job_runner": EquivalenceJobRunner(),
        "policy_engine": PolicyEngine(),
        "ticket_analytics": TicketAnalyticsService(),
    }


@st.cache_resource
def init_backend_services(
    backend: str,
    db_url_override: Optional[str] = None,
) -> Tuple[Dict[str, Any] | None, str | None, bool]:
    """Initialize embedded DB connector and scanner with Postgres/MySQL dialect-preview fallback."""
    stores = get_embedded_stores()
    live_error: Optional[str] = None
    try:
        connector = DatabaseConnector(backend=backend, db_url=db_url_override)
        connector.ping()
        scanner = PIIScanner()
        report = scanner.scan_database(connector)
        policy_engine: PolicyEngine = stores["policy_engine"]
        policy_engine.load_scan_tags(report.to_tag_map())
        return {
            "connector": connector,
            "scanner": scanner,
            "report": report,
            "policy_engine": policy_engine,
            "audit_logger": stores["audit_logger"],
            "user_store": stores["user_store"],
            "connections_registry": stores["connections_registry"],
            "job_runner": stores["job_runner"],
            "target_dialect": backend,
        }, None, True
    except Exception as exc:
        live_error = str(exc)

    if backend == "sqlite":
        return None, live_error, False

    try:
        fallback_conn = DatabaseConnector(backend="sqlite")
        fallback_conn.ping()
        scanner = PIIScanner()
        report = scanner.scan_database(fallback_conn)
        policy_engine = stores["policy_engine"]
        policy_engine.load_scan_tags(report.to_tag_map())
        notice = (
            f"No live `{backend}` server reachable (`{live_error.splitlines()[0]}`). "
            f"Running in **dialect preview + SQLite execution fallback** mode "
            f"(exact `{backend}` AST-rewritten SQL alongside live masked results)."
        )
        return {
            "connector": fallback_conn,
            "scanner": scanner,
            "report": report,
            "policy_engine": policy_engine,
            "audit_logger": stores["audit_logger"],
            "user_store": stores["user_store"],
            "connections_registry": stores["connections_registry"],
            "job_runner": stores["job_runner"],
            "target_dialect": backend,
        }, notice, False
    except Exception as fallback_exc:
        return None, f"{live_error} | Fallback SQLite failed: {fallback_exc}", False


def api_available(api_url: str) -> bool:
    try:
        resp = requests.get(f"{api_url}/health", timeout=0.8)
        return resp.status_code == 200
    except requests.RequestException:
        return False


def api_request(api_url: str, token: str, method: str, path: str, **kwargs: Any) -> Any:
    """Call an authenticated FastAPI gateway endpoint and raise MaskingEngineError on auth/policy errors."""
    response = requests.request(
        method,
        f"{api_url}{path}",
        headers={"Authorization": f"Bearer {token}"},
        timeout=20,
        **kwargs,
    )
    if response.status_code == 401:
        raise MaskingEngineError("Your sign-in expired or was revoked. Sign in again.", code="AUTH_REQUIRED")
    if response.status_code == 403:
        detail = response.json().get("detail", {})
        if isinstance(detail, dict):
            raise MaskingEngineError(detail.get("message", "Not permitted."), code=detail.get("code", "FORBIDDEN"))
        raise MaskingEngineError(str(detail), code="FORBIDDEN")
    if response.status_code == 503:
        try:
            detail = response.json().get("detail", "Service unavailable.")
        except ValueError:
            detail = "Service unavailable."
        if isinstance(detail, dict):
            raise RuntimeError(detail.get("message", str(detail)))
        raise RuntimeError(str(detail))
    if response.status_code >= 400:
        try:
            detail = response.json().get("detail", response.text)
        except ValueError:
            detail = response.text
        raise RuntimeError(str(detail))
    return response.json()


def authenticate_session(
    *,
    use_api: bool,
    api_url: str,
    username: str,
    password: str,
    purpose: str,
) -> Dict[str, Any]:
    """Authenticate credentials against FastAPI or embedded encrypted UserStore + JWT."""
    if use_api:
        resp = requests.post(
            f"{api_url}/auth/login",
            json={"username": username.strip(), "password": password, "purpose": purpose.strip()},
            timeout=5,
        )
        if resp.status_code == 401:
            raise MaskingEngineError("Invalid username, password, or inactive account.", code="AUTH_FAILED")
        resp.raise_for_status()
        return resp.json()

    stores = get_embedded_stores()
    user_store: UserStore = stores["user_store"]
    audit_logger: AuditLogger = stores["audit_logger"]
    try:
        for _k, _v in st.secrets.items():
            if isinstance(_v, (str, int, float, bool)):
                os.environ[_k] = str(_v)
    except Exception:
        pass
    admin_sec_pw = resolve_secret_value("ADMIN_BOOTSTRAP_PASSWORD")
    if admin_sec_pw and len(admin_sec_pw) < 8:
        raise MaskingEngineError(
            "ADMIN_BOOTSTRAP_PASSWORD in Streamlit Secrets must be at least 8 characters.",
            code="AUTH_CONFIG_INVALID",
        )
    if admin_sec_pw or resolve_secret_value("STRICT_BOOTSTRAP_ONLY"):
        user_store.bootstrap_initial_accounts()
    user = user_store.authenticate(username, password)
    now_iso = datetime.now(timezone.utc).isoformat()
    if not user:
        audit_logger.log_event(
            AuditEntry(
                ts_utc=now_iso,
                username=username.strip(),
                role="ANONYMOUS",
                backend="embedded_auth",
                status="BLOCKED",
                original_sql=f"LOGIN_FAILED user={username.strip()}",
                error_code="AUTH_FAILED",
                error_message="Invalid username, password, or inactive account.",
                purpose=purpose.strip() or "Authentication attempt",
                event_category="AUTH",
                risk_score=65.0,
            )
        )
        raise MaskingEngineError("Invalid username, password, or inactive account.", code="AUTH_FAILED")

    token = create_access_token(user)
    audit_logger.log_event(
        AuditEntry(
            ts_utc=now_iso,
            username=user.username,
            role=user.role,
            backend="embedded_auth",
            status="ALLOWED",
            original_sql=f"LOGIN_SUCCESS role={user.role}",
            department=user.department,
            manager_username=user.manager_username or "",
            purpose=purpose.strip() or user.purpose_scope,
            event_category="AUTH",
        )
    )
    return {"access_token": token, "token_type": "bearer", "user": asdict(user)}


def get_current_authenticated_user() -> Optional[UserAccount]:
    """Validate stored session JWT and return the active UserAccount or None."""
    token = st.session_state.get("auth_token")
    if not token:
        return None
    use_api = bool(st.session_state.get("use_api", False))
    api_url = st.session_state.get("api_url", settings.api_base_url)
    if use_api:
        user_dict = st.session_state.get("auth_user")
        if not user_dict:
            return None
        try:
            refreshed = api_request(api_url, token, "GET", "/auth/me")
            st.session_state["auth_user"] = refreshed
            return UserAccount(**refreshed)
        except Exception:
            clear_auth_session()
            return None

    try:
        stores = get_embedded_stores()
        account, _ = decode_token_claims(
            token,
            expected_type="access",
            user_store=stores["user_store"],
        )
        st.session_state["auth_user"] = asdict(account)
        return account
    except Exception:
        clear_auth_session()
        return None


def clear_auth_session() -> None:
    for key in (
        "auth_token",
        "refresh_token",
        "auth_user",
        "api_scan_report",
        "last_query_result",
        "ai_chat_history",
    ):
        st.session_state.pop(key, None)


def _transpile_target_sql(
    services: Dict[str, Any],
    sql: str,
    role: str,
    target_dialect: str,
) -> str:
    connector: DatabaseConnector = services["connector"]
    policy_engine: PolicyEngine = services["policy_engine"]
    schema = connector.get_schema()
    validated = validate_and_normalize_sql(sql=sql, schema=schema, dialect=target_dialect)
    enforce_inference_guard(validated=validated, role=role, policy_engine=policy_engine, schema=schema)
    rewritten = rewrite_query_ast(validated=validated, role=role, policy_engine=policy_engine, schema=schema)
    return rewritten.rewritten_sql


def execute_masked_query(
    *,
    sql: str,
    purpose: str = "",
    connection_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute a masked read-only SQL query via FastAPI or embedded MaskingEngine."""
    backend = st.session_state.get("selected_backend", "sqlite")
    use_api = bool(st.session_state.get("use_api", False))
    api_url = st.session_state.get("api_url", settings.api_base_url)

    if use_api:
        return api_request(
            api_url,
            st.session_state["auth_token"],
            "POST",
            "/query",
            json={
                "sql": sql,
                "backend": backend,
                "purpose": purpose,
                "connection_id": connection_id,
            },
        )

    user = get_current_authenticated_user()
    if user is None:
        raise MaskingEngineError("Authentication required.", code="AUTH_REQUIRED")

    now_iso = datetime.now(timezone.utc).isoformat()
    if connection_id:
        stores = get_embedded_stores()
        audit_logger: AuditLogger = stores["audit_logger"]
        connector = stores["connections_registry"].build_connector(connection_id)
        services = None
        is_live_target = True
    else:
        services, _, is_live_target = init_backend_services(backend, resolve_secret_db_url(backend))
        if services is None:
            raise RuntimeError("Database backend is unavailable.")
        audit_logger = services["audit_logger"]
        connector = services["connector"]

    try:
        if connection_id:
            rep = PIIScanner().scan_database(connector)
            pe = PolicyEngine()
            pe.load_scan_tags(rep.to_tag_map())
            engine = MaskingEngine(connector=connector, policy_engine=pe)
            effective_live = True
        else:
            assert services is not None
            engine = MaskingEngine(connector=connector, policy_engine=services["policy_engine"])
            effective_live = is_live_target

        try:
            res = engine.execute_query(sql=sql, role=user.role)
            display_sql = (
                res.rewritten_sql
                if effective_live
                else _transpile_target_sql(services, sql=sql, role=user.role, target_dialect=backend)
            )
        except MaskingEngineError as exc:
            audit_logger.log_event(
                AuditEntry(
                    ts_utc=now_iso,
                    username=user.username,
                    role=user.role,
                    backend=connection_id or backend,
                    status="BLOCKED",
                    error_code=exc.code,
                    error_message=str(exc),
                    original_sql=sql,
                    tags_triggered=[],
                    department=user.department,
                    manager_username=user.manager_username or "",
                    purpose=purpose or user.purpose_scope,
                    event_category="SQL_QUERY",
                    risk_score=75.0,
                )
            )
            raise

        tags = sorted({d.tag for d in res.decisions})
        audit_logger.log_event(
            AuditEntry(
                ts_utc=now_iso,
                username=user.username,
                role=user.role,
                backend=connection_id or (backend if effective_live else f"{backend}->sqlite_fallback"),
                status="ALLOWED",
                original_sql=res.original_sql,
                rewritten_sql=display_sql,
                tags_triggered=tags,
                row_count=res.row_count,
                latency_ms=res.total_ms,
                department=user.department,
                manager_username=user.manager_username or "",
                purpose=purpose or user.purpose_scope,
                event_category="SQL_QUERY",
                risk_score=10.0 if any(t != "PUBLIC_NON_PII" for t in tags) else 0.0,
            )
        )
        return {
            "role": res.role,
            "backend": backend,
            "is_live_target": effective_live,
            "original_sql": res.original_sql,
            "rewritten_sql": display_sql,
            "columns": res.columns,
            "rows": res.rows,
            "row_count": res.row_count,
            "truncated": res.truncated,
            "applied_limit": res.applied_limit,
            "decisions": [asdict(d) for d in res.decisions],
            "metrics": {
                "validate_ms": res.validate_ms,
                "guard_ms": res.guard_ms,
                "rewrite_ms": res.rewrite_ms,
                "db_ms": res.db_ms,
                "total_ms": res.total_ms,
            },
        }
    finally:
        if connection_id:
            connector.close()


def fetch_registered_connections_ui() -> List[Dict[str, Any]]:
    """Return registered company DB connections when accessible to the active user."""
    user = get_current_authenticated_user()
    if user is None or user.role != "Admin":
        return []
    use_api = bool(st.session_state.get("use_api", False))
    api_url = st.session_state.get("api_url", settings.api_base_url)
    try:
        if use_api:
            return api_request(
                api_url, st.session_state["auth_token"], "GET", "/admin/connections"
            ).get("connections", [])
        return [c.to_dict() for c in get_embedded_stores()["connections_registry"].list_connections()]
    except Exception:
        return []


def render_target_db_selector(key: str) -> Optional[str]:
    """Render a Target database selector when Admin has registered external company DBs."""
    conns = fetch_registered_connections_ui()
    if not conns:
        return None
    conn_options = ["(Workspace Default DB)"] + [c["conn_id"] for c in conns]
    conn_labels = {c["conn_id"]: f"{c['name']} ({c['backend']})" for c in conns}
    chosen_target = st.selectbox(
        "Target database",
        options=conn_options,
        format_func=lambda val: conn_labels.get(val, val),
        key=key,
    )
    return None if chosen_target == "(Workspace Default DB)" else chosen_target


@contextmanager
def _embedded_target(
    backend: str,
    connection_id: Optional[str] = None,
) -> Iterator[Tuple[DatabaseConnector, PolicyEngine]]:
    """Yield (connector, policy_engine) for default workspace DB or a registered company DB."""
    if connection_id:
        stores = get_embedded_stores()
        connector = stores["connections_registry"].build_connector(connection_id)
        try:
            report = PIIScanner().scan_database(connector)
            pe = PolicyEngine()
            pe.load_scan_tags(report.to_tag_map())
            yield connector, pe
        finally:
            connector.close()
        return

    services, _, _ = init_backend_services(backend, resolve_secret_db_url(backend))
    assert services is not None
    yield services["connector"], services["policy_engine"]


def fetch_scan_report(
    force_rescan: bool = False,
    connection_id: Optional[str] = None,
) -> Dict[str, Any]:
    backend = st.session_state.get("selected_backend", "sqlite")
    use_api = bool(st.session_state.get("use_api", False))
    api_url = st.session_state.get("api_url", settings.api_base_url)
    target_key = connection_id or backend

    if use_api:
        cached = st.session_state.get("api_scan_report")
        if force_rescan or not cached or cached.get("_target_key") != target_key:
            cached = api_request(
                api_url,
                st.session_state["auth_token"],
                "POST",
                "/scan",
                json={"backend": backend, "connection_id": connection_id},
            )
            cached["_target_key"] = target_key
            st.session_state["api_scan_report"] = cached
        return cached

    if connection_id:
        stores = get_embedded_stores()
        connector = stores["connections_registry"].build_connector(connection_id)
        try:
            report = PIIScanner().scan_database(connector)
            return report.to_dict()
        finally:
            connector.close()

    services, _, _ = init_backend_services(backend, resolve_secret_db_url(backend))
    assert services is not None
    if force_rescan:
        report = services["scanner"].scan_database(services["connector"])
        services["policy_engine"].load_scan_tags(report.to_tag_map())
        services["report"] = report
    return services["report"].to_dict()


def fetch_policies() -> Dict[str, Any]:
    use_api = bool(st.session_state.get("use_api", False))
    api_url = st.session_state.get("api_url", settings.api_base_url)
    if use_api:
        return api_request(api_url, st.session_state["auth_token"], "GET", "/policies")
    stores = get_embedded_stores()
    pe: PolicyEngine = stores["policy_engine"]
    return {
        "default_action": pe.default_action,
        "roles": pe.roles,
        "manual_overrides": pe.manual_overrides,
        "tag_map": pe.tag_map,
    }


def fetch_audit_data(
    *,
    limit: int = 100,
    status_filter: Optional[str] = None,
    role_filter: Optional[str] = None,
    category_filter: Optional[str] = None,
    search_text: Optional[str] = None,
) -> Dict[str, Any]:
    use_api = bool(st.session_state.get("use_api", False))
    api_url = st.session_state.get("api_url", settings.api_base_url)
    if use_api:
        params: Dict[str, Any] = {"limit": limit}
        if status_filter:
            params["status"] = status_filter
        if role_filter:
            params["role"] = role_filter
        if category_filter:
            params["event_category"] = category_filter
        if search_text:
            params["search"] = search_text
        return api_request(api_url, st.session_state["auth_token"], "GET", "/audit", params=params)

    user = get_current_authenticated_user()
    stores = get_embedded_stores()
    al: AuditLogger = stores["audit_logger"]
    eff_user = None if (user and user.role == "Admin") else (user.username if user else "")
    return {
        "summary": al.get_summary(),
        "events": al.get_recent_events(
            limit=limit,
            status=status_filter,
            role=role_filter if (user and user.role == "Admin") else (user.role if user else None),
            username=eff_user,
            event_category=category_filter,
            search_text=search_text,
        ),
    }


def fetch_admin_statistics() -> Dict[str, Any]:
    use_api = bool(st.session_state.get("use_api", False))
    api_url = st.session_state.get("api_url", settings.api_base_url)
    if use_api:
        return api_request(api_url, st.session_state["auth_token"], "GET", "/audit/stats")
    stores = get_embedded_stores()
    stats = stores["audit_logger"].get_admin_statistics()
    users = stores["user_store"].list_users()
    stats["active_users"] = sum(1 for u in users if u.is_active)
    stats["total_users"] = len(users)
    stats["registered_connections"] = len(stores["connections_registry"].list_connections())
    stats["equivalence_jobs"] = len(stores["job_runner"].list_jobs(limit=200))
    return stats


def probe_company_url_ui(
    *,
    backend: str,
    dsn: str,
    allow_private: bool = False,
    execute_ping: bool = True,
) -> Dict[str, Any]:
    use_api = bool(st.session_state.get("use_api", False))
    api_url = st.session_state.get("api_url", settings.api_base_url)
    if use_api:
        return api_request(
            api_url,
            st.session_state["auth_token"],
            "POST",
            "/admin/connections/probe",
            json={
                "backend": backend,
                "dsn": dsn,
                "allow_private": allow_private,
                "execute_ping": execute_ping,
            },
        )
    stores = get_embedded_stores()
    return stores["connections_registry"].probe_url_security(
        backend=backend,
        dsn=dsn,
        allow_private=allow_private,
        execute_ping=execute_ping,
    )


def fetch_detailed_health_ui() -> Dict[str, Any]:
    import time as _time

    backend = st.session_state.get("selected_backend", "sqlite")
    use_api = bool(st.session_state.get("use_api", False))
    api_url = st.session_state.get("api_url", settings.api_base_url)
    if use_api:
        return api_request(
            api_url,
            st.session_state["auth_token"],
            "GET",
            "/health/detailed",
            params={"backend": backend},
        )

    stores = get_embedded_stores()
    t0 = _time.perf_counter()
    db_ok = False
    db_tables = 0
    db_err = ""
    active_backend = backend
    try:
        services, _, is_live = init_backend_services(backend, resolve_secret_db_url(backend))
        if services is not None:
            conn = services["connector"]
            conn.ping()
            db_tables = len(conn.get_schema())
            db_ok = True
            active_backend = conn.backend if is_live else f"{backend} (sqlite fallback)"
    except Exception as exc:
        db_err = str(exc)[:180]
    ping_ms = round((_time.perf_counter() - t0) * 1000.0, 2)

    chain_ok, chain_len = stores["audit_logger"].verify_hash_chain()
    conns = stores["connections_registry"].list_connections()
    connected_conns = sum(1 for c in conns if c.last_status == "CONNECTED_RO")
    error_conns = sum(1 for c in conns if c.last_status.startswith("ERROR"))

    ticket_status = "ready"
    ticket_acc = None
    try:
        ev = stores["ticket_analytics"].get_model_evaluation(include_confusion_matrix=False)
        ticket_acc = round(float(ev.get("accuracy", 0.0)), 4)
    except Exception:
        ticket_status = "model_missing"

    return {
        "status": "HEALTHY" if (db_ok and chain_ok) else "DEGRADED",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "database": {
            "ok": db_ok,
            "backend": active_backend,
            "tables": db_tables,
            "ping_ms": ping_ms,
            "error": db_err,
        },
        "audit_integrity": {
            "ok": chain_ok,
            "chain_length": chain_len,
        },
        "ticket_ml": {
            "status": ticket_status,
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


def run_ai_bot_query(
    *,
    prompt: str,
    mode: str = "auto",
    provider: Optional[str] = None,
    gemini_key: Optional[str] = None,
    openai_key: Optional[str] = None,
    anthropic_key: Optional[str] = None,
) -> Dict[str, Any]:
    backend = st.session_state.get("selected_backend", "sqlite")
    use_api = bool(st.session_state.get("use_api", False))
    api_url = st.session_state.get("api_url", settings.api_base_url)
    last_res = st.session_state.get("last_query_result") or {}

    if use_api:
        return api_request(
            api_url,
            st.session_state["auth_token"],
            "POST",
            "/ai/assist",
            json={
                "prompt": prompt,
                "backend": backend,
                "context_sql": last_res.get("original_sql"),
                "context_rows": last_res.get("rows", [])[:20] if last_res.get("rows") else None,
                "provider": provider,
                "mode": mode,
            },
        )

    user = get_current_authenticated_user()
    if user is None:
        raise MaskingEngineError("Authentication required.", code="AUTH_REQUIRED")
    services, _, _ = init_backend_services(backend, resolve_secret_db_url(backend))
    assert services is not None
    audit_logger: AuditLogger = services["audit_logger"]
    now_iso = datetime.now(timezone.utc).isoformat()
    gem = gemini_key or resolve_secret_value("GEMINI_API_KEY")
    oai = openai_key or resolve_secret_value("OPENAI_API_KEY")
    ant = anthropic_key or resolve_secret_value("ANTHROPIC_API_KEY")
    try:
        bot = BFSIReadOnlyAIBot(
            connector=services["connector"],
            policy_engine=services["policy_engine"],
            provider_override=provider,
            gemini_key_override=gem,
            openai_key_override=oai,
            anthropic_key_override=ant,
        )
        telemetry = audit_logger.get_admin_statistics() if user.role == "Admin" else None
        resp = bot.assist_workspace(
            prompt,
            role=user.role,
            mode=mode,
            context_rows=last_res.get("rows", [])[:20] if last_res.get("rows") else None,
            context_sql=last_res.get("original_sql"),
            telemetry=telemetry,
        )
        audit_logger.log_event(
            AuditEntry(
                ts_utc=now_iso,
                username=user.username,
                role=user.role,
                backend=backend,
                status="ALLOWED",
                original_sql=f"AI_ASSIST mode={resp.agent_mode} prompt={prompt[:120]}",
                rewritten_sql=resp.rewritten_sql,
                row_count=resp.row_count,
                latency_ms=resp.latency_ms,
                department=user.department,
                manager_username=user.manager_username or "",
                purpose=f"AI Agent ({resp.agent_mode})",
                event_category="AI_BOT",
            )
        )
        return resp.to_dict()
    except AIGuardrailError as exc:
        audit_logger.log_event(
            AuditEntry(
                ts_utc=now_iso,
                username=user.username,
                role=user.role,
                backend=backend,
                status="AI_BLOCKED",
                original_sql=prompt,
                error_code=exc.code,
                error_message=str(exc),
                department=user.department,
                manager_username=user.manager_username or "",
                purpose="Blocked AI guardrail violation",
                event_category="AI_BOT",
                risk_score=90.0,
            )
        )
        raise MaskingEngineError(str(exc), code=exc.code) from exc
    except LLMConfigurationError as exc:
        raise RuntimeError(str(exc)) from exc


def predict_ticket_category_ui(text: str, top_k: int = 3) -> Dict[str, Any]:
    """Predict ticket category via FastAPI gateway or embedded TicketAnalyticsService."""
    use_api = bool(st.session_state.get("use_api", False))
    api_url = st.session_state.get("api_url", settings.api_base_url)
    if use_api:
        return api_request(
            api_url,
            st.session_state["auth_token"],
            "POST",
            "/analytics/tickets/predict",
            json={"text": text, "top_k": top_k},
        )
    user = get_current_authenticated_user()
    role = user.role if user else "Support"
    svc: TicketAnalyticsService = get_embedded_stores()["ticket_analytics"]
    return svc.predict_category(text, top_k=top_k, role=role)


def fetch_ticket_evaluation_ui(include_confusion_matrix: bool = False) -> Dict[str, Any]:
    """Fetch ticket classifier held-out evaluation metrics."""
    use_api = bool(st.session_state.get("use_api", False))
    api_url = st.session_state.get("api_url", settings.api_base_url)
    if use_api:
        return api_request(
            api_url,
            st.session_state["auth_token"],
            "GET",
            "/analytics/tickets/model/evaluation",
            params={"include_confusion_matrix": include_confusion_matrix},
        )
    svc: TicketAnalyticsService = get_embedded_stores()["ticket_analytics"]
    return svc.get_model_evaluation(include_confusion_matrix=include_confusion_matrix)


def fetch_ticket_trends_ui(
    *,
    channel: Optional[str] = None,
    priority: Optional[str] = None,
    status: Optional[str] = None,
    category: Optional[str] = None,
    bucket: str = "month",
    connection_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Fetch RBAC-safe support ticket volume and resolution trends."""
    backend = st.session_state.get("selected_backend", "sqlite")
    use_api = bool(st.session_state.get("use_api", False))
    api_url = st.session_state.get("api_url", settings.api_base_url)
    if use_api:
        params: Dict[str, Any] = {"backend": backend, "bucket": bucket}
        if connection_id:
            params["connection_id"] = connection_id
        if channel:
            params["channel"] = channel
        if priority:
            params["priority"] = priority
        if status:
            params["status"] = status
        if category:
            params["category"] = category
        return api_request(
            api_url,
            st.session_state["auth_token"],
            "GET",
            "/analytics/tickets/trends",
            params=params,
        )

    user = get_current_authenticated_user()
    if user is None:
        raise MaskingEngineError("Authentication required.", code="AUTH_REQUIRED")
    svc: TicketAnalyticsService = get_embedded_stores()["ticket_analytics"]
    with _embedded_target(backend, connection_id) as (connector, policy_engine):
        return svc.summarize_trends(
            connector,
            policy_engine,
            role=user.role,
            channel=channel,
            priority=priority,
            status=status,
            category=category,
            bucket=bucket,
        )


def fetch_recent_tickets_ui(
    *,
    limit: int = 20,
    status: Optional[str] = None,
    category: Optional[str] = None,
    priority: Optional[str] = None,
    channel: Optional[str] = None,
    connection_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Fetch RBAC-masked recent tickets enriched with predicted category and sentiment."""
    backend = st.session_state.get("selected_backend", "sqlite")
    use_api = bool(st.session_state.get("use_api", False))
    api_url = st.session_state.get("api_url", settings.api_base_url)
    if use_api:
        params: Dict[str, Any] = {"backend": backend, "limit": limit}
        if connection_id:
            params["connection_id"] = connection_id
        if status:
            params["status"] = status
        if category:
            params["category"] = category
        if priority:
            params["priority"] = priority
        if channel:
            params["channel"] = channel
        return api_request(
            api_url,
            st.session_state["auth_token"],
            "GET",
            "/analytics/tickets/recent",
            params=params,
        )

    user = get_current_authenticated_user()
    if user is None:
        raise MaskingEngineError("Authentication required.", code="AUTH_REQUIRED")
    svc: TicketAnalyticsService = get_embedded_stores()["ticket_analytics"]
    with _embedded_target(backend, connection_id) as (connector, policy_engine):
        return svc.get_recent_tickets_enriched(
            connector,
            policy_engine,
            role=user.role,
            limit=limit,
            status=status,
            category=category,
            priority=priority,
            channel=channel,
        )


def fetch_ticket_report_ui(
    *,
    channel: Optional[str] = None,
    priority: Optional[str] = None,
    status: Optional[str] = None,
    category: Optional[str] = None,
    bucket: str = "month",
    sample_limit: int = 15,
    connection_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Generate combined ticket analytics report (JSON, Markdown, CSV)."""
    backend = st.session_state.get("selected_backend", "sqlite")
    use_api = bool(st.session_state.get("use_api", False))
    api_url = st.session_state.get("api_url", settings.api_base_url)
    if use_api:
        params: Dict[str, Any] = {
            "backend": backend,
            "bucket": bucket,
            "sample_limit": sample_limit,
            "format": "json",
        }
        if connection_id:
            params["connection_id"] = connection_id
        if channel:
            params["channel"] = channel
        if priority:
            params["priority"] = priority
        if status:
            params["status"] = status
        if category:
            params["category"] = category
        report = api_request(
            api_url,
            st.session_state["auth_token"],
            "GET",
            "/analytics/tickets/report",
            params=params,
        )
    else:
        user = get_current_authenticated_user()
        if user is None:
            raise MaskingEngineError("Authentication required.", code="AUTH_REQUIRED")
        svc: TicketAnalyticsService = get_embedded_stores()["ticket_analytics"]
        with _embedded_target(backend, connection_id) as (connector, policy_engine):
            report = svc.generate_report(
                connector,
                policy_engine,
                role=user.role,
                channel=channel,
                priority=priority,
                status=status,
                category=category,
                bucket=bucket,
                sample_limit=sample_limit,
            )

    return {
        "report": report,
        "markdown": format_report_markdown(report),
        "csv": format_report_csv(report),
    }
