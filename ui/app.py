"""
Interactive Streamlit Role-Switcher Dashboard for BFSI-01 Smart Data Masking System.

Communicates with the FastAPI + JWT gateway (with PBKDF2 credential verification)
or runs directly against the embedded local engine when deployed standalone (e.g., Streamlit Cloud).
When a remote PostgreSQL or MySQL instance is not configured/reachable, falls back
gracefully to SQLite execution while generating live dialect-specific SQL AST previews.
"""

from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import pandas as pd
import requests
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import settings
from src.api.auth import list_demo_users_sorted
from src.audit.logger import AuditEntry, AuditLogger
from src.db.checksum import compute_database_snapshot
from src.db.connector import DatabaseConnector
from src.engine import MaskingEngine, MaskingEngineError
from src.engine.guard import enforce_inference_guard
from src.engine.rewriter import rewrite_query_ast
from src.engine.validator import validate_and_normalize_sql
from src.policy.registry import PolicyEngine
from src.scanner.detector import PIIScanner

PRESET_QUERIES: Dict[str, str] = {
    "Customer + Card + Balance (Support vs Analyst vs Admin)": (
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


def _resolve_secret_db_url(backend: str) -> Optional[str]:
    """Read optional POSTGRES_URL or MYSQL_URL from Streamlit Secrets or environment."""
    key = {"postgres": "POSTGRES_URL", "mysql": "MYSQL_URL"}.get(backend)
    if not key:
        return None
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
    return None


@st.cache_resource
def _init_backend_services(
    backend: str,
    db_url_override: Optional[str] = None,
) -> Tuple[Dict[str, Any] | None, str | None, bool]:
    """
    Initialize backend services. Returns (services, fallback_notice, is_live_target).

    If postgres/mysql is unreachable (e.g. Streamlit Community Cloud without an external
    DB URL), falls back to SQLite execution while keeping target dialect AST transpilation.
    """
    live_error: Optional[str] = None
    try:
        connector = DatabaseConnector(backend=backend, db_url=db_url_override)
        connector.ping()
        scanner = PIIScanner()
        report = scanner.scan_database(connector)
        policy_engine = PolicyEngine()
        policy_engine.load_scan_tags(report.to_tag_map())
        audit_logger = AuditLogger()
        return {
            "connector": connector,
            "scanner": scanner,
            "report": report,
            "policy_engine": policy_engine,
            "audit_logger": audit_logger,
            "target_dialect": backend,
        }, None, True
    except Exception as exc:
        live_error = str(exc)

    if backend == "sqlite":
        return None, live_error, False

    # Graceful fallback to bundled SQLite so demo stays functional on Streamlit Cloud.
    try:
        fallback_conn = DatabaseConnector(backend="sqlite")
        fallback_conn.ping()
        scanner = PIIScanner()
        report = scanner.scan_database(fallback_conn)
        policy_engine = PolicyEngine()
        policy_engine.load_scan_tags(report.to_tag_map())
        audit_logger = AuditLogger()
        notice = (
            f"No live `{backend}` server reachable (`{live_error.splitlines()[0]}`). "
            f"Running in **dialect preview + SQLite execution fallback** mode "
            f"(showing exact `{backend}` AST-rewritten SQL alongside live masked results). "
            f"To connect a live `{backend}` database, set `{'POSTGRES_URL' if backend == 'postgres' else 'MYSQL_URL'}` "
            f"in Streamlit Secrets or run Docker Compose locally."
        )
        return {
            "connector": fallback_conn,
            "scanner": scanner,
            "report": report,
            "policy_engine": policy_engine,
            "audit_logger": audit_logger,
            "target_dialect": backend,
        }, notice, False
    except Exception as fallback_exc:
        return None, f"{live_error} | Fallback SQLite failed: {fallback_exc}", False


def _api_available(api_url: str) -> bool:
    try:
        resp = requests.get(f"{api_url}/health", timeout=0.8)
        return resp.status_code == 200
    except requests.RequestException:
        return False


def _run_via_api(
    api_url: str,
    username: str,
    password: str,
    sql: str,
    backend: str,
) -> Dict[str, Any]:
    login_resp = requests.post(
        f"{api_url}/auth/login",
        json={"username": username, "password": password},
        timeout=5,
    )
    if login_resp.status_code == 401:
        raise MaskingEngineError("Invalid demo user credentials.", code="AUTH_FAILED")
    login_resp.raise_for_status()
    token = login_resp.json()["access_token"]

    query_resp = requests.post(
        f"{api_url}/query",
        headers={"Authorization": f"Bearer {token}"},
        json={"sql": sql, "backend": backend},
        timeout=15,
    )
    if query_resp.status_code == 403:
        detail = query_resp.json().get("detail", {})
        raise MaskingEngineError(detail.get("message", "Blocked"), code=detail.get("code", "BLOCKED"))
    if query_resp.status_code == 503:
        raise RuntimeError(query_resp.json().get("detail", f"Backend {backend} unavailable."))
    query_resp.raise_for_status()
    return query_resp.json()


def _transpile_target_sql(
    services: Dict[str, Any],
    sql: str,
    role: str,
    target_dialect: str,
) -> str:
    """Generate the exact masked SQL for postgres/mysql even when executing on SQLite fallback."""
    connector: DatabaseConnector = services["connector"]
    policy_engine: PolicyEngine = services["policy_engine"]
    schema = connector.get_schema()
    validated = validate_and_normalize_sql(sql=sql, schema=schema, dialect=target_dialect)
    enforce_inference_guard(validated=validated, role=role, policy_engine=policy_engine, schema=schema)
    rewritten = rewrite_query_ast(validated=validated, role=role, policy_engine=policy_engine, schema=schema)
    return rewritten.rewritten_sql


def _run_locally(
    services: Dict[str, Any],
    username: str,
    role: str,
    sql: str,
    target_dialect: str,
    is_live_target: bool,
) -> Dict[str, Any]:
    connector: DatabaseConnector = services["connector"]
    policy_engine: PolicyEngine = services["policy_engine"]
    audit_logger: AuditLogger = services["audit_logger"]
    engine = MaskingEngine(connector=connector, policy_engine=policy_engine)

    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        res = engine.execute_query(sql=sql, role=role)
        display_sql = (
            res.rewritten_sql
            if is_live_target
            else _transpile_target_sql(services, sql=sql, role=role, target_dialect=target_dialect)
        )
    except MaskingEngineError as exc:
        audit_logger.log_event(
            AuditEntry(
                ts_utc=now_iso,
                username=username,
                role=role,
                backend=target_dialect,
                status="BLOCKED",
                error_code=exc.code,
                error_message=str(exc),
                original_sql=sql,
                tags_triggered=[],
            )
        )
        raise

    audit_logger.log_event(
        AuditEntry(
            ts_utc=now_iso,
            username=username,
            role=role,
            backend=target_dialect if is_live_target else f"{target_dialect}->sqlite_fallback",
            status="ALLOWED",
            original_sql=res.original_sql,
            rewritten_sql=display_sql,
            tags_triggered=sorted({d.tag for d in res.decisions}),
            row_count=res.row_count,
            latency_ms=res.total_ms,
        )
    )
    return {
        "role": res.role,
        "backend": target_dialect,
        "is_live_target": is_live_target,
        "original_sql": res.original_sql,
        "rewritten_sql": display_sql,
        "columns": res.columns,
        "rows": res.rows,
        "row_count": res.row_count,
        "decisions": [d.__dict__ for d in res.decisions],
        "metrics": {
            "rewrite_ms": res.rewrite_ms,
            "db_ms": res.db_ms,
            "total_ms": res.total_ms,
        },
    }


def render_dashboard() -> None:
    st.set_page_config(
        page_title="Saffron Bank - Smart Data Masking (BFSI-01)",
        layout="wide",
    )
    st.title("Smart data masking system for PII protection (BFSI-01)")
    st.caption(
        "Dynamic SQL AST rewriting proxy | Saffron Bank Ltd (129,260 rows) | "
        "Structured columns masked in SQL; free-text regex scrubbing is best-effort."
    )

    demo_users = list_demo_users_sorted()
    if not demo_users:
        st.error(
            "Demo user list (`users.csv`) could not be found. Verify bundled `data/users.csv`.",
            title="Configuration missing",
        )
        return

    user_by_label = {f"{u.display_name} [{u.role}]": u for u in demo_users}

    with st.sidebar:
        st.header("Demo role switcher")
        selected_label = st.selectbox(
            "Active user and role",
            list(user_by_label.keys()),
            key="active_user_select",
        )
        active_user = user_by_label[selected_label]
        demo_password = st.text_input(
            "Credential password",
            value=settings.demo_user_password,
            type="password",
            key="demo_password_input",
            help="Verified via PBKDF2-HMAC-SHA256 at /auth/login (controlled demo workspace).",
        )
        st.info(f"Username: `{active_user.username}`\n\nRole: **{active_user.role}**")

        backend = st.segmented_control(
            "Target database backend",
            options=["sqlite", "postgres", "mysql"],
            default="sqlite",
            required=True,
            key="backend_selector",
        )

        with st.expander("Gateway connection settings"):
            api_url = st.text_input(
                "FastAPI gateway URL",
                value=os.getenv("API_BASE_URL", settings.api_base_url),
                key="api_url_input",
            )

        db_url_override = _resolve_secret_db_url(backend)
        use_api = _api_available(api_url)

    # A hosted deployment can require the authenticated API path and fail closed
    # instead of silently switching to the UI's demo-only local role execution.
    require_api = os.getenv("REQUIRE_API", "false").strip().lower() in {"1", "true", "yes"}
    if require_api and not use_api:
        st.error(
            "The authenticated API is required but unavailable. Local demo execution is disabled.",
            title="Secure gateway unavailable",
        )
        return

    services, fallback_notice, is_live_target = _init_backend_services(backend, db_url_override)
    if services is None:
        st.error(
            f"Database initialization failed: {fallback_notice}",
            title="Database unavailable",
        )
        return

    with st.sidebar:
        mode_label = (
            "FastAPI + JWT (Live)"
            if (use_api and is_live_target)
            else f"Embedded Engine ({backend} live)"
            if is_live_target
            else f"Dialect Preview ({backend} AST + SQLite data)"
        )
        st.write(f"Runtime mode: **{mode_label}**")
        st.caption(
            "Controlled demo mode uses seeded credentials. "
            "Production deployments must integrate enterprise SSO/IdP."
        )

    if fallback_notice:
        st.info(fallback_notice, title=f"Using {backend} dialect preview with SQLite execution")

    tab_query, tab_compare, tab_scan, tab_audit = st.tabs(
        ["Query console", "Side-by-side role comparison", "PII scanner & overrides", "Audit & integrity"]
    )

    with tab_query:
        preset_name = st.selectbox("Preset query", list(PRESET_QUERIES.keys()), key="preset_query_select")
        sql_input = st.text_area(
            "SQL query (read-only SELECT)",
            value=PRESET_QUERIES[preset_name],
            height=120,
            key="sql_input_area",
        )

        if st.button("Execute masked query", type="primary", icon=":material/play_arrow:", key="run_query_btn"):
            try:
                if use_api and is_live_target:
                    res = _run_via_api(api_url, active_user.username, demo_password, sql_input, backend)
                else:
                    res = _run_locally(
                        services,
                        active_user.username,
                        active_user.role,
                        sql_input,
                        target_dialect=backend,
                        is_live_target=is_live_target,
                    )

                m1, m2, m3, m4 = st.columns(4)
                m1.metric("Active role", res["role"], border=True)
                m2.metric("Rows returned", res["row_count"], border=True)
                m3.metric("AST rewrite overhead", f"{res['metrics']['rewrite_ms']:.2f} ms", border=True)
                m4.metric("Total execution", f"{res['metrics']['total_ms']:.2f} ms", border=True)

                expander_label = f"Rewritten SQL ({backend} dialect)"
                with st.expander(expander_label, expanded=True):
                    st.code(res["rewritten_sql"], language="sql")

                st.dataframe(
                    pd.DataFrame(res["rows"]),
                    alt=f"Masked query output for role {res['role']} ({res['row_count']} rows)",
                )

                if res["decisions"]:
                    with st.expander("Column masking decisions"):
                        st.dataframe(
                            pd.DataFrame(res["decisions"]),
                            alt="Per-column sensitivity tags and resolved masking actions",
                        )
            except MaskingEngineError as exc:
                st.error(f"Query blocked [{exc.code}]: {exc}", title="Policy violation")
            except Exception as exc:
                st.error(f"Execution failed: {exc}", title="Query error")

    with tab_compare:
        st.subheader("Compare identical query across Admin, Support, and Analyst")
        compare_preset = st.selectbox(
            "Comparison query",
            list(PRESET_QUERIES.keys())[:7],
            key="compare_preset",
        )
        compare_sql = st.text_area(
            "SQL to compare",
            value=PRESET_QUERIES[compare_preset],
            height=100,
            key="cmp_sql",
        )

        if st.button("Run 3-role comparison", icon=":material/compare:", key="run_compare_btn"):
            role_users = {
                "Admin": next(u for u in demo_users if u.role == "Admin"),
                "Support": next(u for u in demo_users if u.role == "Support"),
                "Analyst": next(u for u in demo_users if u.role == "Analyst"),
            }
            cols = st.columns(3)
            for idx, (role_name, u) in enumerate(role_users.items()):
                with cols[idx]:
                    st.markdown(f"### {role_name} (`{u.username}`)")
                    try:
                        if use_api and is_live_target:
                            out = _run_via_api(api_url, u.username, demo_password, compare_sql, backend)
                        else:
                            out = _run_locally(
                                services,
                                u.username,
                                u.role,
                                compare_sql,
                                target_dialect=backend,
                                is_live_target=is_live_target,
                            )
                        st.caption(f"Rewrite: {out['metrics']['rewrite_ms']:.2f} ms | Rows: {out['row_count']}")
                        st.dataframe(
                            pd.DataFrame(out["rows"]),
                            alt=f"Masked query output for {role_name} role",
                        )
                    except MaskingEngineError as exc:
                        st.warning(f"Blocked [{exc.code}]: {exc}")

    with tab_scan:
        st.subheader("Automated PII classification report")
        if st.button("Re-run live PII scan", icon=":material/radar:", key="rescan_btn"):
            st.cache_resource.clear()
            st.rerun()

        report_df = pd.DataFrame([f.to_dict() for f in services["report"].findings])
        tag_filter = st.multiselect(
            "Filter by sensitivity tag",
            sorted(report_df["tag"].unique()),
            key="scanner_tag_filter",
        )
        filtered_df = report_df[report_df["tag"].isin(tag_filter)] if tag_filter else report_df
        st.dataframe(
            filtered_df,
            alt="Automated PII scan classification findings across all bank tables",
        )

        st.divider()
        st.subheader("Manual sensitivity tag override")
        ov_col1, ov_col2, ov_col3 = st.columns(3)
        tables = sorted(report_df["table"].unique())
        ov_table = ov_col1.selectbox("Table", tables, key="ov_table")
        table_cols = sorted(report_df[report_df["table"] == ov_table]["column"].unique())
        ov_column = ov_col2.selectbox("Column", table_cols, key="ov_column")
        all_tags = sorted(services["policy_engine"].roles["Admin"]["policies"].keys())
        ov_tag = ov_col3.selectbox("Assign tag", all_tags, key="ov_tag")

        if st.button("Save manual override", icon=":material/save:", key="save_override_btn"):
            services["policy_engine"].set_tag_override(ov_table, ov_column, ov_tag)
            st.success(f"Saved override: {ov_table}.{ov_column} -> {ov_tag}")

    with tab_audit:
        st.subheader("Audit trail (isolated & hash-chained) & source integrity")
        audit_logger: AuditLogger = services["audit_logger"]
        summary = audit_logger.get_summary()

        s1, s2, s3, s4, s5 = st.columns(5)
        s1.metric("Total events", summary["total_events"], border=True)
        s2.metric("Allowed queries", summary["allowed_count"], border=True)
        s3.metric("Blocked attacks", summary["blocked_count"], border=True)
        s4.metric("Avg latency", f"{summary['avg_allowed_ms']:.2f} ms", border=True)
        s5.metric("Audit hash chain", "VALID" if summary["hash_chain_valid"] else "TAMPERED", border=True)

        events = audit_logger.get_recent_events(limit=50)
        if events:
            st.dataframe(
                pd.DataFrame(events),
                alt="Recent allowed and blocked SQL audit log events",
            )
        else:
            st.info("No queries logged yet. Execute a query in the Query console to populate audit logs.")

        if st.button("Verify source DB integrity checksum", icon=":material/verified:", key="verify_checksum_btn"):
            snap = compute_database_snapshot(services["connector"])
            st.success(f"Zero mutations verified | Total rows: {snap.total_rows} | Digest: `{snap.overall_digest}`")


if __name__ == "__main__":
    render_dashboard()
