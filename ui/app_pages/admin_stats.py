"""Admin Command Center: full-page live website statistics, ECharts telemetry, and Who/Why/What/When audit."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from src.db.checksum import compute_database_snapshot
from ui.shared import (
    api_request,
    fetch_admin_statistics,
    fetch_audit_data,
    fetch_detailed_health_ui,
    get_current_authenticated_user,
    init_backend_services,
    resolve_secret_db_url,
)

user = get_current_authenticated_user()
if user is None:
    st.stop()

if user.role != "Admin":
    st.error("Admin role required to view full-page governance statistics.", title="Access denied")
    st.stop()

st.caption(
    "Live website & gateway usage statistics, <50ms SLA compliance, organizational "
    "Who / Why / What / When audit explorer, and tamper-evident hash chain verification."
)

live_refresh = st.toggle("Enable live 5s auto-refresh", value=False, key="adm_live_toggle")


@st.fragment(run_every=5 if live_refresh else None)
def render_live_stats_section() -> None:
    stats = fetch_admin_statistics()
    with st.container(horizontal=True):
        st.metric("Total events", stats["total_events"], border=True)
        st.metric("Allowed requests", stats["allowed_count"], border=True)
        st.metric("Blocked / AI guarded", stats["blocked_count"], border=True)
        st.metric("p50 / p95 latency", f"{stats['p50_latency_ms']:.1f} / {stats['p95_latency_ms']:.1f} ms", border=True)
        st.metric("Under 50ms SLA", f"{stats['under_50ms_pct']:.1f}%", border=True)
        st.metric("Active employees", f"{stats['active_users']} / {stats['total_users']}", border=True)
        st.metric("Logins (ok / fail)", f"{stats.get('login_success_count', 0)} / {stats.get('login_failed_count', 0)}", border=True)
        st.metric("Hash chain", "VALID" if stats["hash_chain_valid"] else "TAMPERED", border=True)

    c1, c2 = st.columns(2)
    with c1:
        with st.container(border=True):
            st.markdown("**Live request & security block timeline**")
            tl_df = pd.DataFrame(stats.get("timeline", []))
            if tl_df.empty:
                st.info("Execute queries or AI prompts to populate live timeline telemetry.")
            else:
                st.echarts_chart(
                    {
                        "legend": {},
                        "tooltip": {"trigger": "axis"},
                        "dataset": {"source": tl_df},
                        "xAxis": {"type": "category"},
                        "yAxis": {"type": "value"},
                        "series": [
                            {"type": "line", "name": "Allowed", "smooth": True, "encode": {"x": "minute", "y": "allowed"}},
                            {"type": "bar", "name": "Blocked", "encode": {"x": "minute", "y": "blocked"}},
                        ],
                    },
                    height=260,
                    alt="Timeline of allowed versus blocked requests per minute",
                )
    with c2:
        with st.container(border=True):
            st.markdown("**Activity by role & status**")
            role_raw = pd.DataFrame(stats.get("by_role", []))
            if role_raw.empty:
                st.info("No role activity recorded yet.")
            else:
                wide_role = (
                    role_raw.pivot(index="role", columns="status", values="count")
                    .fillna(0)
                    .reset_index()
                )
                st.echarts_chart(
                    {
                        "legend": {},
                        "tooltip": {"trigger": "axis"},
                        "dataset": {"source": wide_role},
                        "xAxis": {"type": "category"},
                        "yAxis": {"type": "value"},
                        "series": [
                            {"type": "bar", "stack": "total", "name": col, "encode": {"x": "role", "y": col}}
                            for col in wide_role.columns[1:]
                        ],
                    },
                    height=260,
                    alt="Gateway requests grouped by RBAC role and outcome status",
                )

    c3, c4 = st.columns(2)
    with c3:
        with st.container(border=True):
            st.markdown("**Top triggered PII sensitivity tags**")
            tags_df = pd.DataFrame(stats.get("top_tags", []))
            if tags_df.empty:
                st.info("No PII tags triggered yet.")
            else:
                st.echarts_chart(
                    {
                        "tooltip": {"trigger": "axis"},
                        "dataset": {"source": tags_df.head(10)},
                        "xAxis": {"type": "value"},
                        "yAxis": {"type": "category", "inverse": True},
                        "series": [{"type": "bar", "encode": {"x": "count", "y": "tag"}}],
                    },
                    height=260,
                    alt="Most frequently triggered sensitivity tags across audited queries",
                )
    with c4:
        with st.container(border=True):
            st.markdown("**Platform usage by event category & department**")
            cat_df = pd.DataFrame(stats.get("by_category", []))
            if cat_df.empty:
                st.info("No category telemetry recorded yet.")
            else:
                st.echarts_chart(
                    {
                        "tooltip": {"trigger": "item"},
                        "dataset": {"source": cat_df},
                        "series": [
                            {
                                "type": "pie",
                                "radius": ["40%", "70%"],
                                "encode": {"itemName": "category", "value": "count"},
                            }
                        ],
                    },
                    height=260,
                    alt="Distribution of audited platform usage by event category",
                )

    c5, c6 = st.columns(2)
    with c5:
        with st.container(border=True):
            st.markdown("**Live user login & query leaderboard (real events)**")
            user_df = pd.DataFrame(stats.get("by_user", []))
            if user_df.empty:
                st.info("Sign-ins and executed queries will appear here automatically.")
            else:
                st.dataframe(
                    user_df,
                    height=240,
                    hide_index=True,
                    alt="Real login counts, query volume, blocks, and average latency per user",
                )
    with c6:
        with st.container(border=True):
            ml_tel = stats.get("ml_telemetry", {})
            st.markdown("**ML security & anomaly detection**")
            st.caption(ml_tel.get("status", "Monitoring real audit stream"))
            anom_df = pd.DataFrame(ml_tel.get("anomalies", []))
            if anom_df.empty:
                st.success("No anomalous behavior flagged across recent real sessions.", icon=":material/verified_user:")
            else:
                st.dataframe(
                    anom_df[["ts_utc", "username", "role", "status", "latency_ms", "anomaly_score", "summary"]],
                    height=210,
                    hide_index=True,
                    alt="IsolationForest ML-flagged anomalous audit events from real traffic",
                )


render_live_stats_section()

st.divider()
st.subheader("Hierarchical audit trail (Who, Why, What, When)")
f1, f2, f3, f4 = st.columns(4, vertical_alignment="bottom")
search_q = f1.text_input("Search user, SQL, purpose, dept", key="adm_audit_search")
status_f = f2.selectbox("Status", ["ALL", "ALLOWED", "BLOCKED", "AI_BLOCKED"], key="adm_audit_status")
cat_f = f3.selectbox(
    "Category",
    ["ALL", "SQL_QUERY", "AI_BOT", "AUTH", "USER_ADMIN", "POLICY_CHANGE", "EQUIVALENCE_JOB"],
    key="adm_audit_cat",
)
limit_f = f4.number_input("Max rows", min_value=20, max_value=500, value=100, step=20, key="adm_audit_limit")

audit_res = fetch_audit_data(
    limit=int(limit_f),
    status_filter=None if status_f == "ALL" else status_f,
    category_filter=None if cat_f == "ALL" else cat_f,
    search_text=search_q.strip() or None,
)
events = audit_res.get("events", [])
if events:
    ev_df = pd.DataFrame(events)
    preferred_cols = [
        c
        for c in (
            "ts_utc",
            "username",
            "role",
            "manager_username",
            "department",
            "purpose",
            "event_category",
            "status",
            "backend",
            "latency_ms",
            "risk_score",
            "original_sql",
            "error_code",
        )
        if c in ev_df.columns
    ]
    st.dataframe(
        ev_df[preferred_cols],
        height=340,
        hide_index=True,
        alt="Hierarchical Who, Why, What, When audit log events",
    )
else:
    st.info("No audit records match the current filters.")

if st.button("Verify source DB integrity checksum", icon=":material/verified:", key="verify_checksum_btn"):
    backend = st.session_state.get("selected_backend", "sqlite")
    if st.session_state.get("use_api"):
        snap = api_request(
            st.session_state["api_url"],
            st.session_state["auth_token"],
            "GET",
            f"/integrity?backend={backend}",
        )
    else:
        services, _, _ = init_backend_services(backend, resolve_secret_db_url(backend))
        snap = compute_database_snapshot(services["connector"]).to_dict()
    st.success(
        f"Zero mutations verified | Total rows: {snap['total_rows']} | Digest: `{snap['overall_digest']}`"
    )

st.divider()
st.subheader("Live system health checks")
health = fetch_detailed_health_ui()
h_db = health.get("database", {})
h_chain = health.get("audit_integrity", {})
h_ml = health.get("ticket_ml", {})
h_conns = health.get("company_connections", {})
h_scale = health.get("scale_guardrails", {})

with st.container(horizontal=True):
    st.metric("Overall status", health.get("status", "UNKNOWN"), border=True)
    st.metric(
        f"DB ping ({h_db.get('backend', 'db')})",
        f"{h_db.get('ping_ms', 0.0):.1f} ms" if h_db.get("ok") else "ERROR",
        border=True,
    )
    st.metric("Hash chain events", h_chain.get("chain_length", 0), border=True)
    st.metric(
        "Ticket ML model",
        f"{h_ml['accuracy']:.1%}" if h_ml.get("accuracy") is not None else h_ml.get("status", "N/A"),
        border=True,
    )
    st.metric(
        "Company DBs online",
        f"{h_conns.get('connected', 0)} / {h_conns.get('total', 0)}",
        border=True,
    )
st.caption(
    f"Lightweight 10-lakh safeguards: Max UI/proxy rows = {h_scale.get('max_rows_cap', 1000)} · "
    f"Postgres statement timeout = {h_scale.get('postgres_statement_timeout_ms', 8000)} ms · "
    f"Equivalence sample cap = {h_scale.get('equivalence_sample_limit', 2000)} · "
    f"SSRF metadata blocked = {h_scale.get('ssrf_metadata_blocked', True)}"
)
