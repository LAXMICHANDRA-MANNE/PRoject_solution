"""Multi-Compatible Company Database Connections & Equivalence Job Manager."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from ui.shared import (
    api_request,
    get_current_authenticated_user,
    get_embedded_stores,
    init_backend_services,
    resolve_secret_db_url,
)

user = get_current_authenticated_user()
if user is None:
    st.stop()

if user.role not in ("Admin", "Analyst"):
    st.error("Admin or Analyst role required for Company DB & Equivalence Jobs.", title="Access denied")
    st.stop()

st.caption(
    "Connect external company databases (encrypted DSNs at rest, strictly read-only sessions) "
    "and schedule or run PII discovery + k-anonymity / l-diversity equivalence jobs."
)

use_api = bool(st.session_state.get("use_api", False))
api_url = st.session_state.get("api_url", "")
token = st.session_state.get("auth_token", "")
backend = st.session_state.get("selected_backend", "sqlite")

if user.role == "Admin":
    st.subheader("Registered company databases (Encrypted at rest)")
    with st.expander("Register new company database connection", expanded=False):
        with st.form("register_company_db_form"):
            c1, c2 = st.columns([2, 1])
            db_name = c1.text_input("Connection name", placeholder="e.g. Core Banking Read-Replica")
            db_dialect = c2.selectbox("Dialect", options=["postgres", "mysql", "sqlite"])
            db_dsn = st.text_input(
                "SQLAlchemy DSN (encrypted before storage)",
                type="password",
                placeholder="postgresql+psycopg2://readonly_user:pass@host:5432/company_db",
            )
            reg_btn = st.form_submit_button("Save & encrypt connection", type="primary")
        if reg_btn:
            try:
                if use_api:
                    api_request(
                        api_url,
                        token,
                        "POST",
                        "/admin/connections",
                        json={"name": db_name, "backend": db_dialect, "dsn": db_dsn},
                    )
                else:
                    get_embedded_stores()["connections_registry"].register_connection(
                        name=db_name,
                        backend=db_dialect,
                        dsn=db_dsn,
                        created_by=user.username,
                    )
                st.success(f"Registered encrypted connection **{db_name}**.")
                st.rerun()
            except Exception as exc:
                st.error(f"Registration failed: {exc}")

    if use_api:
        conns = api_request(api_url, token, "GET", "/admin/connections").get("connections", [])
    else:
        conns = [c.to_dict() for c in get_embedded_stores()["connections_registry"].list_connections()]

    if conns:
        st.dataframe(
            pd.DataFrame(conns),
            hide_index=True,
            alt="Registered company database connections with redacted credentials",
        )
        t1, t2, t3 = st.columns([2, 1, 1], vertical_alignment="bottom")
        chosen_cid = t1.selectbox(
            "Select connection",
            options=[c["conn_id"] for c in conns],
            format_func=lambda cid: next(f"{c['name']} ({c['backend']})" for c in conns if c["conn_id"] == cid),
            key="cdb_selected_cid",
        )
        if t2.button("Test read-only ping", icon=":material/cable:", key="cdb_test_btn"):
            if use_api:
                res = api_request(api_url, token, "POST", f"/admin/connections/{chosen_cid}/test")
                st.info(f"Status: {res['connection']['last_status']} | Tables: {res['connection']['table_count']}")
            else:
                res = get_embedded_stores()["connections_registry"].test_connection(chosen_cid).to_dict()
                st.info(f"Status: {res['last_status']} | Tables: {res['table_count']}")
        if t3.button("Remove connection", icon=":material/delete:", key="cdb_del_btn"):
            if use_api:
                api_request(api_url, token, "DELETE", f"/admin/connections/{chosen_cid}")
            else:
                get_embedded_stores()["connections_registry"].delete_connection(chosen_cid)
            st.rerun()
    else:
        st.info("No external company DB connections registered yet. Using default workspace backend.")

    st.divider()

st.subheader("Equivalence partitioning & PII discovery jobs")
conn_options = ["(Workspace Default DB)"]
if user.role == "Admin":
    if use_api:
        conns_for_jobs = api_request(api_url, token, "GET", "/admin/connections").get("connections", [])
    else:
        conns_for_jobs = [c.to_dict() for c in get_embedded_stores()["connections_registry"].list_connections()]
    conn_options.extend([c["conn_id"] for c in conns_for_jobs])

with st.form("run_equiv_job_form"):
    j1, j2, j3 = st.columns(3)
    target_conn = j1.selectbox("Target database", options=conn_options)
    target_tbl = j2.text_input("Table name", value="customers")
    target_k = j3.number_input("Minimum k threshold", min_value=2, max_value=50, value=5)
    j4, j5 = st.columns(2)
    qis_str = j4.text_input("Quasi-identifiers (comma-separated)", value="city, pincode, gender")
    sens_col = j5.text_input("Sensitive column (for l-diversity)", value="occupation")
    run_job_btn = st.form_submit_button("Run equivalence & PII job", type="primary")

if run_job_btn:
    qis_list = [x.strip() for x in qis_str.split(",") if x.strip()]
    conn_id = None if target_conn == "(Workspace Default DB)" else target_conn
    gen_defaults = {"pincode": "prefix_3", "dob_dt": "year_only", "curr_bal": "numeric_band", "declared_income_inr": "numeric_band"}
    try:
        if use_api:
            job_out = api_request(
                api_url,
                token,
                "POST",
                "/jobs/equivalence",
                json={
                    "table_name": target_tbl.strip(),
                    "quasi_identifiers": qis_list,
                    "sensitive_column": sens_col.strip() or None,
                    "target_k": int(target_k),
                    "generalize_map": gen_defaults,
                    "backend": backend,
                    "connection_id": conn_id,
                },
            )
        else:
            stores = get_embedded_stores()
            if conn_id:
                connector = stores["connections_registry"].build_connector(conn_id)
                t_name = conn_id
            else:
                services, _, _ = init_backend_services(backend, resolve_secret_db_url(backend))
                connector = services["connector"]
                t_name = backend
            try:
                job_out = stores["job_runner"].run_job(
                    connector,
                    target_name=t_name,
                    table_name=target_tbl.strip(),
                    quasi_identifiers=qis_list,
                    sensitive_column=sens_col.strip() or None,
                    target_k=int(target_k),
                    generalize_map=gen_defaults,
                    created_by=user.username,
                ).to_dict()
            finally:
                if conn_id:
                    connector.close()
        st.success(
            f"Job `{job_out['job_id']}` completed in {job_out['duration_ms']:.1f} ms | "
            f"Grade **{job_out['privacy_grade']}** | min_k={job_out['min_k']} | "
            f"Prosecutor risk={job_out['prosecutor_risk_pct']:.2f}%"
        )
    except Exception as exc:
        st.error(f"Job failed: {exc}")

if use_api:
    jobs = api_request(api_url, token, "GET", "/jobs/equivalence").get("jobs", [])
else:
    jobs = [j.to_dict() for j in get_embedded_stores()["job_runner"].list_jobs(limit=25)]

if jobs:
    jobs_df = pd.DataFrame(
        [
            {
                "job_id": j["job_id"],
                "target": j["target_name"],
                "table": j["table_name"],
                "grade": j["privacy_grade"],
                "min_k": j["min_k"],
                "target_k": j["target_k"],
                "min_l": j["min_l_diversity"],
                "reid_risk_pct": j["prosecutor_risk_pct"],
                "pii_cols": j["pii_columns_found"],
                "duration_ms": j["duration_ms"],
                "created_by": j["created_by"],
                "created_at": j["created_at"],
            }
            for j in jobs
        ]
    )
    st.dataframe(
        jobs_df,
        hide_index=True,
        alt="Completed equivalence partitioning and PII discovery jobs",
    )
