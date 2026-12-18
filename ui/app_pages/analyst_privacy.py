"""Analyst Insights & Privacy ML Lab: k-anonymity, l-diversity, hierarchical generalization, and contextual NER."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from src.privacy.risk_metrics import apply_equivalence_suppression, evaluate_privacy_risk
from ui.shared import (
    api_request,
    execute_masked_query,
    fetch_policies,
    fetch_scan_report,
    get_current_authenticated_user,
)

user = get_current_authenticated_user()
if user is None:
    st.stop()

if user.role not in ("Analyst", "Admin"):
    st.error("Analyst or Admin role required to access the Privacy ML Lab.", title="Access restricted")
    st.stop()

st.caption(
    "Cohort insights, contextual high-precision PII discovery, hierarchical generalization, "
    "and equivalence partitioning (k-anonymity & l-diversity) risk evaluation."
)

tab_insights, tab_privacy, tab_scanner = st.tabs(
    ["Cohort insights", "Privacy ML lab (k-anonymity & l-diversity)", "Contextual NER & PII scanner"]
)

with tab_insights:
    st.subheader("Anonymized BFSI portfolio insights")
    if st.button("Refresh portfolio insights", icon=":material/insights:", key="ana_refresh_insights"):
        st.session_state.pop("ana_loan_summary", None)
        st.session_state.pop("ana_city_summary", None)

    if "ana_loan_summary" not in st.session_state:
        try:
            st.session_state["ana_loan_summary"] = execute_masked_query(
                sql=(
                    "SELECT loan_type, decision, COUNT(app_id) AS applications "
                    "FROM loan_applications GROUP BY loan_type, decision LIMIT 50"
                ),
                purpose="Analyst portfolio loan decision summary",
            )
            st.session_state["ana_city_summary"] = execute_masked_query(
                sql=(
                    "SELECT c.city, COUNT(DISTINCT c.customer_id) AS customers, "
                    "COUNT(a.account_no) AS accounts "
                    "FROM customers c LEFT JOIN accounts a ON c.customer_id = a.customer_id "
                    "GROUP BY c.city ORDER BY accounts DESC LIMIT 12"
                ),
                purpose="Analyst regional customer & account cohort",
            )
        except Exception as exc:
            st.error(f"Could not load insights: {exc}", title="Insights error")

    loan_res = st.session_state.get("ana_loan_summary")
    city_res = st.session_state.get("ana_city_summary")
    c1, c2 = st.columns(2)
    with c1:
        with st.container(border=True):
            st.markdown("**Loan decisions by product type**")
            if loan_res and loan_res["rows"]:
                loan_df = pd.DataFrame(loan_res["rows"])
                wide_loan = (
                    loan_df.pivot(index="loan_type", columns="decision", values="applications")
                    .fillna(0)
                    .reset_index()
                )
                st.echarts_chart(
                    {
                        "legend": {},
                        "tooltip": {"trigger": "axis"},
                        "dataset": {"source": wide_loan},
                        "xAxis": {"type": "category"},
                        "yAxis": {"type": "value"},
                        "series": [
                            {"type": "bar", "name": col, "encode": {"x": "loan_type", "y": col}}
                            for col in wide_loan.columns[1:]
                        ],
                    },
                    height=300,
                    alt="Loan applications grouped by product type and decision",
                )
    with c2:
        with st.container(border=True):
            st.markdown("**Top cities by masked customer & account volume**")
            if city_res and city_res["rows"]:
                city_df = pd.DataFrame(city_res["rows"])
                st.echarts_chart(
                    {
                        "legend": {},
                        "tooltip": {"trigger": "axis"},
                        "dataset": {"source": city_df},
                        "xAxis": {"type": "category"},
                        "yAxis": {"type": "value"},
                        "series": [
                            {"type": "bar", "name": "Customers", "encode": {"x": "city", "y": "customers"}},
                            {"type": "bar", "name": "Accounts", "encode": {"x": "city", "y": "accounts"}},
                        ],
                    },
                    height=300,
                    alt="Customer and account counts across top cities",
                )

with tab_privacy:
    st.subheader("Equivalence partitioning, hierarchical generalization & l-diversity")
    p_col1, p_col2, p_col3, p_col4 = st.columns(4, vertical_alignment="bottom")
    target_table = p_col1.selectbox(
        "Target table",
        options=["customers", "loan_applications", "accounts"],
        key="priv_table_select",
    )
    target_k = p_col2.slider("Target k-anonymity", min_value=2, max_value=25, value=5, key="priv_target_k")
    apply_gen = p_col3.toggle("Apply hierarchical generalization", value=True, key="priv_apply_gen")
    run_priv = p_col4.button("Run risk analysis", type="primary", icon=":material/science:", key="priv_run_btn")

    TABLE_SPECS = {
        "customers": (
            "SELECT city, pincode, gender, dob_dt, occupation FROM customers LIMIT 1000",
            ["city", "pincode", "gender"],
            "occupation",
            {"pincode": "prefix_3", "dob_dt": "year_only"},
        ),
        "loan_applications": (
            "SELECT loan_type, declared_income_inr, credit_score, decision FROM loan_applications LIMIT 1000",
            ["loan_type", "declared_income_inr"],
            "decision",
            {"declared_income_inr": "numeric_band"},
        ),
        "accounts": (
            "SELECT acct_type, branch_code, curr_bal, acct_status FROM accounts LIMIT 1000",
            ["acct_type", "branch_code"],
            "acct_status",
            {"curr_bal": "numeric_band"},
        ),
    }

    if run_priv or "priv_last_report" not in st.session_state:
        sql_q, qis, sens_col, gen_map = TABLE_SPECS[target_table]
        try:
            q_res = execute_masked_query(sql=sql_q, purpose="Equivalence partitioning privacy assessment")
            active_gen = gen_map if apply_gen else {}
            risk = evaluate_privacy_risk(
                rows=q_res["rows"],
                quasi_identifiers=qis,
                sensitive_column=sens_col,
                target_k=int(target_k),
                generalize_map=active_gen,
            )
            suppressed = apply_equivalence_suppression(
                rows=q_res["rows"][:200],
                quasi_identifiers=qis,
                target_k=int(target_k),
                generalize_map=active_gen,
            )
            st.session_state["priv_last_report"] = risk.to_dict()
            st.session_state["priv_last_preview"] = suppressed[:30]
        except Exception as exc:
            st.error(f"Privacy evaluation failed: {exc}", title="Privacy lab error")

    rep = st.session_state.get("priv_last_report")
    if rep:
        with st.container(horizontal=True):
            st.metric("Privacy grade", rep["privacy_grade"], border=True)
            st.metric("Min k achieved", f"{rep['min_k']} / {rep['target_k']}", border=True)
            st.metric("Min l-diversity", str(rep["min_l_diversity"]), border=True)
            st.metric("Prosecutor re-ID risk", f"{rep['prosecutor_risk_pct']:.2f}%", border=True)
            st.metric("Suppression rate", f"{rep['suppression_rate_pct']:.2f}%", border=True)

        sc_df = pd.DataFrame(rep.get("smallest_classes", []))
        if not sc_df.empty:
            st.markdown("**Smallest equivalence classes (highest re-identification exposure)**")
            st.dataframe(
                sc_df,
                hide_index=True,
                alt="Smallest equivalence classes with k-size and l-diversity metrics",
            )
        prev_df = pd.DataFrame(st.session_state.get("priv_last_preview", []))
        if not prev_df.empty:
            st.markdown("**Generalized & k-suppressed output preview**")
            st.dataframe(
                prev_df,
                height=240,
                hide_index=True,
                alt="Dataset preview after hierarchical generalization and k-anonymity suppression",
            )

with tab_scanner:
    st.subheader("Contextual NER & pattern-based PII discovery")
    if st.button("Re-run live PII + contextual scan", icon=":material/radar:", key="ana_rescan_btn"):
        report = fetch_scan_report(force_rescan=True)
    else:
        report = fetch_scan_report(force_rescan=False)

    report_df = pd.DataFrame(report.get("findings", []))
    if not report_df.empty:
        tag_filter = st.multiselect(
            "Filter by sensitivity tag",
            sorted(report_df["tag"].unique()),
            key="scanner_tag_filter",
        )
        filtered = report_df[report_df["tag"].isin(tag_filter)] if tag_filter else report_df
        st.dataframe(
            filtered,
            hide_index=True,
            alt="PII discovery findings with contextual precision and entropy scores",
        )

        st.divider()
        st.subheader("Manual sensitivity tag override (Admin only)")
        policies_data = fetch_policies()
        all_tags = sorted(policies_data["roles"]["Admin"]["policies"].keys())
        ov1, ov2, ov3 = st.columns(3)
        ov_table = ov1.selectbox("Table", sorted(report_df["table"].unique()), key="ov_table")
        ov_cols = sorted(report_df[report_df["table"] == ov_table]["column"].unique())
        ov_column = ov2.selectbox("Column", ov_cols, key="ov_column")
        ov_tag = ov3.selectbox("Assign tag", all_tags, key="ov_tag")

        can_override = user.role == "Admin"
        if not can_override:
            st.info("Only an authenticated Admin can save manual sensitivity tag overrides.")
        if st.button(
            "Save manual override",
            icon=":material/save:",
            key="save_override_btn",
            disabled=not can_override,
        ):
            if st.session_state.get("use_api"):
                api_request(
                    st.session_state["api_url"],
                    st.session_state["auth_token"],
                    "PUT",
                    "/policies/override",
                    json={"table": ov_table, "column": ov_column, "tag": ov_tag},
                )
            else:
                from ui.shared import get_embedded_stores
                get_embedded_stores()["policy_engine"].set_tag_override(ov_table, ov_column, ov_tag)
            st.success(f"Saved override: {ov_table}.{ov_column} -> {ov_tag}")
            st.rerun()
