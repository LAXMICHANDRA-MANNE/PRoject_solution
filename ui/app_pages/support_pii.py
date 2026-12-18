"""Support operations workspace: PII-level detections, masked account/loan lookup, and NLP ticket sentiment."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from src.engine import MaskingEngineError
from src.nlp.analyzer import analyze_table_sentiment
from ui.shared import execute_masked_query, fetch_scan_report, get_current_authenticated_user

user = get_current_authenticated_user()
if user is None:
    st.stop()

st.caption(
    "Customer support PII-level detections across accounts, cards, and loan applications, "
    "paired with PII-scrubbed NLP sentiment and escalation triage."
)

scan_report = fetch_scan_report()
findings_df = pd.DataFrame(scan_report.get("findings", []))

# Top Support KPI row
pii_cols = len(findings_df[findings_df["tag"] != "PUBLIC_NON_PII"]) if not findings_df.empty else 0
card_gov_cols = (
    len(findings_df[findings_df["tag"].isin(["PII_CARD", "PII_GOV_ID"])])
    if not findings_df.empty
    else 0
)
text_pii_cols = (
    len(findings_df[findings_df["tag"] == "TEXT_EMBEDDED_PII"])
    if not findings_df.empty
    else 0
)

with st.container(horizontal=True):
    st.metric("Protected PII columns", pii_cols, border=True)
    st.metric("High-risk Card & Gov ID cols", card_gov_cols, border=True)
    st.metric("Free-text scrubbed cols", text_pii_cols, border=True)
    st.metric("Your RBAC scope", user.role, border=True)

st.subheader("Quick masked entity lookup (Accounts, Loans & Cards)")
lookup_col1, lookup_col2, lookup_col3 = st.columns([2, 1, 1], vertical_alignment="bottom")
entity_domain = lookup_col1.segmented_control(
    "BFSI domain",
    options=["Accounts", "Loan Applications", "Cards", "KYC Records"],
    default="Accounts",
    required=True,
    key="sup_entity_domain",
)
limit_rows = lookup_col2.number_input(
    "Row limit",
    min_value=5,
    max_value=100,
    value=15,
    step=5,
    key="sup_row_limit",
)
run_lookup = lookup_col3.button(
    "Inspect masked records",
    type="primary",
    icon=":material/search:",
    key="sup_run_lookup",
)

DOMAIN_SQL = {
    "Accounts": "SELECT account_no, customer_id, acct_type, branch_code, ifsc, curr_bal, acct_status FROM accounts",
    "Loan Applications": "SELECT app_id, customer_id, loan_type, declared_income_inr, credit_score, col_7, decision FROM loan_applications",
    "Cards": "SELECT card_ref, linked_acct, card_no, name_on_card, card_type, card_status, credit_limit FROM cards",
    "KYC Records": "SELECT kyc_id, customer_id, pan_no, aadhaar_no, kyc_status, kyc_meta FROM kyc_records",
}

if run_lookup or "sup_last_lookup" not in st.session_state:
    try:
        sql = f"{DOMAIN_SQL[entity_domain]} LIMIT {int(limit_rows)}"
        st.session_state["sup_last_lookup"] = execute_masked_query(
            sql=sql,
            purpose=f"Support {entity_domain} verification",
        )
    except MaskingEngineError as exc:
        st.error(f"Blocked [{exc.code}]: {exc}", title="Policy violation")

lookup_res = st.session_state.get("sup_last_lookup")
if lookup_res:
    st.caption(
        f"Executed in {lookup_res['metrics']['total_ms']:.2f} ms | "
        f"Role: {lookup_res['role']} | Sensitive values masked automatically."
    )
    st.dataframe(
        pd.DataFrame(lookup_res["rows"]),
        hide_index=True,
        alt=f"Masked {entity_domain} verification table for {lookup_res['role']}",
    )

st.divider()
st.subheader("NLP ticket sentiment & urgent escalation detector")
if st.button(
    "Analyze support tickets (PII-scrubbed NLP)",
    icon=":material/psychology:",
    key="sup_run_nlp_btn",
):
    try:
        t_res = execute_masked_query(
            sql="SELECT ticket_id, customer_id, category, priority, ticket_text, notes FROM support_tickets LIMIT 30",
            purpose="Support ticket sentiment triage",
        )
        st.session_state["sup_nlp_report"] = analyze_table_sentiment(
            t_res["rows"], text_column="ticket_text"
        )
    except Exception as exc:
        st.error(f"Sentiment analysis failed: {exc}", title="NLP error")

nlp_rep = st.session_state.get("sup_nlp_report")
if nlp_rep:
    dist = nlp_rep["distribution"]
    c_left, c_right = st.columns([1, 2])
    with c_left:
        st.metric("Tickets analyzed", nlp_rep["total_analyzed"], border=True)
        st.metric("Avg sentiment polarity", f"{nlp_rep['avg_polarity']:+.2f}", border=True)
        dist_df = pd.DataFrame(
            [{"sentiment": k, "count": v} for k, v in dist.items()]
        )
        st.echarts_chart(
            {
                "tooltip": {"trigger": "item"},
                "dataset": {"source": dist_df},
                "series": [
                    {
                        "type": "pie",
                        "radius": ["45%", "72%"],
                        "encode": {"itemName": "sentiment", "value": "count"},
                    }
                ],
            },
            height=240,
            alt="Distribution of PII-scrubbed support ticket sentiments",
        )
    with c_right:
        st.dataframe(
            pd.DataFrame(nlp_rep["rows"])[
                ["ticket_id", "category", "priority", "sentiment", "polarity", "urgency_score", "nlp_cues", "ticket_text"]
            ],
            height=340,
            hide_index=True,
            alt="Support tickets enriched with PII-scrubbed sentiment and urgency scores",
        )
