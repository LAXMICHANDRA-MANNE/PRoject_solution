"""About & architecture page explaining problem statement BFSI-01, RBAC policy matrix, and benchmarks."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from ui.components.roadmap import render_hero_banner
from ui.shared import get_current_authenticated_user

user = get_current_authenticated_user()
if user is None:
    st.stop()

st.caption(
    "Architecture, root causes resolved for Saffron Bank Ltd (BFSI-01), role-based masking "
    "matrix, and measured verification snapshot."
)

render_hero_banner(
    eyebrow="About the platform · BFSI-01",
    headline="One database-agnostic security & analytics proxy without duplicating bank tables",
    subheadline=(
        "Built for Saffron Bank Ltd to eliminate raw PII leakage across support and analytics teams, "
        "catch obfuscated columns like loan_applications.col_7, and deliver governed ticket intelligence."
    ),
    badges=[
        "SQLite · PostgreSQL · MySQL",
        "sqlglot AST Rewriting",
        "PBKDF2 + HS256 JWT",
        "SHA-256 Hash-Chained Audit",
    ],
)

st.subheader("Core problems we resolve", icon=":material/verified_user:")
with st.grid(3):
    with st.container(border=True, height="stretch"):
        st.badge("P1 · Access Isolation", icon=":material/lock:", color="red")
        st.markdown("**No role-based column control**")
        st.write(
            "Support agents and analysts querying shared operational tables previously saw raw Aadhaar, "
            "PAN, card numbers, and balances. Every column now resolves through Deny-by-Default RBAC."
        )
    with st.container(border=True, height="stretch"):
        st.badge("P2 · Hidden & Free-Text PII", icon=":material/visibility_off:", color="orange")
        st.markdown("**Obfuscated columns & inline notes**")
        st.write(
            "Ambiguous columns (loan_applications.col_7, customers.pita_nm) and unstructured ticket text "
            "leaked PANs, phones, and cards. Non-null value sampling + inline scrubbing close both gaps."
        )
    with st.container(border=True, height="stretch"):
        st.badge("P3 · Drift & Inference", icon=":material/security:", color="blue")
        st.markdown("**Hardcoded masking drift & SQL probing**")
        st.write(
            "Externalized YAML rules + AST rewriting protect SQLite, Postgres, and MySQL uniformly "
            "while blocking WHERE/LIKE/SUBSTR/ORDER BY inference probes before execution."
        )

st.subheader("Role-based masking policy matrix", icon=":material/table_chart:")
matrix_df = pd.DataFrame(
    [
        {
            "Sensitivity tag": "PII_CARD (card_no)",
            "Admin": "RAW (4111222233331111)",
            "Support": "PARTIAL (4111-XXXX-XXXX-1111)",
            "Analyst": "HASH (tok_... deterministic)",
        },
        {
            "Sensitivity tag": "PII_GOV_ID (pan_no, aadhaar_no, col_7)",
            "Admin": "RAW",
            "Support": "PARTIAL (XXXXX234F / XXXX-XXXX-9946)",
            "Analyst": "HASH (joinable pseudonym)",
        },
        {
            "Sensitivity tag": "PII_CONTACT (mob_no, emailid, addr)",
            "Admin": "RAW",
            "Support": "PARTIAL (XXXXXX3210 / ra***@example)",
            "Analyst": "HASH (tok_...)",
        },
        {
            "Sensitivity tag": "FINANCIAL_CONFIDENTIAL (curr_bal, income)",
            "Admin": "RAW",
            "Support": "REDACT ([REDACTED])",
            "Analyst": "REDACT ([REDACTED])",
        },
        {
            "Sensitivity tag": "TEXT_EMBEDDED_PII (ticket_text, kyc_meta)",
            "Admin": "RAW",
            "Support": "SCRUB_TEXT (partial inline masks)",
            "Analyst": "SCRUB_TEXT (tokenized inline masks)",
        },
        {
            "Sensitivity tag": "PUBLIC_NON_PII (category, branch_code, status)",
            "Admin": "RAW",
            "Support": "RAW",
            "Analyst": "RAW",
        },
        {
            "Sensitivity tag": "UNKNOWN (unclassified columns)",
            "Admin": "RAW",
            "Support": "DENY ([DENIED_BY_POLICY])",
            "Analyst": "DENY ([DENIED_BY_POLICY])",
        },
    ]
)
st.dataframe(
    matrix_df,
    hide_index=True,
    alt="Comparison of masking actions across Admin, Support, and Analyst roles by sensitivity tag",
)

st.subheader("Measured verification snapshot", icon=":material/speed:")
bench_df = pd.DataFrame(
    [
        {"Capability": "PII Discovery (120 columns)", "Measured result": "F1 1.00 (45 sensitive, 75 public)", "Scope & caveat": "Evaluated on bundled synthetic Saffron Bank schema"},
        {"Capability": "Proxy Latency (100k transactions)", "Measured result": "7.82 ms max median added overhead", "Scope & caveat": "Local SQLite benchmark; under 50ms target"},
        {"Capability": "Ticket Category Classifier (17 classes)", "Measured result": "100.0% accuracy · 1.000 macro F1", "Scope & caveat": "600 held-out synthetic tickets vs 10.8% baseline"},
        {"Capability": "Query & Web Security Suite", "Measured result": "59 automated pytest checks passing", "Scope & caveat": "Covers SQLi, inference probes, CORS, XSS/CSV, JWT, RBAC"},
    ]
)
st.dataframe(
    bench_df,
    hide_index=True,
    alt="Prototype verification snapshot across PII discovery, latency, ticket ML, and security tests",
)
