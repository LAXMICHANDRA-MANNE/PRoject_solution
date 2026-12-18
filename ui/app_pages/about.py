"""Minimalist About & architecture reference: problems resolved, RBAC matrix, and benchmarks."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from ui.shared import get_current_authenticated_user

user = get_current_authenticated_user()
if user is None:
    st.stop()

st.caption(
    "Database-agnostic dynamic data masking, PII discovery, and support ticket analytics for Saffron Bank (BFSI-01)."
)

st.subheader("Problems resolved")
with st.grid(3):
    with st.container(border=True, height="stretch"):
        st.markdown("**P1 · Role isolation**")
        st.caption(
            "Separates Admin, Support, and Analyst visibility at SQL execution time via Deny-by-Default RBAC "
            "without duplicating bank tables."
        )
    with st.container(border=True, height="stretch"):
        st.markdown("**P2 · Hidden & free-text PII**")
        st.caption(
            "Detects obfuscated columns such as loan_applications.col_7 and customers.pita_nm, and scrubs "
            "inline PAN, Aadhaar, card, and mobile numbers in ticket text."
        )
    with st.container(border=True, height="stretch"):
        st.markdown("**P3 · Drift & inference**")
        st.caption(
            "Applies one YAML policy across SQLite, PostgreSQL, and MySQL while blocking WHERE, LIKE, "
            "SUBSTR, and positional ORDER BY inference attacks."
        )

st.subheader("Role masking matrix")
matrix_df = pd.DataFrame(
    [
        {"Tag": "PII_CARD", "Admin": "RAW", "Support": "PARTIAL (4111-XXXX-XXXX-1111)", "Analyst": "HASH (tok_...)"},
        {"Tag": "PII_GOV_ID", "Admin": "RAW", "Support": "PARTIAL (XXXXX234F)", "Analyst": "HASH (tok_...)"},
        {"Tag": "PII_CONTACT", "Admin": "RAW", "Support": "PARTIAL (XXXXXX3210)", "Analyst": "HASH (tok_...)"},
        {"Tag": "FINANCIAL_CONFIDENTIAL", "Admin": "RAW", "Support": "REDACT", "Analyst": "REDACT"},
        {"Tag": "TEXT_EMBEDDED_PII", "Admin": "RAW", "Support": "SCRUB_TEXT (partial)", "Analyst": "SCRUB_TEXT (tokenized)"},
        {"Tag": "PUBLIC_NON_PII", "Admin": "RAW", "Support": "RAW", "Analyst": "RAW"},
        {"Tag": "UNKNOWN", "Admin": "RAW", "Support": "DENY", "Analyst": "DENY"},
    ]
)
st.dataframe(
    matrix_df,
    hide_index=True,
    alt="Masking actions applied per sensitivity tag across Admin, Support, and Analyst roles",
)

st.subheader("Measured verification")
bench_df = pd.DataFrame(
    [
        {"Area": "PII discovery", "Result": "F1 1.00 (45 sensitive, 75 public)", "Scope": "Included synthetic Saffron Bank schema"},
        {"Area": "Proxy overhead", "Result": "7.82 ms max median added", "Scope": "100,000-row transactions benchmark (SQLite)"},
        {"Area": "Ticket classifier (held-out)", "Result": "100.0% accuracy · 1.000 macro F1", "Scope": "600 held-out synthetic tickets vs 10.8% baseline (regular synthetic templates)"},
        {"Area": "Ticket classifier (unseen OOD)", "Result": "89.4% accuracy · 0.896 macro F1", "Scope": "85 independent unseen Hinglish/typo/formal banking conversations (zero leakage)"},
        {"Area": "Automated test suite", "Result": "64+ security & UI checks passed", "Scope": "SQLi, inference, cross-DB, SSRF, CORS, XSS/CSV, JWT, UI"},
    ]
)
st.dataframe(
    bench_df,
    hide_index=True,
    alt="Verification results across PII discovery, latency, ticket model, and security tests",
)

st.subheader("Website & AI agent architecture")
arch_df = pd.DataFrame(
    [
        {"Layer": "UI & Theme", "Component": "9 Role-Scoped Streamlit Pages + Royal Blue Theme", "Responsibility": "Navigation, live dashboards, query console, AI Agent dock"},
        {"Layer": "AI Agent", "Component": "BFSIReadOnlyAIBot + Guardrails", "Responsibility": "App Guider, Prompt-to-SQL Writer, Cleaner Dashboard, Masked Summarizer"},
        {"Layer": "Auth & RBAC", "Component": "JWT HS256 + PBKDF2 + Rate Limiter", "Responsibility": "Role isolation, token revocation, hierarchical employee governance"},
        {"Layer": "SQL Proxy", "Component": "SQLGlot AST Validator + Inference Guard + Rewriter", "Responsibility": "Read-only enforcement, 1,000-row cap, SQL-pushdown masking, text scrubber"},
        {"Layer": "Connectivity", "Component": "DatabaseConnector + CompanyConnectionRegistry", "Responsibility": "Pooled SQLite/Postgres/MySQL, encrypted DSNs, SSRF & Private URL probe"},
        {"Layer": "Audit & ML", "Component": "SHA256 Audit Chain + IsolationForest + Ticket LinearSVC", "Responsibility": "Real-time login/query telemetry, anomaly scoring, ticket triage & health checks"},
    ]
)
st.dataframe(
    arch_df,
    hide_index=True,
    alt="Full-stack website, AI agent, security, and lightweight multi-DB architecture map",
)
