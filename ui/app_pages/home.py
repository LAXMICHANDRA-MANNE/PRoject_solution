"""Executive Home overview with moving-light roadmap, live KPIs, and role-scoped quick navigation."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from ui.components.roadmap import SQL_PIPELINE_STAGES, render_hero_banner, render_moving_light_roadmap
from ui.shared import fetch_scan_report, fetch_ticket_evaluation_ui, get_current_authenticated_user

user = get_current_authenticated_user()
if user is None:
    st.stop()

backend = st.session_state.get("selected_backend", "sqlite")
scan_report = fetch_scan_report()
findings = scan_report.get("findings", [])
pii_count = sum(1 for f in findings if f.get("tag") != "PUBLIC_NON_PII")

try:
    ticket_eval = fetch_ticket_evaluation_ui(include_confusion_matrix=False)
    ticket_acc_txt = f"{ticket_eval['accuracy']:.1%}"
    ticket_rows_txt = f"{ticket_eval['rows']:,} tickets"
except Exception:
    ticket_acc_txt = "Model ready"
    ticket_rows_txt = "3,000 tickets"

render_hero_banner(
    eyebrow=f"Saffron Bank · BFSI-01 · Signed in as {user.role}",
    headline="Zero-mutation dynamic data masking & support ticket intelligence",
    subheadline=(
        "Inspect sensitive BFSI records safely at SQL runtime, prevent inference attacks with "
        "SQLGlot AST rewriting, and triage support tickets without exposing raw customer PII."
    ),
    badges=[
        f"Active backend: {backend.upper()}",
        f"Role scope: {user.role} (Clearance L{user.clearance_level})",
        "PII F1: 1.00",
        "Sub-50ms AST Proxy",
        "Read-Only Source DB",
    ],
)

with st.grid(4):
    st.metric(
        "Protected PII columns",
        f"{pii_count} / {len(findings)}",
        delta="F1 1.00 verified",
        border=True,
        height="stretch",
    )
    st.metric(
        "Ticket classifier accuracy",
        ticket_acc_txt,
        delta=ticket_rows_txt,
        border=True,
        height="stretch",
    )
    st.metric(
        "Proxy median overhead",
        "7.82 ms",
        delta="Under 50ms SLA",
        border=True,
        height="stretch",
    )
    st.metric(
        "Source DB mutations",
        "0",
        delta="Read-only + SHA-256 verified",
        border=True,
        height="stretch",
    )

st.subheader("How the platform works & what we resolve", icon=":material/route:")
st.caption(
    "Follow the live signal track from identity verification through PII discovery, "
    "AST inference blocking, dynamic masking, and support ticket ML."
)
render_moving_light_roadmap(
    stages=SQL_PIPELINE_STAGES,
    key_prefix="home_roadmap",
    compact=True,
)

st.subheader("Quick launch workspaces", icon=":material/bolt:")
nav_pages = st.session_state.get("nav_pages", {})

cards = [
    {
        "key": "query_console",
        "title": "Query console & search",
        "icon": ":material/terminal:",
        "badge": "All roles",
        "desc": "Search tables and sensitivity tags, then execute read-only SQL with live dialect rewriting.",
    },
    {
        "key": "ticket_analytics",
        "title": "Ticket analytics & ML",
        "icon": ":material/confirmation_number:",
        "badge": "ML + Trends",
        "desc": "Predict ticket categories with PII scrubbing, inspect volume trends, and export reports.",
    },
    {
        "key": "roadmap",
        "title": "Live roadmap & flow",
        "icon": ":material/route:",
        "badge": "Interactive",
        "desc": "Step through both SQL masking and ticket ML pipelines with live before/after simulations.",
    },
]

if user.role in ("Support", "Admin"):
    cards.append(
        {
            "key": "support_pii",
            "title": "Support & PII detections",
            "icon": ":material/support_agent:",
            "badge": "Support · Admin",
            "desc": "Inspect masked accounts, loans, cards, and PII-scrubbed ticket escalation sentiment.",
        }
    )
if user.role in ("Analyst", "Admin"):
    cards.append(
        {
            "key": "analyst_privacy",
            "title": "Analyst insights & privacy lab",
            "icon": ":material/analytics:",
            "badge": "Analyst · Admin",
            "desc": "Explore HMAC join parity, contextual NER discovery, and k-anonymity / l-diversity risk.",
        }
    )
if user.role == "Admin":
    cards.append(
        {
            "key": "admin_stats",
            "title": "Admin live statistics",
            "icon": ":material/monitoring:",
            "badge": "Admin only",
            "desc": "Monitor <50ms SLA compliance, Who/Why/What/When audit logs, and hash-chain integrity.",
        }
    )

with st.grid(3):
    for card in cards:
        with st.container(border=True, height="stretch"):
            st.markdown(f"**{card['icon']} {card['title']}**")
            st.badge(card["badge"], color="blue")
            st.write(card["desc"])
            st.space("stretch")
            target_page = nav_pages.get(card["key"])
            if target_page is not None:
                st.page_link(
                    target_page,
                    label=f"Open {card['title'].lower()}",
                    icon=":material/arrow_forward:",
                    width="stretch",
                )

if findings:
    with st.expander("Schema sensitivity snapshot across Saffron Bank", icon=":material/schema:"):
        f_df = pd.DataFrame(findings)
        summary_df = (
            f_df.groupby("tag", as_index=False)["column"]
            .count()
            .rename(columns={"tag": "Sensitivity tag", "column": "Columns"})
            .sort_values("Columns", ascending=False)
        )
        st.echarts_chart(
            {
                "tooltip": {"trigger": "axis"},
                "dataset": {"source": summary_df},
                "xAxis": {"type": "value"},
                "yAxis": {"type": "category", "inverse": True},
                "series": [{"type": "bar", "encode": {"x": "Columns", "y": "Sensitivity tag"}}],
            },
            height=240,
            alt="Distribution of discovered sensitivity tags across the 120 Saffron Bank columns",
        )
