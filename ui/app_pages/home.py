"""Minimalist Home overview: key metrics, moving-light pipeline, and workspace directory."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from ui.components.roadmap import SQL_PIPELINE_STAGES, render_moving_light_roadmap
from ui.shared import (
    fetch_audit_data,
    fetch_scan_report,
    fetch_ticket_evaluation_ui,
    get_current_authenticated_user,
)

user = get_current_authenticated_user()
if user is None:
    st.stop()

backend = st.session_state.get("selected_backend", "sqlite")
scan_report = fetch_scan_report()
findings = scan_report.get("findings", [])
pii_count = sum(1 for f in findings if f.get("tag") != "PUBLIC_NON_PII")

audit_snapshot = fetch_audit_data(limit=50)
audit_summary = audit_snapshot.get("summary", {})
audit_events = audit_snapshot.get("events", [])
live_latencies = sorted(
    float(e["latency_ms"])
    for e in audit_events
    if e.get("status") == "ALLOWED" and float(e.get("latency_ms") or 0.0) > 0.0
)
if live_latencies:
    median_ms_txt = f"{live_latencies[len(live_latencies) // 2]:.2f} ms"
else:
    median_ms_txt = "No queries yet"

try:
    ticket_eval = fetch_ticket_evaluation_ui(include_confusion_matrix=False)
    ticket_acc_txt = f"{ticket_eval['accuracy']:.1%}"
except Exception:
    ticket_acc_txt = "Ready"

st.caption(
    f"Saffron Bank · BFSI-01 · Signed in as {user.display_name} ({user.role}) · Backend: {backend.upper()}"
)

with st.grid(4):
    st.metric("Protected PII columns", f"{pii_count} / {len(findings)}", border=True, height="stretch")
    st.metric("Live audited events", str(audit_summary.get("total_events", 0)), border=True, height="stretch")
    st.metric("Live median proxy latency", median_ms_txt, border=True, height="stretch")
    st.metric("Ticket model accuracy", ticket_acc_txt, border=True, height="stretch")

st.subheader("Application pipeline")
st.caption("Tracks how queries and tickets flow through discovery, validation, masking, and audit.")
render_moving_light_roadmap(stages=SQL_PIPELINE_STAGES, key_prefix="home_roadmap", compact=True)

st.subheader("Workspaces")
nav_pages = st.session_state.get("nav_pages", {})

cards = [
    {
        "key": "query_console",
        "title": "Query console",
        "desc": "Search schema tags and execute read-only SQL through the dynamic masking proxy.",
    },
    {
        "key": "ticket_analytics",
        "title": "Ticket analytics",
        "desc": "Predict ticket categories with PII scrubbing, view volume trends, and export reports.",
    },
    {
        "key": "roadmap",
        "title": "Roadmap & simulator",
        "desc": "Step through the SQL and ticket ML pipelines and run live policy simulations.",
    },
]

if user.role in ("Support", "Admin"):
    cards.append(
        {
            "key": "support_pii",
            "title": "Support & PII",
            "desc": "Review masked accounts, loans, cards, and PII-scrubbed ticket sentiment.",
        }
    )
if user.role in ("Analyst", "Admin"):
    cards.append(
        {
            "key": "analyst_privacy",
            "title": "Analyst & privacy",
            "desc": "Inspect cohort aggregates, contextual NER findings, and k-anonymity risk.",
        }
    )
if user.role == "Admin":
    cards.append(
        {
            "key": "admin_stats",
            "title": "Live statistics",
            "desc": "Monitor SLA latency, blocked probes, and hash-chained audit logs.",
        }
    )

with st.grid(3):
    for card in cards:
        with st.container(border=True, height="stretch"):
            st.markdown(f"**{card['title']}**")
            st.caption(card["desc"])
            st.space("stretch")
            target_page = nav_pages.get(card["key"])
            if target_page is not None:
                st.page_link(
                    target_page,
                    label="Open",
                    icon=":material/arrow_forward:",
                    width="stretch",
                )

if findings:
    with st.expander("Schema tag summary"):
        f_df = pd.DataFrame(findings)
        summary_df = (
            f_df.groupby("tag", as_index=False)["column"]
            .count()
            .rename(columns={"tag": "Tag", "column": "Columns"})
            .sort_values("Columns", ascending=False)
        )
        st.echarts_chart(
            {
                "tooltip": {"trigger": "axis"},
                "dataset": {"source": summary_df},
                "xAxis": {"type": "value"},
                "yAxis": {"type": "category", "inverse": True},
                "series": [{"type": "bar", "encode": {"x": "Columns", "y": "Tag"}}],
            },
            height=220,
            alt="Distribution of sensitivity tags across the database schema",
        )
