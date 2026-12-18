"""Interactive moving-light roadmap & live problem-resolution simulator."""

from __future__ import annotations

import streamlit as st

from src.engine import MaskingEngineError
from ui.components.roadmap import (
    SQL_PIPELINE_STAGES,
    TICKET_PIPELINE_STAGES,
    render_hero_banner,
    render_moving_light_roadmap,
)
from ui.shared import execute_masked_query, get_current_authenticated_user, predict_ticket_category_ui

user = get_current_authenticated_user()
if user is None:
    st.stop()

st.caption(
    "Watch the live signal trace through every architectural stage and simulate how the "
    "platform resolves data exposure, inference attacks, and ticket triage."
)

render_hero_banner(
    eyebrow="Live architectural trace",
    headline="Follow the moving signal across every defense & analytics layer",
    subheadline=(
        "Select a pipeline track below and step through each node to inspect the exact problem "
        "being resolved, enforcement logic, and live output."
    ),
)

track_choice = st.segmented_control(
    "Pipeline track",
    options=["SQL masking & security proxy", "Support ticket ML & reporting"],
    default="SQL masking & security proxy",
    required=True,
    key="roadmap_track_choice",
)

if track_choice == "SQL masking & security proxy":
    render_moving_light_roadmap(stages=SQL_PIPELINE_STAGES, key_prefix="roadmap_sql", compact=False)
else:
    render_moving_light_roadmap(stages=TICKET_PIPELINE_STAGES, key_prefix="roadmap_ticket", compact=False)

st.subheader("Interactive resolution simulator", icon=":material/play_circle:")
sim_col1, sim_col2 = st.columns([2, 1], vertical_alignment="bottom")
scenario = sim_col1.selectbox(
    "Choose a scenario to run live",
    options=[
        "P2 · Hidden PAN column (loan_applications.col_7)",
        "P1 · Inline free-text PII in support_tickets",
        "Inference block · Filter on customer balance",
        "Ticket ML · Classify & scrub customer message",
    ],
    key="roadmap_sim_scenario",
)
run_sim = sim_col2.button("Run live simulation", type="primary", icon=":material/bolt:", key="roadmap_run_sim", width="stretch")

if run_sim:
    if scenario.startswith("Ticket ML"):
        msg = "My loan application is still pending, please call 9876543210 or check PAN ABCDE1234F."
        pred = predict_ticket_category_ui(msg, top_k=3)
        st.success(
            f"Predicted category: {pred['suggested_category']} ({pred['confidence']:.1%})",
            icon=":material/check_circle:",
        )
        st.code(f"Input:   {msg}\nScrubbed:{pred['scrubbed_text']}", language="text")
    else:
        sql_map = {
            "P2 · Hidden PAN column (loan_applications.col_7)": (
                "SELECT app_id, customer_id, loan_type, col_7, decision FROM loan_applications LIMIT 5"
            ),
            "P1 · Inline free-text PII in support_tickets": (
                "SELECT ticket_id, customer_id, category, ticket_text FROM support_tickets LIMIT 5"
            ),
            "Inference block · Filter on customer balance": (
                "SELECT customer_id, account_no, curr_bal FROM accounts WHERE curr_bal > 100000 LIMIT 5"
            ),
        }
        sql = sql_map[scenario]
        try:
            res = execute_masked_query(sql=sql, purpose="Roadmap live simulation")
            st.success(
                f"Executed safely in {res['metrics']['total_ms']:.2f} ms as {res['role']}",
                icon=":material/shield_lock:",
            )
            st.code(res["rewritten_sql"], language="sql")
            st.dataframe(
                res["rows"],
                hide_index=True,
                alt=f"Live simulation output for {scenario}",
            )
        except MaskingEngineError as exc:
            st.warning(
                f"Blocked as expected [{exc.code}]: {exc}",
                title="Inference shield triggered",
                icon=":material/security:",
            )
