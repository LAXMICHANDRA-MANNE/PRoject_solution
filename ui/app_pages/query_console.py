"""Query console page with global search, quick table/tag filters, and <50ms masked SQL execution."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from src.engine import MaskingEngineError
from ui.shared import (
    PRESET_QUERIES,
    execute_masked_query,
    fetch_scan_report,
    get_current_authenticated_user,
    render_target_db_selector,
)

user = get_current_authenticated_user()
if user is None:
    st.stop()

st.caption(
    "Search tables, PII tags, or presets, then run read-only SQL queries through the "
    "<50ms AST validation and dynamic masking proxy."
)

selected_conn_id = render_target_db_selector("qc_target_connection")
scan_data = fetch_scan_report(connection_id=selected_conn_id)
findings_df = pd.DataFrame(scan_data.get("findings", []))

# Global search & quick filter toolbar
with st.container(border=True):
    st.markdown("**Quick search & schema filter**")
    s_col1, s_col2, s_col3 = st.columns([2, 2, 1], vertical_alignment="bottom")
    search_term = s_col1.text_input(
        "Search tables, columns, or presets",
        placeholder="e.g. loan, pan_no, card, salary, ticket...",
        key="qc_global_search",
    )
    all_tags = sorted(findings_df["tag"].unique().tolist()) if not findings_df.empty else []
    selected_tags = s_col2.pills(
        "Filter by sensitivity tag",
        options=all_tags,
        selection_mode="multi",
        key="qc_tag_pills",
    )
    all_tables = sorted(findings_df["table"].unique().tolist()) if not findings_df.empty else []
    chosen_table = s_col3.selectbox(
        "Quick table",
        options=["(All tables)", *all_tables],
        key="qc_quick_table",
    )

    filtered_findings = findings_df.copy()
    if chosen_table != "(All tables)" and not filtered_findings.empty:
        filtered_findings = filtered_findings[filtered_findings["table"] == chosen_table]
    if selected_tags and not filtered_findings.empty:
        filtered_findings = filtered_findings[filtered_findings["tag"].isin(selected_tags)]
    if search_term.strip() and not filtered_findings.empty:
        q = search_term.strip().lower()
        mask = (
            filtered_findings["table"].str.lower().str.contains(q)
            | filtered_findings["column"].str.lower().str.contains(q)
            | filtered_findings["tag"].str.lower().str.contains(q)
        )
        filtered_findings = filtered_findings[mask]

    if search_term.strip() or selected_tags or chosen_table != "(All tables)":
        st.caption(f"Matched {len(filtered_findings)} columns across schema.")
        if not filtered_findings.empty:
            st.dataframe(
                filtered_findings[["table", "column", "tag", "confidence", "contextual_precision"]],
                height=180,
                hide_index=True,
                alt="Filtered database columns matching quick search and sensitivity tags",
            )
            if chosen_table != "(All tables)":
                cols_list = ", ".join(filtered_findings["column"].tolist()[:8])
                if st.button(
                    f"Load SELECT for {chosen_table}",
                    icon=":material/bolt:",
                    key="qc_load_filtered_sql",
                ):
                    st.session_state["sql_input_area"] = (
                        f"SELECT {cols_list} FROM {chosen_table} LIMIT 10"
                    )
                    st.rerun()

# Preset selector filtered by search term if applicable
matching_presets = [
    k for k, v in PRESET_QUERIES.items()
    if not search_term.strip() or search_term.strip().lower() in (k + " " + v).lower()
] or list(PRESET_QUERIES.keys())

p_col1, p_col2 = st.columns([2, 1], vertical_alignment="bottom")
preset_name = p_col1.selectbox(
    "Preset query",
    matching_presets,
    key="preset_query_select",
)
purpose_input = p_col2.text_input(
    "Access purpose (Why)",
    value=user.purpose_scope,
    key="qc_purpose_input",
)

if st.session_state.get("_last_preset") != preset_name:
    st.session_state["_last_preset"] = preset_name
    st.session_state["sql_input_area"] = PRESET_QUERIES[preset_name]

if "pending_agent_sql" in st.session_state:
    st.session_state["sql_input_area"] = str(st.session_state.pop("pending_agent_sql"))

sql_input = st.text_area(
    "SQL query (read-only SELECT)",
    height=120,
    key="sql_input_area",
)

if st.button(
    "Execute masked query",
    type="primary",
    icon=":material/play_arrow:",
    key="run_query_btn",
):
    try:
        res = execute_masked_query(
            sql=sql_input,
            purpose=purpose_input,
            connection_id=selected_conn_id,
        )
        st.session_state["last_query_result"] = res
    except MaskingEngineError as exc:
        st.error(f"Query blocked [{exc.code}]: {exc}", title="Policy violation")
    except Exception as exc:
        st.error(f"Execution failed: {exc}", title="Query error")

res = st.session_state.get("last_query_result")
if res:
    metrics = res["metrics"]
    total_ms = metrics["total_ms"]
    sla_delta = "<50ms SLA met" if total_ms < 50.0 else "Above 50ms SLA"
    with st.container(horizontal=True):
        st.metric("Active role", res["role"], border=True)
        st.metric("Rows returned", res["row_count"], border=True)
        st.metric("AST validate + guard", f"{metrics.get('validate_ms', 0.0) + metrics.get('guard_ms', 0.0):.2f} ms", border=True)
        st.metric("AST rewrite", f"{metrics['rewrite_ms']:.2f} ms", border=True)
        st.metric("Total execution", f"{total_ms:.2f} ms", delta=sla_delta, border=True)

    if res.get("truncated"):
        st.warning(
            f"Results capped at {res.get('applied_limit', res['row_count'])} rows by the 10-lakh lightweight query safeguard. "
            "Add tighter WHERE filters or explicit LIMIT/keyset pagination to inspect specific slices.",
            title="Row cap active",
        )

    with st.expander(f"Rewritten SQL ({res['backend']} dialect)", expanded=True):
        st.code(res["rewritten_sql"], language="sql")

    st.dataframe(
        pd.DataFrame(res["rows"]),
        hide_index=True,
        alt=f"Masked query output for role {res['role']} ({res['row_count']} rows)",
    )

    if res.get("decisions"):
        with st.expander("Column masking decisions"):
            st.dataframe(
                pd.DataFrame(res["decisions"]),
                hide_index=True,
                alt="Per-column sensitivity tags and resolved masking actions",
            )
