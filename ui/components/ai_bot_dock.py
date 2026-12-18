"""Right-bottom floating Phase 2 AI Agent: App Guider, SQL Writer, Cleaner Dashboard & Summarizer."""

from __future__ import annotations

import uuid

import streamlit as st

from src.engine import MaskingEngineError
from ui.shared import resolve_secret_value, run_ai_bot_query


def render_ai_bot_dock(role: str) -> None:
    """Render the right-bottom anchored multi-mode AI Agent popover."""
    st.html(
        """
        <style>
        .st-key-ai_bot_dock {
            position: fixed !important;
            bottom: 1.25rem !important;
            right: 1.5rem !important;
            z-index: 999 !important;
            width: auto !important;
        }
        .st-key-ai_bot_dock button {
            box-shadow: 0 8px 24px rgba(37, 99, 235, 0.25);
            border-radius: 999px !important;
            font-weight: 600 !important;
        }
        </style>
        """
    )

    if "ai_chat_history" not in st.session_state:
        st.session_state["ai_chat_history"] = []

    with st.popover(
        "AI Agent",
        icon=":material/smart_toy:",
        key="ai_bot_dock",
        help="Read-only App Guider, SQL Writer, Cleaner Dashboard & Summarizer bound to your RBAC role.",
    ):
        st.markdown("**BFSI Read-Only AI Agent**")
        st.caption(
            f"Scoped to **{role}** · App Guider · SQL Writer · Cleaner Dashboard · Summarizer"
        )

        agent_mode = st.segmented_control(
            "Agent mode",
            options=["auto", "app_guider", "sql_writer", "cleaner_dashboard", "summarizer"],
            default="auto",
            required=True,
            format_func=lambda m: {
                "auto": "Auto",
                "app_guider": "App guider",
                "sql_writer": "SQL writer",
                "cleaner_dashboard": "Cleaner",
                "summarizer": "Summarizer",
            }[m],
            key="ai_agent_mode",
        )

        has_gem = bool(resolve_secret_value("GEMINI_API_KEY") or st.session_state.get("session_gemini_key"))
        has_oai = bool(resolve_secret_value("OPENAI_API_KEY") or st.session_state.get("session_openai_key"))
        has_ant = bool(resolve_secret_value("ANTHROPIC_API_KEY") or st.session_state.get("session_anthropic_key"))
        default_prov = (
            "anthropic"
            if has_ant and not (has_gem or has_oai)
            else "openai"
            if has_oai and not has_gem
            else "gemini"
        )

        c1, c2 = st.columns([1.2, 1.8], vertical_alignment="bottom")
        provider = c1.segmented_control(
            "LLM provider",
            options=["gemini", "openai", "anthropic"],
            default=default_prov,
            required=True,
            format_func=lambda p: {"gemini": "Gemini", "openai": "OpenAI", "anthropic": "Claude"}[p],
            key="ai_provider_select",
        )
        if not (has_gem or has_oai or has_ant):
            key_input = c2.text_input(
                "Optional LLM API key",
                type="password",
                placeholder="Paste Gemini, OpenAI, or Claude key",
                key="ai_session_api_key",
            )
            if key_input.strip():
                if provider == "gemini":
                    st.session_state["session_gemini_key"] = key_input.strip()
                elif provider == "openai":
                    st.session_state["session_openai_key"] = key_input.strip()
                else:
                    st.session_state["session_anthropic_key"] = key_input.strip()

        q_cols = st.columns(4)
        quick_prompt = None
        if q_cols[0].button("Guide me", key="ai_quick_guide", width="stretch"):
            quick_prompt = "Explain each component on this website and where I should go."
        if q_cols[1].button("Write SQL", key="ai_quick_sql", width="stretch"):
            quick_prompt = "Write query for rejected loan applications"
        if q_cols[2].button("Clean stats", key="ai_quick_clean", width="stretch"):
            quick_prompt = "Clean dashboard metrics and check live telemetry anomalies."
        if q_cols[3].button("Summarize", key="ai_quick_sum", width="stretch"):
            quick_prompt = "Summarize current masked query results."

        nav_pages = st.session_state.get("nav_pages", {})
        for item in st.session_state["ai_chat_history"][-6:]:
            item_id = item.get("id", "msg")
            with st.chat_message(item["speaker"]):
                st.write(item["content"])
                if item.get("suggested_sql"):
                    if st.button(
                        "Load SQL into Query console",
                        icon=":material/terminal:",
                        key=f"ai_load_sql_{item_id}",
                    ):
                        st.session_state["pending_agent_sql"] = item["suggested_sql"]
                        if "query_console" in nav_pages:
                            st.switch_page(nav_pages["query_console"])
                if item.get("suggested_page_key") and item["suggested_page_key"] in nav_pages:
                    if st.button(
                        f"Open {item.get('suggested_page_label', 'page')}",
                        icon=":material/arrow_forward:",
                        key=f"ai_nav_{item_id}",
                    ):
                        st.switch_page(nav_pages[item["suggested_page_key"]])
                if item.get("steps"):
                    with st.expander("Guardrail & agent steps"):
                        for step in item["steps"]:
                            st.caption(step)

        prompt_text = st.chat_input(
            placeholder="Ask AI Guider, request SQL, or clean dashboard telemetry...",
            key="ai_bot_chat_input",
        )
        active_prompt = quick_prompt or prompt_text

        if active_prompt:
            st.session_state["ai_chat_history"].append(
                {"id": uuid.uuid4().hex[:8], "speaker": "user", "content": active_prompt}
            )
            try:
                with st.status(":shimmer[Running AI Agent & guardrails]", type="step") as status:
                    res = run_ai_bot_query(
                        prompt=active_prompt,
                        mode=agent_mode,
                        provider=provider,
                        gemini_key=st.session_state.get("session_gemini_key"),
                        openai_key=st.session_state.get("session_openai_key"),
                        anthropic_key=st.session_state.get("session_anthropic_key"),
                    )
                    for step in res.get("steps", []):
                        st.write(step)
                    status.update(
                        label=f"{res.get('agent_mode', 'agent')} · {res['provider']}/{res['model']} ({res['latency_ms']:.0f} ms)",
                        state="complete",
                    )
                st.session_state["ai_chat_history"].append(
                    {
                        "id": uuid.uuid4().hex[:8],
                        "speaker": "assistant",
                        "content": res["summary"],
                        "steps": res.get("steps", []),
                        "suggested_sql": res.get("suggested_sql"),
                        "suggested_page_key": res.get("suggested_page_key"),
                        "suggested_page_label": res.get("suggested_page_label"),
                    }
                )
                st.rerun()
            except MaskingEngineError as exc:
                st.error(f"Guardrail blocked [{exc.code}]: {exc}", title="AI Security Guardrail")
            except Exception as exc:
                st.error(f"AI Agent error: {exc}", title="AI Configuration / Runtime")
