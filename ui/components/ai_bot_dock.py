"""Right-bottom floating Read-Only AI Summarizer & Automator dock."""

from __future__ import annotations

import streamlit as st

from src.engine import MaskingEngineError
from ui.shared import resolve_secret_value, run_ai_bot_query


def render_ai_bot_dock(role: str) -> None:
    """Render the right-bottom anchored AI Summarizer & Automator popover."""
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
            box-shadow: 0 8px 24px rgba(15, 23, 42, 0.22);
            border-radius: 999px !important;
            font-weight: 600 !important;
        }
        </style>
        """
    )

    if "ai_chat_history" not in st.session_state:
        st.session_state["ai_chat_history"] = []

    with st.popover(
        "AI Summarizer",
        icon=":material/smart_toy:",
        key="ai_bot_dock",
        help="Read-only guardrailed AI assistant bound to your authenticated RBAC role.",
    ):
        st.markdown("**Read-only AI Summarizer & Automator**")
        st.caption(
            f"Scoped to role **{role}** · Zero DDL/DML/view access · Prompt-injection guarded"
        )

        has_gem = bool(resolve_secret_value("GEMINI_API_KEY") or st.session_state.get("session_gemini_key"))
        has_oai = bool(resolve_secret_value("OPENAI_API_KEY") or st.session_state.get("session_openai_key"))

        c1, c2 = st.columns([1, 2], vertical_alignment="bottom")
        provider = c1.segmented_control(
            "LLM provider",
            options=["gemini", "openai"],
            default="gemini" if has_gem or not has_oai else "openai",
            required=True,
            key="ai_provider_select",
        )
        if not (has_gem or has_oai):
            st.warning(
                "External LLM key required (`GEMINI_API_KEY` or `OPENAI_API_KEY`). "
                "Enter a session key below or set it in `.env` / Streamlit Secrets.",
                title="External LLM not configured",
            )
            key_input = c2.text_input(
                "Session API key",
                type="password",
                placeholder="Paste Gemini or OpenAI key",
                key="ai_session_api_key",
            )
            if key_input.strip():
                if provider == "gemini":
                    st.session_state["session_gemini_key"] = key_input.strip()
                else:
                    st.session_state["session_openai_key"] = key_input.strip()

        q_cols = st.columns(3)
        quick_prompt = None
        if q_cols[0].button("Summarize query", key="ai_quick_sum", width="stretch"):
            quick_prompt = "Summarize the current masked query results and highlight key BFSI insights."
        if q_cols[1].button("PII risk brief", key="ai_quick_pii", width="stretch"):
            quick_prompt = "Summarize high-risk PII columns and masking posture across tables."
        if q_cols[2].button("Loan rejections", key="ai_quick_loans", width="stretch"):
            quick_prompt = "Summarize recent rejected loan applications without exposing PII."

        for item in st.session_state["ai_chat_history"][-6:]:
            with st.chat_message(item["speaker"]):
                st.write(item["content"])
                if item.get("steps"):
                    with st.expander("Guardrail & execution steps"):
                        for step in item["steps"]:
                            st.caption(step)

        prompt_text = st.chat_input(
            placeholder="Ask read-only AI Summarizer (no raw PII bypass)...",
            key="ai_bot_chat_input",
        )
        active_prompt = quick_prompt or prompt_text

        if active_prompt:
            st.session_state["ai_chat_history"].append(
                {"speaker": "user", "content": active_prompt}
            )
            try:
                with st.status(":shimmer[Running guardrails & masked query]", type="step") as status:
                    res = run_ai_bot_query(
                        prompt=active_prompt,
                        provider=provider,
                        gemini_key=st.session_state.get("session_gemini_key"),
                        openai_key=st.session_state.get("session_openai_key"),
                    )
                    for step in res.get("steps", []):
                        st.write(step)
                    status.update(
                        label=f"Answered via {res['provider']}/{res['model']} in {res['latency_ms']:.0f} ms",
                        state="complete",
                    )
                st.session_state["ai_chat_history"].append(
                    {
                        "speaker": "assistant",
                        "content": res["summary"],
                        "steps": res.get("steps", []),
                    }
                )
                st.rerun()
            except MaskingEngineError as exc:
                st.error(f"Guardrail blocked [{exc.code}]: {exc}", title="AI Security Guardrail")
            except Exception as exc:
                st.error(f"AI Bot error: {exc}", title="AI Configuration / Runtime")
