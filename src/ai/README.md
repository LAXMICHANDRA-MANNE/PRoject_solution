# `src/ai/` — Guardrailed Multi-Mode Read-Only AI Agent

## Aim & Role in Architecture
Provides the read-only in-application AI Agent powering the floating Streamlit dock and `/ai/chat` + `/ai/assist` gateway routes. Enforces prompt-injection/jailbreak blocking, schema-bound read-only SQL sanitization, RBAC masking via `MaskingEngine`, and support for **Google Gemini**, **OpenAI**, and **Anthropic Claude (`claude-haiku-4-5`)**.

## Files in This Folder
- **`__init__.py`**: Exports `BFSIReadOnlyAIBot`, `AIResponse`, `AIGuardrailError`, and `LLMConfigurationError`.
- **`guardrails.py`**:
  - `inspect_ai_prompt`: Rejects instruction overrides, role-escalation prompts, `CREATE VIEW`/DDL/DML tampering, and raw PII exfiltration attempts, while scrubbing inline PII literals before external LLM calls.
  - `sanitize_ai_sql`: Enforces single `SELECT`/`WITH` statements and strict row limits (`<= 50`).
- **`bot.py`**:
  - `answer_and_summarize`: Strictly requires an external Gemini, OpenAI, or Claude API key, plans masked SQL if needed, and generates executive summaries strictly from RBAC-masked rows.
  - `assist_workspace`: Unified multi-mode agent powering **App Guider** (explains any component and deep-links to permitted pages), **SQL Writer** (drafts schema-verified read-only SQL for Query Console), **Cleaner Dashboard** (audits query results and live Admin `IsolationForest` telemetry), and **Summarizer**.

## Links to Other Folders
- Protected by [`../engine/`](../engine/README.md) (`MaskingEngine` & `scrub_text_value`).
- Mounted in [`../api/app.py`](../api/app.py) and [`../../ui/components/ai_bot_dock.py`](../../ui/components/ai_bot_dock.py).
