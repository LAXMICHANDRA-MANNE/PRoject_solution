"""External LLM-powered Read-Only AI Summarizer & Automator routed through MaskingEngine."""

from __future__ import annotations

import json
import os
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

import requests

from config.settings import settings
from src.ai.guardrails import AIGuardrailError, inspect_ai_prompt, sanitize_ai_sql
from src.db.connector import DatabaseConnector
from src.engine import MaskingEngine, MaskingEngineError
from src.nlp.analyzer import parse_nl_intent
from src.policy.registry import PolicyEngine


class LLMConfigurationError(RuntimeError):
    """Raised when no external Gemini or OpenAI API key is configured."""


@dataclass
class AIResponse:
    """Structured output returned by the right-bottom AI Summarizer/Automator."""

    summary: str
    provider: str
    model: str
    role: str
    intent: str
    sql_executed: Optional[str] = None
    rewritten_sql: Optional[str] = None
    row_count: int = 0
    rows_preview: List[Dict[str, Any]] = field(default_factory=list)
    steps: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    latency_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def resolve_llm_credentials(
    provider_override: Optional[str] = None,
    gemini_key_override: Optional[str] = None,
    openai_key_override: Optional[str] = None,
) -> tuple[str, str, str]:
    """
    Resolve active external LLM provider, API key, and model name.

    Checks overrides first, then environment variables / settings.
    Raises LLMConfigurationError if neither Gemini nor OpenAI key is present.
    """
    gemini_key = (gemini_key_override or os.getenv("GEMINI_API_KEY", "") or settings.gemini_api_key).strip()
    openai_key = (openai_key_override or os.getenv("OPENAI_API_KEY", "") or settings.openai_api_key).strip()
    preferred = (provider_override or os.getenv("LLM_PROVIDER", settings.llm_provider) or "gemini").strip().lower()
    model_override = (os.getenv("LLM_MODEL", "") or settings.llm_model).strip()

    if preferred == "openai" and openai_key:
        return "openai", openai_key, model_override or "gpt-4o-mini"
    if preferred == "gemini" and gemini_key:
        return "gemini", gemini_key, model_override or "gemini-2.5-flash"
    if gemini_key:
        return "gemini", gemini_key, model_override or "gemini-2.5-flash"
    if openai_key:
        return "openai", openai_key, model_override or "gpt-4o-mini"

    raise LLMConfigurationError(
        "External LLM API key required: set GEMINI_API_KEY or OPENAI_API_KEY in .env or Streamlit Secrets."
    )


def _call_gemini_rest(api_key: str, model: str, system_prompt: str, user_prompt: str) -> str:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    resp = requests.post(
        url,
        params={"key": api_key},
        json={
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {"temperature": 0.1, "maxOutputTokens": 700},
        },
        timeout=25,
    )
    if resp.status_code >= 400:
        raise RuntimeError(f"Gemini API error ({resp.status_code}): {resp.text[:250]}")
    data = resp.json()
    candidates = data.get("candidates") or []
    if not candidates:
        raise RuntimeError("Gemini API returned no candidates.")
    parts = candidates[0].get("content", {}).get("parts", [])
    return "\n".join(str(p.get("text", "")) for p in parts if p.get("text")).strip()


def _call_openai_rest(api_key: str, model: str, system_prompt: str, user_prompt: str) -> str:
    resp = requests.post(
        "https://api.openai.com/v1/chat/completions",
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        json={
            "model": model,
            "temperature": 0.1,
            "max_tokens": 700,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        },
        timeout=25,
    )
    if resp.status_code >= 400:
        raise RuntimeError(f"OpenAI API error ({resp.status_code}): {resp.text[:250]}")
    data = resp.json()
    choices = data.get("choices") or []
    if not choices:
        raise RuntimeError("OpenAI API returned no choices.")
    return str(choices[0]["message"]["content"]).strip()


def _invoke_llm(provider: str, api_key: str, model: str, system_prompt: str, user_prompt: str) -> str:
    if provider == "gemini":
        return _call_gemini_rest(api_key, model, system_prompt, user_prompt)
    if provider == "openai":
        return _call_openai_rest(api_key, model, system_prompt, user_prompt)
    raise LLMConfigurationError(f"Unsupported LLM provider '{provider}'.")


class BFSIReadOnlyAIBot:
    """
    Read-only AI Summarizer & Automator bound strictly to MaskingEngine + RBAC.

    - Never sees raw unmasked data for non-Admin roles (all SQL passes through MaskingEngine).
    - Has zero access to CREATE VIEW, DDL, DML, or system catalogs.
    - Requires an external Gemini or OpenAI API key.
    """

    def __init__(
        self,
        connector: DatabaseConnector,
        policy_engine: PolicyEngine,
        *,
        provider_override: Optional[str] = None,
        gemini_key_override: Optional[str] = None,
        openai_key_override: Optional[str] = None,
    ) -> None:
        self.connector = connector
        self.policy_engine = policy_engine
        self.engine = MaskingEngine(connector=connector, policy_engine=policy_engine)
        self.provider_override = provider_override
        self.gemini_key_override = gemini_key_override
        self.openai_key_override = openai_key_override

    def _schema_summary(self) -> str:
        schema = self.connector.get_schema()
        lines: List[str] = []
        for tname, tmeta in sorted(schema.items()):
            cols = []
            for col in tmeta.columns:
                tag, _ = self.policy_engine.resolve_column_tag(tname, col.name)
                cols.append(f"{col.name} ({tag})")
            lines.append(f"- {tname}: {', '.join(cols)}")
        return "\n".join(lines)

    def answer_and_summarize(
        self,
        prompt: str,
        *,
        role: str,
        context_rows: Optional[List[Dict[str, Any]]] = None,
        context_sql: Optional[str] = None,
    ) -> AIResponse:
        t0 = time.perf_counter()
        guard_res = inspect_ai_prompt(prompt)
        intent = parse_nl_intent(guard_res.safe_prompt)
        provider, api_key, model = resolve_llm_credentials(
            provider_override=self.provider_override,
            gemini_key_override=self.gemini_key_override,
            openai_key_override=self.openai_key_override,
        )

        steps: List[str] = [
            f"1. Guardrail check passed & PII literals scrubbed (intent={intent.intent}).",
            f"2. Resolved schema & RBAC mask context for role '{role}'.",
        ]

        sql_executed: Optional[str] = None
        rewritten_sql: Optional[str] = None
        rows_preview: List[Dict[str, Any]] = []
        row_count = 0

        schema_text = self._schema_summary()
        sys_sql_prompt = (
            "You are a strictly read-only BFSI SQL planner. "
            f"Target SQL dialect: {self.connector.sqlglot_dialect}. "
            "Given the user's question and schema below, output ONLY a JSON object with keys "
            '{"need_sql": true/false, "sql": "<single SELECT ... LIMIT 25 or empty>"}. '
            "Never generate DDL, DML, CREATE VIEW, or WHERE filters on masked/financial columns for non-Admin roles.\n\n"
            f"Schema:\n{schema_text}"
        )

        # If caller already supplied masked context rows (e.g. "Summarize current query results"),
        # still allow optional follow-up read-only SQL when needed.
        plan_raw = _invoke_llm(
            provider,
            api_key,
            model,
            sys_sql_prompt,
            f"User role: {role}\nQuestion: {guard_res.safe_prompt}\n"
            f"Has existing masked result preview: {bool(context_rows)}",
        )

        planned_sql = ""
        try:
            cleaned_json = plan_raw.strip().strip("`")
            if cleaned_json.lower().startswith("json"):
                cleaned_json = cleaned_json[4:].strip()
            parsed = json.loads(cleaned_json)
            if parsed.get("need_sql") and parsed.get("sql"):
                planned_sql = str(parsed["sql"])
        except Exception:
            planned_sql = ""

        if planned_sql:
            safe_sql = sanitize_ai_sql(planned_sql, max_limit=25)
            steps.append(f"3. AI SQL sanitized & capped: `{safe_sql}`")
            try:
                exec_res = self.engine.execute_query(sql=safe_sql, role=role)
                sql_executed = exec_res.original_sql
                rewritten_sql = exec_res.rewritten_sql
                rows_preview = exec_res.rows[:25]
                row_count = exec_res.row_count
                steps.append(
                    f"4. Executed via MaskingEngine in {exec_res.total_ms:.2f} ms ({row_count} masked rows)."
                )
            except MaskingEngineError as exc:
                steps.append(f"4. Policy engine blocked AI SQL [{exc.code}]: {exc}")
                guard_res.warnings.append(f"AI-generated SQL was blocked by RBAC policy [{exc.code}].")
        elif context_rows:
            rows_preview = context_rows[:25]
            row_count = len(context_rows)
            sql_executed = context_sql
            steps.append(f"3. Using {row_count} already-masked rows from active console context.")

        summary_system = (
            "You are the Saffron Bank BFSI Read-Only AI Summarizer & Compliance Automator. "
            "Summarize only from the masked data provided below. Never invent raw PII, never claim unmasked access, "
            "and state clear, concise executive bullet points tailored to the user's RBAC role."
        )
        summary_user = (
            f"Role: {role}\n"
            f"Question: {guard_res.safe_prompt}\n"
            f"Executed SQL: {sql_executed or 'None'}\n"
            f"Masked Data Preview ({len(rows_preview)} rows):\n"
            f"{json.dumps(rows_preview, default=str)[:4500]}"
        )
        summary_text = _invoke_llm(provider, api_key, model, summary_system, summary_user)
        steps.append(f"5. Summary synthesized by {provider}/{model}.")

        return AIResponse(
            summary=summary_text,
            provider=provider,
            model=model,
            role=role,
            intent=intent.intent,
            sql_executed=sql_executed,
            rewritten_sql=rewritten_sql,
            row_count=row_count,
            rows_preview=rows_preview,
            steps=steps,
            warnings=guard_res.warnings,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )
