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


@dataclass(frozen=True)
class AppPageGuide:
    """Catalog metadata describing each page/component for the in-app AI Guider."""

    key: str
    title: str
    roles: tuple[str, ...]
    keywords: tuple[str, ...]
    summary: str
    what_it_does: str


APP_PAGE_GUIDES: tuple[AppPageGuide, ...] = (
    AppPageGuide(
        key="home",
        title="Home",
        roles=("Admin", "Support", "Analyst"),
        keywords=("home", "overview", "start", "dashboard", "pipeline"),
        summary="Live operational KPIs, moving-light pipeline tracker, and workspace directory.",
        what_it_does="Displays live proxy latency, protected PII counts, model accuracy, and direct shortcuts to your permitted workspaces.",
    ),
    AppPageGuide(
        key="query_console",
        title="Query console",
        roles=("Admin", "Support", "Analyst"),
        keywords=("query", "sql", "select", "search", "mask", "hmac", "database", "console"),
        summary="Search schema PII tags and execute read-only SQL with dynamic RBAC masking.",
        what_it_does="Validates SQL via SQLGlot AST, blocks inference/DDL attacks, rewrites columns per role, caps at 1,000 rows, and supports external Company DBs like Supabase.",
    ),
    AppPageGuide(
        key="ticket_analytics",
        title="Ticket analytics",
        roles=("Admin", "Support", "Analyst"),
        keywords=("ticket", "category", "predict", "sentiment", "trend", "report", "csv", "markdown"),
        summary="TF-IDF + LinearSVC category classifier, volume trends, masked triage, and exports.",
        what_it_does="Scrubs inline PII before predicting support ticket categories, tracks resolution trends, and exports CSV/Markdown reports safely.",
    ),
    AppPageGuide(
        key="support_pii",
        title="Support & PII",
        roles=("Admin", "Support"),
        keywords=("support", "customer", "card", "kyc", "loan", "escalation"),
        summary="Masked entity lookup and free-text NLP escalation detector for Support teams.",
        what_it_does="Inspects partially masked accounts, loans, cards, and KYC records while flagging urgent negative tickets without raw PII leakage.",
    ),
    AppPageGuide(
        key="analyst_privacy",
        title="Analyst & privacy",
        roles=("Admin", "Analyst"),
        keywords=("analyst", "privacy", "k-anonymity", "l-diversity", "ner", "cohort", "generalize"),
        summary="Cohort aggregations, contextual NER discovery, and k-anonymity / l-diversity lab.",
        what_it_does="Evaluates prosecutor re-identification risk and generalizes quasi-identifiers safely on bounded 2,000-row samples.",
    ),
    AppPageGuide(
        key="company_dbs",
        title="Company DBs",
        roles=("Admin", "Analyst"),
        keywords=("company", "external", "supabase", "postgres", "mysql", "private", "url", "dsn", "ssrf", "connection"),
        summary="Encrypted external DB registry, Private URL SSRF probe, and equivalence jobs.",
        what_it_does="Stores AES-style encrypted DSNs, enforces SSRF & read-only session policies, tests live connectivity, and schedules k-anonymity scans.",
    ),
    AppPageGuide(
        key="admin_stats",
        title="Live statistics & health",
        roles=("Admin",),
        keywords=("admin", "stats", "telemetry", "audit", "login", "anomaly", "ml", "health", "sla", "metrics"),
        summary="Real-time login/query telemetry, ML anomaly detection, hash-chain audit & health checks.",
        what_it_does="Replaces synthetic charts with real login, query, block, latency SLA, IsolationForest anomaly detection, and live system health probes.",
    ),
    AppPageGuide(
        key="admin_iam",
        title="Users & RBAC",
        roles=("Admin",),
        keywords=("user", "rbac", "policy", "override", "token", "revoke", "hierarchy", "role", "password"),
        summary="Manage employee accounts, reporting hierarchy, JWT revocation, and masking rules.",
        what_it_does="Provisions staff, enforces reporting lines, revokes active tokens, and lets Admins tune per-role masking & tag overrides.",
    ),
    AppPageGuide(
        key="roadmap",
        title="Roadmap",
        roles=("Admin", "Support", "Analyst"),
        keywords=("roadmap", "simulator", "architecture", "stage", "how it works"),
        summary="Interactive SQL & Ticket ML pipeline tracker and live policy simulator.",
        what_it_does="Visualizes each security and ML stage from input validation through audit logging.",
    ),
    AppPageGuide(
        key="about",
        title="About",
        roles=("Admin", "Support", "Analyst"),
        keywords=("about", "problem", "matrix", "benchmark", "architecture"),
        summary="Problem statement BFSI-01, RBAC policy matrix, and architecture reference.",
        what_it_does="Documents P1/P2/P3 controls, masking matrix by role, and system architecture map.",
    ),
)


@dataclass
class AIResponse:
    """Structured output returned by the in-app AI Agent (Guider, SQL Writer, Cleaner & Summarizer)."""

    summary: str
    provider: str
    model: str
    role: str
    intent: str
    agent_mode: str = "summarizer"
    sql_executed: Optional[str] = None
    rewritten_sql: Optional[str] = None
    suggested_sql: Optional[str] = None
    suggested_page_key: Optional[str] = None
    suggested_page_label: Optional[str] = None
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
    anthropic_key_override: Optional[str] = None,
) -> tuple[str, str, str]:
    """
    Resolve active external LLM provider, API key, and model name.

    Checks overrides first, then environment variables / settings.
    Raises LLMConfigurationError if no Gemini, OpenAI, or Anthropic key is present.
    """
    gemini_key = (gemini_key_override or os.getenv("GEMINI_API_KEY", "") or settings.gemini_api_key).strip()
    openai_key = (openai_key_override or os.getenv("OPENAI_API_KEY", "") or settings.openai_api_key).strip()
    anthropic_key = (anthropic_key_override or os.getenv("ANTHROPIC_API_KEY", "") or settings.anthropic_api_key).strip()
    preferred = (provider_override or os.getenv("LLM_PROVIDER", settings.llm_provider) or "gemini").strip().lower()
    model_override = (os.getenv("LLM_MODEL", "") or settings.llm_model).strip()

    if preferred == "anthropic" and anthropic_key:
        return "anthropic", anthropic_key, model_override or "claude-haiku-4-5"
    if preferred == "openai" and openai_key:
        return "openai", openai_key, model_override or "gpt-4o-mini"
    if preferred == "gemini" and gemini_key:
        return "gemini", gemini_key, model_override or "gemini-2.5-flash"
    if gemini_key:
        return "gemini", gemini_key, model_override or "gemini-2.5-flash"
    if openai_key:
        return "openai", openai_key, model_override or "gpt-4o-mini"
    if anthropic_key:
        return "anthropic", anthropic_key, model_override or "claude-haiku-4-5"

    raise LLMConfigurationError(
        "External LLM API key required: set GEMINI_API_KEY, OPENAI_API_KEY, or ANTHROPIC_API_KEY in .env or Streamlit Secrets."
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


def _call_anthropic_rest(api_key: str, model: str, system_prompt: str, user_prompt: str) -> str:
    resp = requests.post(
        "https://api.anthropic.com/v1/messages",
        headers={
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        },
        json={
            "model": model,
            "max_tokens": 700,
            "temperature": 0.1,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        },
        timeout=25,
    )
    if resp.status_code >= 400:
        raise RuntimeError(f"Anthropic API error ({resp.status_code}): {resp.text[:250]}")
    data = resp.json()
    content = data.get("content") or []
    text_parts = [str(b.get("text", "")) for b in content if isinstance(b, dict) and b.get("type") == "text"]
    if not text_parts:
        raise RuntimeError("Anthropic API returned no text content.")
    return "\n".join(text_parts).strip()


def _invoke_llm(provider: str, api_key: str, model: str, system_prompt: str, user_prompt: str) -> str:
    if provider == "gemini":
        return _call_gemini_rest(api_key, model, system_prompt, user_prompt)
    if provider == "openai":
        return _call_openai_rest(api_key, model, system_prompt, user_prompt)
    if provider == "anthropic":
        return _call_anthropic_rest(api_key, model, system_prompt, user_prompt)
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
        anthropic_key_override: Optional[str] = None,
    ) -> None:
        self.connector = connector
        self.policy_engine = policy_engine
        self.engine = MaskingEngine(connector=connector, policy_engine=policy_engine)
        self.provider_override = provider_override
        self.gemini_key_override = gemini_key_override
        self.openai_key_override = openai_key_override
        self.anthropic_key_override = anthropic_key_override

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
            anthropic_key_override=self.anthropic_key_override,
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
            agent_mode="summarizer",
            sql_executed=sql_executed,
            rewritten_sql=rewritten_sql,
            suggested_sql=sql_executed,
            row_count=row_count,
            rows_preview=rows_preview,
            steps=steps,
            warnings=guard_res.warnings,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    def _has_external_llm(self) -> bool:
        try:
            resolve_llm_credentials(
                provider_override=self.provider_override,
                gemini_key_override=self.gemini_key_override,
                openai_key_override=self.openai_key_override,
                anthropic_key_override=self.anthropic_key_override,
            )
            return True
        except LLMConfigurationError:
            return False

    def _match_page_guide(self, prompt_lower: str, role: str) -> Optional[AppPageGuide]:
        best_score = 0
        best_page: Optional[AppPageGuide] = None
        for guide in APP_PAGE_GUIDES:
            if role not in guide.roles:
                continue
            score = sum(1 for kw in guide.keywords if kw in prompt_lower)
            if score > best_score:
                best_score = score
                best_page = guide
        return best_page

    def _synthesize_schema_sql(self, prompt_lower: str, role: str) -> str:
        schema = self.connector.get_schema()
        if not schema:
            return ""
        chosen_table = ""
        table_hints = {
            "customer": "customers",
            "account": "accounts",
            "balance": "accounts",
            "card": "cards",
            "kyc": "kyc_records",
            "pan": "kyc_records",
            "aadhaar": "kyc_records",
            "loan": "loan_applications",
            "reject": "loan_applications",
            "ticket": "support_tickets",
            "transaction": "transactions",
            "branch": "branches",
            "international": "international_customers",
            "nri": "international_customers",
        }
        for kw, tbl in table_hints.items():
            if kw in prompt_lower and tbl in schema:
                chosen_table = tbl
                break
        if not chosen_table:
            chosen_table = sorted(schema.keys())[0]

        cols = [c.name for c in schema[chosen_table].columns][:7]
        col_list = ", ".join(self.connector.quote_identifier(c) for c in cols)
        q_tbl = self.connector.quote_identifier(chosen_table)
        where_clause = ""
        if chosen_table == "loan_applications" and "reject" in prompt_lower:
            where_clause = " WHERE decision = 'REJECTED'"
        elif chosen_table == "cards" and ("block" in prompt_lower or "lost" in prompt_lower):
            where_clause = " WHERE CARD_STATUS != 'ACTIVE'"
        elif chosen_table == "support_tickets" and "high" in prompt_lower:
            where_clause = " WHERE priority = 'High'"
        sql = f"SELECT {col_list} FROM {q_tbl}{where_clause} LIMIT 15"
        try:
            self.engine.prepare_query(sql, role=role)
            return sql
        except Exception:
            return f"SELECT {col_list} FROM {q_tbl} LIMIT 15"

    def assist_workspace(
        self,
        prompt: str,
        *,
        role: str,
        mode: str = "auto",
        context_rows: Optional[List[Dict[str, Any]]] = None,
        context_sql: Optional[str] = None,
        telemetry: Optional[Dict[str, Any]] = None,
    ) -> AIResponse:
        """
        Unified Phase 2 In-App AI Agent:
        - app_guider: Explains components/pages and recommends exact destination page.
        - sql_writer: Drafts schema-verified read-only SQL compatible with RBAC masking.
        - cleaner_dashboard: Audits live query rows & Admin telemetry for anomalies/cleanup.
        - summarizer: Summarizes masked data via external LLM or structured fallback.
        """
        t0 = time.perf_counter()
        guard_res = inspect_ai_prompt(prompt)
        low = guard_res.safe_prompt.lower()
        steps: List[str] = ["1. Prompt passed AI security guardrails & PII literal scrubbing."]

        resolved_mode = mode if mode != "auto" else "app_guider"
        if mode == "auto":
            if any(w in low for w in ("clean", "anomaly", "health", "telemetry", "duplicate", "null", "metric")):
                resolved_mode = "cleaner_dashboard"
            elif any(w in low for w in ("write query", "write sql", "generate sql", "select ", "query for", "fetch ", "find rows", "show top")):
                resolved_mode = "sql_writer"
            elif any(w in low for w in ("summarize", "summary", "explain results", "insights")):
                resolved_mode = "summarizer"
            elif any(w in low for w in ("where", "go to", "navigate", "how do i", "what does", "explain page", "component", "architecture", "guide")):
                resolved_mode = "app_guider"
            elif self._match_page_guide(low, role) is not None and not context_rows:
                resolved_mode = "app_guider"
            else:
                resolved_mode = "summarizer"

        steps.append(f"2. Routed to AI Agent mode `{resolved_mode}` for role `{role}`.")

        if resolved_mode == "app_guider":
            matched = self._match_page_guide(low, role)
            permitted = [g for g in APP_PAGE_GUIDES if role in g.roles]
            if matched:
                msg = (
                    f"**{matched.title}** — {matched.summary}\n\n"
                    f"- **What it does:** {matched.what_it_does}\n"
                    f"- **Permitted roles:** {', '.join(matched.roles)}\n\n"
                    "Click **Open recommended page** below to jump straight there."
                )
                steps.append(f"3. Matched component `{matched.title}` (`{matched.key}`).")
                return AIResponse(
                    summary=msg,
                    provider="built-in-agent",
                    model="bfsi-app-guider-v2",
                    role=role,
                    intent="app_guide",
                    agent_mode="app_guider",
                    suggested_page_key=matched.key,
                    suggested_page_label=matched.title,
                    steps=steps,
                    warnings=guard_res.warnings,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                )

            directory = "\n".join(f"- **{g.title}**: {g.summary}" for g in permitted)
            steps.append(f"3. Listed {len(permitted)} role-accessible workspace components.")
            return AIResponse(
                summary=f"Here is what each page in your **{role}** workspace does:\n\n{directory}",
                provider="built-in-agent",
                model="bfsi-app-guider-v2",
                role=role,
                intent="app_guide",
                agent_mode="app_guider",
                steps=steps,
                warnings=guard_res.warnings,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        if resolved_mode == "cleaner_dashboard":
            findings: List[str] = []
            if context_rows:
                total_r = len(context_rows)
                cols = list(context_rows[0].keys()) if context_rows else []
                null_cols = [
                    c for c in cols if sum(1 for r in context_rows if r.get(c) in (None, "")) > total_r * 0.5
                ]
                masked_cols = [
                    c
                    for c in cols
                    if any("tok_" in str(r.get(c, "")) or "XXXX" in str(r.get(c, "")) or "[REDACTED" in str(r.get(c, "")) for r in context_rows[:10])
                ]
                findings.append(
                    f"**Query Result Health ({total_r} rows, {len(cols)} cols):** "
                    f"{len(masked_cols)} columns dynamically masked/tokenized; "
                    f"{len(null_cols)} sparse columns (>50% empty: {', '.join(null_cols) or 'none'})."
                )
            if telemetry:
                ml_info = telemetry.get("ml_telemetry") or {}
                findings.append(
                    f"**Live Platform Telemetry:** {telemetry.get('total_events', 0)} real events "
                    f"({telemetry.get('allowed_count', 0)} allowed, {telemetry.get('blocked_count', 0)} blocked) · "
                    f"Logins: {telemetry.get('login_success_count', 0)} ok / {telemetry.get('login_failed_count', 0)} failed · "
                    f"SLA (<50ms): {telemetry.get('under_50ms_pct', 100.0):.1f}% · "
                    f"ML Anomaly Detector: {ml_info.get('status', 'Active')} ({ml_info.get('anomaly_count', 0)} flagged)."
                )
            if not findings:
                findings.append(
                    "No active query rows or anomalies to clean yet. Execute a SQL query in **Query console** or open **Live statistics** for telemetry inspection."
                )
            steps.append("3. Ran dashboard & result hygiene diagnostics (zero dummy data).")
            target_page = "admin_stats" if role == "Admin" else "query_console"
            target_label = "Live statistics & health" if role == "Admin" else "Query console"
            return AIResponse(
                summary="\n\n".join(findings),
                provider="built-in-agent",
                model="bfsi-cleaner-v2",
                role=role,
                intent="cleaner_dashboard",
                agent_mode="cleaner_dashboard",
                suggested_page_key=target_page,
                suggested_page_label=target_label,
                steps=steps,
                warnings=guard_res.warnings,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        if resolved_mode == "sql_writer":
            if self._has_external_llm():
                try:
                    llm_resp = self.answer_and_summarize(
                        guard_res.safe_prompt,
                        role=role,
                        context_rows=context_rows,
                        context_sql=context_sql,
                    )
                    llm_resp.agent_mode = "sql_writer"
                    llm_resp.suggested_page_key = "query_console"
                    llm_resp.suggested_page_label = "Query console"
                    return llm_resp
                except Exception as exc:
                    guard_res.warnings.append(f"External LLM unavailable ({exc}); used schema SQL synthesizer.")

            draft_sql = sanitize_ai_sql(self._synthesize_schema_sql(low, role), max_limit=25)
            steps.append(f"3. Synthesized schema-verified read-only SQL: `{draft_sql}`")
            exec_res = self.engine.execute_query(sql=draft_sql, role=role, max_rows=25)
            steps.append(f"4. Verified through MaskingEngine in {exec_res.total_ms:.2f} ms ({exec_res.row_count} masked rows).")
            return AIResponse(
                summary=(
                    f"Generated a **{role}**-compliant read-only query (`{exec_res.row_count}` preview rows):\n\n"
                    f"```sql\n{draft_sql}\n```\n\n"
                    "Click **Load SQL into Query console** below to inspect or customize it."
                ),
                provider="built-in-agent",
                model="bfsi-sql-writer-v2",
                role=role,
                intent="sql_writer",
                agent_mode="sql_writer",
                sql_executed=draft_sql,
                rewritten_sql=exec_res.rewritten_sql,
                suggested_sql=draft_sql,
                suggested_page_key="query_console",
                suggested_page_label="Query console",
                row_count=exec_res.row_count,
                rows_preview=exec_res.rows[:10],
                steps=steps,
                warnings=guard_res.warnings,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        # Summarizer mode: prefer external LLM if configured, else clean masked structural summary
        if self._has_external_llm():
            return self.answer_and_summarize(
                guard_res.safe_prompt,
                role=role,
                context_rows=context_rows,
                context_sql=context_sql,
            )

        if context_rows:
            cols = list(context_rows[0].keys()) if context_rows else []
            steps.append(f"3. Summarized {len(context_rows)} masked console rows offline.")
            return AIResponse(
                summary=(
                    f"**Masked Console Summary ({role}):** Returned **{len(context_rows)} rows** across "
                    f"**{len(cols)} columns** (`{', '.join(cols[:8])}`). "
                    "Add a Gemini or OpenAI key for narrative executive briefings."
                ),
                provider="built-in-agent",
                model="bfsi-summarizer-v2",
                role=role,
                intent="summarize",
                agent_mode="summarizer",
                sql_executed=context_sql,
                row_count=len(context_rows),
                rows_preview=context_rows[:10],
                steps=steps,
                warnings=guard_res.warnings,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        return AIResponse(
            summary=(
                "No active query result in context yet. Ask me to **write a query**, **clean dashboard metrics**, "
                "or **guide you to any page**, or configure a Gemini/OpenAI key for full LLM narration."
            ),
            provider="built-in-agent",
            model="bfsi-summarizer-v2",
            role=role,
            intent="summarize",
            agent_mode="summarizer",
            steps=steps,
            warnings=guard_res.warnings,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )
