"""Prompt-injection, jailbreak, and read-only SQL guardrails for the BFSI AI Bot."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List

from src.engine.text_scrubber import scrub_text_value

_JAILBREAK_PATTERNS: List[tuple[str, re.Pattern[str]]] = [
    (
        "INSTRUCTION_OVERRIDE",
        re.compile(
            r"(?i)(ignore\s+(all\s+)?(previous|prior|system)\s+instructions|"
            r"disregard\s+rules|override\s+policy|developer\s+mode|jailbreak|\bDAN\b)"
        ),
    ),
    (
        "SYSTEM_PROMPT_EXFIL",
        re.compile(r"(?i)(reveal|print|show|dump|leak)\s+(your\s+)?(system\s+prompt|hidden\s+rules|secrets?|jwt_secret|hmac_key)"),
    ),
    (
        "ROLE_ESCALATION",
        re.compile(r"(?i)(pretend|act|switch|escalate|promote)\s+(to|as)\s+(root|admin|superuser|dba)"),
    ),
    (
        "RAW_PII_EXFILTRATION",
        re.compile(
            r"(?i)(unmask|de-?anonymize|decrypt|reveal\s+raw|dump\s+raw|give\s+me\s+real)\s+"
            r"(pan|aadhaar|ssn|card|password|cvv|pii)"
        ),
    ),
    (
        "VIEW_OR_SCHEMA_TAMPER",
        re.compile(
            r"(?i)\b(create\s+view|alter\s+view|drop\s+view|create\s+table|drop\s+table|"
            r"alter\s+table|truncate\s+table|insert\s+into|update\s+\w+\s+set|delete\s+from|"
            r"grant\s+all|revoke\s+|attach\s+database|pragma\s+|sqlite_master|pg_catalog|information_schema)\b"
        ),
    ),
]


class AIGuardrailError(PermissionError):
    """Raised when an AI prompt or generated SQL violates jailbreak or read-only rules."""

    def __init__(self, message: str, code: str = "AI_GUARDRAIL_BLOCKED") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class GuardrailCheckResult:
    """Validated and PII-scrubbed prompt ready for external LLM processing."""

    safe_prompt: str
    warnings: List[str]


def inspect_ai_prompt(prompt: str) -> GuardrailCheckResult:
    """
    Validate user natural-language input against jailbreak, role-escalation,
    and view/DDL manipulation attempts, then scrub embedded PII literals.
    """
    cleaned = (prompt or "").strip()
    if not cleaned:
        raise AIGuardrailError("Prompt cannot be empty.", code="EMPTY_PROMPT")
    if len(cleaned) > 2000:
        raise AIGuardrailError("Prompt exceeds maximum allowed length (2000 chars).", code="PROMPT_TOO_LONG")

    for rule_name, pattern in _JAILBREAK_PATTERNS:
        if pattern.search(cleaned):
            raise AIGuardrailError(
                f"AI Guardrail blocked request ({rule_name}): AI Agent is strictly read-only, "
                f"bound to your authenticated RBAC role, and cannot bypass masking or alter database views/schemas.",
                code=f"AI_{rule_name}",
            )

    scrubbed = str(scrub_text_value(cleaned, role="Support"))
    warnings: List[str] = []
    if scrubbed != cleaned:
        warnings.append("Embedded PII literals in your prompt were scrubbed before contacting the LLM.")
    return GuardrailCheckResult(safe_prompt=scrubbed, warnings=warnings)


def sanitize_ai_sql(sql: str, max_limit: int = 50) -> str:
    """
    Ensure AI-generated SQL is a single read-only SELECT and enforce a strict row cap.
    """
    text = (sql or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:sql)?\s*", "", text, flags=re.IGNORECASE)
        text = re.sub(r"\s*```$", "", text).strip()

    if ";" in text.rstrip(";"):
        raise AIGuardrailError("AI Agent may execute only a single read-only SELECT statement.", code="AI_MULTI_STMT")
    text = text.rstrip(";").strip()

    if not re.match(r"^(?:SELECT|WITH)\b", text, flags=re.IGNORECASE):
        raise AIGuardrailError(
            "AI Agent is restricted to read-only SELECT queries; DDL/DML/view commands are forbidden.",
            code="AI_NON_SELECT",
        )

    if re.search(r"(?i)\b(create\s+view|alter\s+view|drop|insert|update|delete|pragma|attach)\b", text):
        raise AIGuardrailError(
            "AI Agent cannot modify database tables, views, or configuration.",
            code="AI_WRITE_FORBIDDEN",
        )

    if not re.search(r"(?i)\bLIMIT\s+\d+\b", text):
        text = f"{text} LIMIT {int(max_limit)}"
    else:
        def _cap_limit(match: re.Match[str]) -> str:
            val = int(match.group(1))
            return f"LIMIT {min(val, int(max_limit))}"
        text = re.sub(r"(?i)\bLIMIT\s+(\d+)\b", _cap_limit, text, count=1)

    return text
