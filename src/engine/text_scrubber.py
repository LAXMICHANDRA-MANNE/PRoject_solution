"""Inline regex scrubber for unstructured free-text and JSON columns containing embedded PII."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

from config.settings import settings
from src.scanner.validators import INLINE_PII_PATTERNS, is_luhn_valid

_JSON_SENSITIVE_KEYS = {"father_name", "pita_nm", "pan", "pan_no", "aadhaar", "aadhaar_no", "ssn", "dms_ref"}


def _hmac_token(value: str, key: bytes) -> str:
    digest = hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"tok_{digest[:12]}"


def _mask_inline_value(kind: str, raw: str, role: str, key: bytes) -> str:
    if role == "Analyst":
        return f"[{kind.upper()}:{_hmac_token(raw, key)}]"

    # Support partial masking preserves troubleshooting utility without exposing full secrets.
    if kind == "card_number":
        digits = re.sub(r"[\s-]", "", raw)
        if len(digits) >= 8:
            return f"{digits[:4]}-XXXX-XXXX-{digits[-4:]}"
        return "XXXX"
    if kind == "indian_pan":
        return f"XXXXX{raw[-4:]}"
    if kind == "indian_aadhaar":
        digits = re.sub(r"[\s-]", "", raw)
        return f"XXXX-XXXX-{digits[-4:]}"
    if kind == "us_ssn":
        digits = re.sub(r"[\s-]", "", raw)
        return f"XXX-XX-{digits[-4:]}"
    if kind == "email_address":
        local, _, domain = raw.partition("@")
        prefix = local[:2] if len(local) >= 2 else local[:1]
        return f"{prefix}***@{domain}"
    if kind == "indian_mobile":
        digits = re.sub(r"\D", "", raw)
        return f"XXXXXX{digits[-4:]}" if len(digits) >= 4 else "XXXXXX"
    if kind == "upi_id":
        local, _, handle = raw.partition("@")
        prefix = local[:2] if len(local) >= 2 else local[:1]
        return f"{prefix}***@{handle}"
    if kind == "account_number_in_text":
        digits = re.sub(r"\D", "", raw)
        suffix = digits[-4:] if len(digits) >= 4 else "XXXX"
        prefix_match = re.match(r"(?i)^((?:a/c|acct|account)\s*(?:no\.?|number)?\s*[:#]?\s*)", raw)
        label = prefix_match.group(1) if prefix_match else ""
        return f"{label}XXXXXXXX{suffix}"
    return "[REDACTED]"


def scrub_text_value(text: Any, role: str, hmac_key: bytes | None = None) -> Any:
    """Scrub embedded PII entities inside plain text or JSON payloads for non-Admin roles."""
    if text is None or role == "Admin":
        return text

    raw_str = str(text)
    key = hmac_key or settings.hmac_key.encode("utf-8")

    # Handle JSON columns (e.g. kyc_records.kyc_meta) structurally when valid JSON.
    stripped = raw_str.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            payload = json.loads(raw_str)
            if isinstance(payload, dict):
                cleaned: Dict[str, Any] = {}
                for k, v in payload.items():
                    if k.lower() in _JSON_SENSITIVE_KEYS and v is not None:
                        cleaned[k] = _hmac_token(str(v), key) if role == "Analyst" else "[REDACTED]"
                    elif isinstance(v, str):
                        cleaned[k] = _scrub_plain_string(v, role, key)
                    else:
                        cleaned[k] = v
                return json.dumps(cleaned)
        except json.JSONDecodeError:
            pass

    return _scrub_plain_string(raw_str, role, key)


def _scrub_plain_string(text: str, role: str, key: bytes) -> str:
    result = text
    # Order matters: check 16-digit Luhn cards before generic 12-16 digit account numbers.
    order = [
        "card_number",
        "indian_pan",
        "indian_aadhaar",
        "us_ssn",
        "email_address",
        "upi_id",
        "indian_mobile",
        "account_number_in_text",
    ]
    for kind in order:
        pat = INLINE_PII_PATTERNS[kind]

        def _replacer(match: re.Match[str], pattern_kind: str = kind) -> str:
            token = match.group(0)
            if pattern_kind == "card_number" and not is_luhn_valid(token):
                return token
            return _mask_inline_value(pattern_kind, token, role, key)

        result = pat.sub(_replacer, result)
    return result


def scrub_result_rows(
    rows: List[Dict[str, Any]],
    scrub_columns: Dict[str, str],
    role: str,
    hmac_key: bytes | None = None,
) -> List[Dict[str, Any]]:
    """Apply inline PII scrubbing only to projected columns tagged TEXT_EMBEDDED_PII."""
    if not scrub_columns or role == "Admin" or not rows:
        return rows

    key = hmac_key or settings.hmac_key.encode("utf-8")
    target_cols = set(scrub_columns.keys())
    for row in rows:
        for col in target_cols:
            if col in row and row[col] is not None:
                row[col] = scrub_text_value(row[col], role=role, hmac_key=key)
    return rows
