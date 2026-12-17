"""Deterministic format and check-digit validators for structured and free-text PII."""

from __future__ import annotations

import re
from typing import Callable, Dict, Pattern

_PAN_RE = re.compile(r"^[A-Z]{5}[0-9]{4}[A-Z]$")
_AADHAAR_RE = re.compile(r"^[2-9][0-9]{11}$")
_SSN_RE = re.compile(r"^(?!000|666)\d{3}[- ]?(?!00)\d{2}[- ]?(?!0000)\d{4}$")
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_INDIAN_MOBILE_RE = re.compile(r"^(?:(?:\+91|91|0)[\s-]?)?[6-9]\d{4}[\s-]?\d{5}$")
_US_PHONE_RE = re.compile(r"^(?:\+1[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}$")
_UPI_RE = re.compile(r"^[a-zA-Z0-9._-]{3,}@[a-zA-Z0-9]{3,}$")


def _digits_only(value: str) -> str:
    return re.sub(r"[\s-]", "", value.strip())


def is_luhn_valid(value: str) -> bool:
    """Validate 13-19 digit payment card numbers using the Luhn mod-10 algorithm."""
    digits = _digits_only(str(value))
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False

    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def is_indian_pan(value: str) -> bool:
    """Validate Indian Permanent Account Number (AAAAA9999A)."""
    return bool(_PAN_RE.match(str(value).strip().upper()))


def is_indian_aadhaar(value: str) -> bool:
    """Validate 12-digit Aadhaar format (accepts space/hyphen grouping)."""
    digits = _digits_only(str(value))
    return bool(_AADHAAR_RE.match(digits))


def is_us_ssn(value: str) -> bool:
    """Validate US SSN layout (supports 900-999 synthetic range)."""
    cleaned = str(value).strip()
    if not re.match(r"^\d{3}[- ]\d{2}[- ]\d{4}$", cleaned) and not re.match(r"^\d{9}$", cleaned):
        return False
    return bool(_SSN_RE.match(cleaned))


def is_email(value: str) -> bool:
    """Validate email addresses including reserved .example domains."""
    return bool(_EMAIL_RE.match(str(value).strip()))


def is_indian_mobile(value: str) -> bool:
    """Validate Indian mobile numbers with optional +91/0 prefix and spacing."""
    return bool(_INDIAN_MOBILE_RE.match(str(value).strip()))


def is_us_phone(value: str) -> bool:
    """Validate North American 10-digit phone numbers."""
    return bool(_US_PHONE_RE.match(str(value).strip()))


def is_upi_id(value: str) -> bool:
    """Validate UPI handles (user@bankhandle without DNS dot)."""
    text = str(value).strip()
    if "." in text.split("@")[-1]:
        return False
    return bool(_UPI_RE.match(text))


VALIDATOR_REGISTRY: Dict[str, Callable[[str], bool]] = {
    "luhn_card": is_luhn_valid,
    "indian_pan": is_indian_pan,
    "indian_aadhaar": is_indian_aadhaar,
    "us_ssn": is_us_ssn,
    "email_address": is_email,
    "indian_mobile": is_indian_mobile,
    "us_phone": is_us_phone,
    "upi_id": is_upi_id,
}


# Inline regex patterns for detecting/scrubbing PII inside unstructured text & JSON.
INLINE_PII_PATTERNS: Dict[str, Pattern[str]] = {
    "card_number": re.compile(r"\b(?:\d{4}[\s-]?){3}\d{4}\b"),
    "indian_pan": re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
    "indian_aadhaar": re.compile(r"\b[2-9]\d{3}[\s-]\d{4}[\s-]\d{4}\b|\b[2-9]\d{11}\b"),
    "us_ssn": re.compile(r"\b\d{3}[-\s]\d{2}[-\s]\d{4}\b"),
    "email_address": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "indian_mobile": re.compile(r"(?:(?:\+91|91|0)[\s-]?)?\b[6-9]\d{4}[\s-]?\d{5}\b"),
    "upi_id": re.compile(r"\b[a-zA-Z0-9._-]{3,}@[a-zA-Z]{3,}upi\b"),
    "account_number_in_text": re.compile(r"(?i)(?:a/c|acct|account)\s*(?:no\.?|number)?\s*[:#]?\s*\d{10,16}|\b\d{12,16}\b"),
}
