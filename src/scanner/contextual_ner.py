"""Contextual and high-precision entity detection augmenting rule-based PII scanning."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Sequence

from src.scanner.validators import INLINE_PII_PATTERNS, VALIDATOR_REGISTRY

_DOMAIN_CONTEXT_TERMS: Dict[str, tuple[str, ...]] = {
    "PII_CARD": ("card", "cvv", "expiry", "issuer", "visa", "mastercard", "rupay"),
    "PII_GOV_ID": ("kyc", "pan", "aadhaar", "aadhar", "ssn", "tax", "tin", "passport", "gov"),
    "PII_CONTACT": ("phone", "mob", "email", "mail", "addr", "pin", "zip", "contact", "city"),
    "PII_IDENTITY": ("cust", "name", "dob", "birth", "gender", "nominee", "father", "pita"),
    "FINANCIAL_CONFIDENTIAL": ("bal", "amt", "amount", "income", "salary", "loan", "credit", "score", "limit", "roi"),
    "TEXT_EMBEDDED_PII": ("ticket", "note", "remark", "narration", "meta", "comment", "desc", "text"),
}


@dataclass(frozen=True)
class ContextualEntityScore:
    """High-precision contextual classification profile for a column."""

    table: str
    column: str
    contextual_tag: str
    precision_score: float
    entropy_bits: float
    detected_entities: Dict[str, int] = field(default_factory=dict)
    context_signals: List[str] = field(default_factory=list)


def _shannon_entropy(values: Sequence[str]) -> float:
    if not values:
        return 0.0
    joined = "".join(values[:100])
    if not joined:
        return 0.0
    counts = Counter(joined)
    total = len(joined)
    return round(
        -sum((c / total) * math.log2(c / total) for c in counts.values() if c > 0),
        3,
    )


def score_column_context(
    table: str,
    column: str,
    sibling_columns: Sequence[str],
    samples: Sequence[object],
) -> ContextualEntityScore:
    """
    Compute contextual entity precision using table/sibling semantics,
    validator hit ratios, inline entity counts, and character entropy.
    """
    str_samples = [str(v).strip() for v in samples if v is not None and str(v).strip()]
    entropy = _shannon_entropy(str_samples)
    context_corpus = " ".join([table, column, *sibling_columns]).lower()

    # 1. Contextual affinity across neighboring schema columns
    affinity: Dict[str, float] = {}
    signals: List[str] = []
    for tag, keywords in _DOMAIN_CONTEXT_TERMS.items():
        hits = [kw for kw in keywords if kw in context_corpus]
        if hits:
            affinity[tag] = min(0.45, 0.12 * len(hits))
            signals.append(f"{tag}:context({','.join(hits[:3])})")

    # 2. High-precision value validator match counts
    entity_counts: Dict[str, int] = {}
    best_validator_tag = "PUBLIC_NON_PII"
    best_validator_ratio = 0.0
    validator_tag_map = {
        "luhn_card": "PII_CARD",
        "indian_pan": "PII_GOV_ID",
        "indian_aadhaar": "PII_GOV_ID",
        "us_ssn": "PII_GOV_ID",
        "email_address": "PII_CONTACT",
        "indian_mobile": "PII_CONTACT",
        "us_phone": "PII_CONTACT",
        "ifsc_code": "INTERNAL_REF",
        "upi_id": "INTERNAL_REF",
    }

    if str_samples:
        for val_name, fn in VALIDATOR_REGISTRY.items():
            matched = sum(1 for item in str_samples if fn(item))
            if matched > 0:
                entity_counts[val_name] = matched
                ratio = matched / len(str_samples)
                if ratio > best_validator_ratio:
                    best_validator_ratio = ratio
                    best_validator_tag = validator_tag_map.get(val_name, "PUBLIC_NON_PII")

        # 3. Inline free-text entity extraction
        for pat_name, pattern in INLINE_PII_PATTERNS.items():
            inline_hits = sum(1 for item in str_samples if pattern.search(item))
            if inline_hits > 0:
                entity_counts[f"inline_{pat_name}"] = inline_hits

    # 4. Combine evidence into calibrated precision score
    if best_validator_ratio >= 0.35:
        ctx_boost = affinity.get(best_validator_tag, 0.0)
        precision = min(0.99, round(0.55 + 0.40 * best_validator_ratio + 0.10 * ctx_boost, 3))
        chosen_tag = best_validator_tag
        signals.append(f"validator_ratio={best_validator_ratio:.2f}")
    elif any(k.startswith("inline_") for k in entity_counts) and any(
        len(s) >= 30 for s in str_samples
    ):
        inline_max = max(v for k, v in entity_counts.items() if k.startswith("inline_"))
        ratio = inline_max / max(1, len(str_samples))
        chosen_tag = "TEXT_EMBEDDED_PII"
        precision = min(0.96, round(0.60 + 0.35 * ratio, 3))
        signals.append(f"inline_entity_ratio={ratio:.2f}")
    else:
        # Purely contextual schema inference for numeric/textual fields
        col_lower = column.lower()
        chosen_tag = "PUBLIC_NON_PII"
        best_score = 0.0
        for tag, keywords in _DOMAIN_CONTEXT_TERMS.items():
            direct_hits = sum(1 for kw in keywords if re.search(rf"\b{re.escape(kw)}|{re.escape(kw)}", col_lower))
            score = direct_hits * 0.30 + affinity.get(tag, 0.0)
            if score > best_score:
                best_score = score
                chosen_tag = tag
        precision = min(0.90, round(max(0.35, best_score), 3)) if best_score > 0 else 0.50

    return ContextualEntityScore(
        table=table,
        column=column,
        contextual_tag=chosen_tag,
        precision_score=precision,
        entropy_bits=entropy,
        detected_entities=entity_counts,
        context_signals=signals,
    )
