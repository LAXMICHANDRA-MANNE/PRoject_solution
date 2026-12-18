"""PII-safe NLP parsing, domain sentiment scoring, and BFSI query intent extraction."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Sequence

from src.engine.text_scrubber import scrub_text_value

_NEGATIVE_CUES = {
    "fraud": -0.9,
    "stolen": -0.9,
    "lost": -0.7,
    "unauthorized": -0.9,
    "scam": -0.9,
    "blocked": -0.6,
    "rejected": -0.6,
    "dispute": -0.7,
    "failed": -0.6,
    "urgent": -0.5,
    "escalate": -0.6,
    "angry": -0.7,
    "delay": -0.5,
    "error": -0.5,
    "hacked": -0.9,
    "missing": -0.6,
    "wrong": -0.5,
    "chargeback": -0.7,
}

_POSITIVE_CUES = {
    "resolved": 0.7,
    "approved": 0.7,
    "thank": 0.8,
    "thanks": 0.8,
    "helpful": 0.7,
    "verified": 0.5,
    "restored": 0.6,
    "completed": 0.5,
    "activated": 0.6,
    "settled": 0.6,
}

_URGENCY_CUES = {"fraud", "stolen", "unauthorized", "urgent", "escalate", "hacked", "lost", "scam"}

_ENTITY_TABLE_HINTS = {
    "customers": ("customer", "cust", "client", "city", "pincode"),
    "accounts": ("account", "balance", "curr_bal", "branch", "ifsc", "savings"),
    "cards": ("card", "credit", "debit", "cvv", "limit"),
    "loan_applications": ("loan", "emi", "credit_score", "income", "rejected", "approved"),
    "kyc_records": ("kyc", "pan", "aadhaar", "verification"),
    "support_tickets": ("ticket", "complaint", "support", "note", "sentiment"),
    "transactions": ("txn", "transaction", "upi", "transfer", "amount"),
    "international_customers": ("nri", "ssn", "international", "us_"),
}


@dataclass(frozen=True)
class SentimentResult:
    """Sentiment and escalation urgency analysis over PII-scrubbed text."""

    scrubbed_text: str
    sentiment: str
    polarity: float
    urgency_score: float
    matched_cues: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class NLIntent:
    """Parsed intent and target BFSI tables extracted from natural language."""

    intent: str
    target_tables: List[str]
    keywords: List[str]
    wants_aggregation: bool
    wants_pii_summary: bool

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def analyze_text_sentiment(text: Any) -> SentimentResult:
    """Scrub embedded PII first, then score BFSI sentiment and escalation urgency."""
    scrubbed = str(scrub_text_value("" if text is None else str(text), role="Support"))
    tokens = re.findall(r"[a-zA-Z_]+", scrubbed.lower())
    if not tokens:
        return SentimentResult(
            scrubbed_text=scrubbed,
            sentiment="Neutral",
            polarity=0.0,
            urgency_score=0.0,
        )

    score_sum = 0.0
    hits: List[str] = []
    urgency_hits = 0
    for tok in tokens:
        if tok in _NEGATIVE_CUES:
            score_sum += _NEGATIVE_CUES[tok]
            hits.append(tok)
        elif tok in _POSITIVE_CUES:
            score_sum += _POSITIVE_CUES[tok]
            hits.append(tok)
        if tok in _URGENCY_CUES:
            urgency_hits += 1

    polarity = max(-1.0, min(1.0, round(score_sum / max(1, len(hits) ** 0.5), 3)))
    urgency = min(1.0, round(urgency_hits * 0.35, 3))

    if urgency >= 0.35 and polarity <= -0.35:
        label = "Urgent / Negative"
    elif polarity <= -0.20:
        label = "Negative"
    elif polarity >= 0.20:
        label = "Positive"
    else:
        label = "Neutral"

    return SentimentResult(
        scrubbed_text=scrubbed,
        sentiment=label,
        polarity=polarity,
        urgency_score=urgency,
        matched_cues=sorted(set(hits)),
    )


def analyze_table_sentiment(
    rows: Sequence[Dict[str, Any]],
    text_column: str = "ticket_text",
) -> Dict[str, Any]:
    """Summarize sentiment distribution across support tickets or customer notes."""
    counts: Dict[str, int] = {"Urgent / Negative": 0, "Negative": 0, "Neutral": 0, "Positive": 0}
    enriched: List[Dict[str, Any]] = []
    polarities: List[float] = []
    for row in rows:
        res = analyze_text_sentiment(row.get(text_column, ""))
        counts[res.sentiment] = counts.get(res.sentiment, 0) + 1
        polarities.append(res.polarity)
        enriched.append(
            {
                **row,
                "sentiment": res.sentiment,
                "polarity": res.polarity,
                "urgency_score": res.urgency_score,
                "nlp_cues": ", ".join(res.matched_cues),
            }
        )
    avg_polarity = round(sum(polarities) / len(polarities), 3) if polarities else 0.0
    return {
        "total_analyzed": len(rows),
        "avg_polarity": avg_polarity,
        "distribution": counts,
        "rows": enriched,
    }


def parse_nl_intent(prompt: str) -> NLIntent:
    """Extract structured BFSI query intent and relevant tables from a natural-language prompt."""
    lowered = prompt.lower()
    tokens = re.findall(r"[a-zA-Z0-9_]+", lowered)
    matched_tables = [
        tbl
        for tbl, cues in _ENTITY_TABLE_HINTS.items()
        if any(cue in lowered for cue in cues)
    ]
    if any(w in lowered for w in ("summarize", "summary", "overview", "brief", "digest")):
        intent = "summarize"
    elif any(w in lowered for w in ("risk", "anonymity", "k-anonymity", "diversity", "privacy")):
        intent = "compliance_check"
    elif any(w in lowered for w in ("fraud", "blocked", "attack", "anomaly", "audit", "who")):
        intent = "anomaly_scan"
    elif any(w in lowered for w in ("count", "average", "avg", "total", "trend", "top", "group")):
        intent = "sql_explore"
    else:
        intent = "general_qa"

    wants_agg = any(w in lowered for w in ("count", "sum", "avg", "average", "how many", "breakdown", "group"))
    wants_pii = any(w in lowered for w in ("pii", "mask", "pan", "aadhaar", "card", "ssn", "sensitive"))
    return NLIntent(
        intent=intent,
        target_tables=matched_tables or ["customers", "accounts"],
        keywords=tokens[:12],
        wants_aggregation=wants_agg,
        wants_pii_summary=wants_pii,
    )
