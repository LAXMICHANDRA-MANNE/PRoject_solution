"""Tests for Contextual NER, Hierarchical Generalization, k-anonymity/l-diversity, and NLP Sentiment."""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.db.connector import DatabaseConnector
from src.engine import MaskingEngine
from src.nlp.analyzer import analyze_text_sentiment, parse_nl_intent
from src.policy.registry import PolicyEngine
from src.privacy.generalizer import build_generalize_sql, generalize_value
from src.privacy.risk_metrics import apply_equivalence_suppression, evaluate_privacy_risk
from src.scanner.detector import PIIScanner


def test_contextual_ner_and_generalize_rewriter(tmp_path: Path) -> None:
    connector = DatabaseConnector("sqlite")
    scanner = PIIScanner()
    report = scanner.scan_database(connector)

    col7 = next(f for f in report.findings if f.table == "loan_applications" and f.column == "col_7")
    assert col7.tag == "PII_GOV_ID"
    assert col7.contextual_precision >= 0.85
    assert col7.detected_entities.get("indian_pan", 0) > 0

    # Verify GENERALIZE SQL pushdown across all 3 dialects
    for dialect in ("sqlite", "postgres", "mysql"):
        sql_year = build_generalize_sql("dob_dt", dialect, {"strategy": "year_only"})
        assert "SUBSTR" in sql_year
        sql_band = build_generalize_sql("curr_bal", dialect, {"strategy": "numeric_band"})
        assert "CASE" in sql_band and "<1L" in sql_band

    # Verify custom role using GENERALIZE action executes cleanly on SQLite
    policy = PolicyEngine(
        overrides_path=tmp_path / "ov.json",
        role_policies_path=tmp_path / "rp.json",
    )
    policy.load_scan_tags(report.to_tag_map())
    policy.upsert_role_policy(
        "PrivacyAnalyst",
        description="Uses GENERALIZE on financial & identity columns",
        policies={
            "PII_CARD": "HASH",
            "PII_GOV_ID": "DENY",
            "PII_CONTACT": "GENERALIZE",
            "PII_IDENTITY": "GENERALIZE",
            "FINANCIAL_CONFIDENTIAL": "GENERALIZE",
            "TEXT_EMBEDDED_PII": "SCRUB_TEXT",
            "INTERNAL_REF": "HASH",
            "PUBLIC_NON_PII": "RAW",
            "UNKNOWN": "DENY",
        },
    )
    engine = MaskingEngine(connector=connector, policy_engine=policy)
    res = engine.execute_query(
        sql="SELECT c.customer_id, c.dob_dt, c.pincode, a.curr_bal FROM customers c JOIN accounts a ON c.customer_id = a.customer_id LIMIT 5",
        role="PrivacyAnalyst",
    )
    assert res.row_count == 5
    row0 = res.rows[0]
    assert len(str(row0["dob_dt"])) == 4  # year_only
    assert str(row0["pincode"]).endswith("***")  # prefix_3
    assert row0["curr_bal"] in {"<1L", "1L-5L", "5L-25L", "25L+"}
    assert res.total_ms < 50.0
    connector.close()


def test_equivalence_partitioning_l_diversity_and_nlp() -> None:
    rows = [
        {"city": "Bengaluru", "pincode": "560001", "decision": "APPROVED"},
        {"city": "Bengaluru", "pincode": "560002", "decision": "REJECTED"},
        {"city": "Bengaluru", "pincode": "560003", "decision": "APPROVED"},
        {"city": "Mumbai", "pincode": "400001", "decision": "REJECTED"},
    ]
    report = evaluate_privacy_risk(
        rows=rows,
        quasi_identifiers=["city", "pincode"],
        sensitive_column="decision",
        target_k=2,
        generalize_map={"pincode": "prefix_3"},
    )
    assert report.equivalence_classes == 2
    assert report.min_k == 1
    assert report.suppressed_rows == 1

    suppressed = apply_equivalence_suppression(
        rows=rows,
        quasi_identifiers=["city", "pincode"],
        target_k=2,
        generalize_map={"pincode": "prefix_3"},
    )
    mumbai_row = next(r for r in suppressed if r["decision"] == "REJECTED" and r["city"] == "[SUPPRESSED_K]")
    assert mumbai_row["pincode"] == "[SUPPRESSED_K]"

    assert generalize_value(125000, "numeric_band") == "1L-5L"

    # NLP sentiment must scrub embedded PII first
    sent = analyze_text_sentiment(
        "Urgent fraud! My PAN OFSPG0000G card was stolen and unauthorized txn happened!"
    )
    assert "OFSPG0000G" not in sent.scrubbed_text
    assert sent.sentiment == "Urgent / Negative"
    assert sent.urgency_score >= 0.7

    intent = parse_nl_intent("Summarize recent rejected loan applications without PII")
    assert intent.intent == "summarize"
    assert "loan_applications" in intent.target_tables
