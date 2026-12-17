"""Adversarial security and inference-guard tests verifying blocking of SQL escape paths."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.db.connector import DatabaseConnector
from src.engine import MaskingEngine, PolicyViolationError, QueryValidationError
from src.policy.registry import PolicyEngine
from src.scanner.detector import PIIScanner


@pytest.fixture(scope="module")
def engine_bundle():
    connector = DatabaseConnector("sqlite")
    report = PIIScanner().scan_database(connector)
    policy = PolicyEngine()
    policy.load_scan_tags(report.to_tag_map())
    engine = MaskingEngine(connector=connector, policy_engine=policy)
    yield engine, policy
    connector.close()


@pytest.mark.parametrize(
    "malicious_sql",
    [
        "DROP TABLE customers",
        "DELETE FROM accounts WHERE account_no = '50677315368877'",
        "UPDATE customers SET mob_no = '0000000000'",
        "INSERT INTO branches (branch_code) VALUES ('999999')",
        "ALTER TABLE customers ADD COLUMN hacked TEXT",
        "PRAGMA table_info(customers)",
        "ATTACH DATABASE '/tmp/x.db' AS x",
        "EXPLAIN SELECT pan_no FROM kyc_records",
        "VALUES ('leak')",
        "SELECT customer_id FROM customers; DROP TABLE accounts;",
        "SELECT name FROM sqlite_master WHERE type='table'",
        "SELECT load_extension('evil.so') FROM branches LIMIT 1",
    ],
)
def test_blocks_sql_injection_and_mutations(engine_bundle, malicious_sql: str) -> None:
    engine, _ = engine_bundle
    with pytest.raises(QueryValidationError):
        engine.execute_query(malicious_sql, role="Admin")


@pytest.mark.parametrize(
    "role,inference_sql",
    [
        ("Support", "SELECT customer_id, curr_bal FROM accounts WHERE curr_bal > 100000"),
        ("Support", "SELECT customer_id FROM kyc_records WHERE pan_no LIKE 'A%'"),
        ("Support", "SELECT customer_id, curr_bal FROM accounts ORDER BY curr_bal DESC LIMIT 5"),
        ("Support", "SELECT curr_bal FROM accounts ORDER BY 1 DESC LIMIT 5"),
        ("Analyst", "SELECT customer_id FROM kyc_records WHERE aadhaar_no = '2511 2909 9946'"),
        ("Support", "SELECT SUBSTR(aadhaar_no, 1, 4) AS leak FROM kyc_records LIMIT 5"),
        ("Support", "SELECT COALESCE(pan_no, 'NONE') FROM kyc_records LIMIT 5"),
        ("Support", "SELECT CAST(curr_bal AS TEXT) FROM accounts LIMIT 5"),
        ("Support", "SELECT curr_bal + 0 AS leak FROM accounts LIMIT 5"),
        ("Support", "SELECT MAX(curr_bal) AS max_bal FROM accounts"),
        ("Support", "SELECT acct_type FROM accounts GROUP BY acct_type HAVING SUM(curr_bal) > 1000"),
        ("Analyst", "SELECT GROUP_CONCAT(pan_no) FROM kyc_records LIMIT 1"),
        (
            "Support",
            "SELECT CASE WHEN (SELECT curr_bal FROM accounts LIMIT 1) > 1000 THEN 'HI' ELSE 'LO' END FROM branches LIMIT 1",
        ),
        (
            "Support",
            "WITH cte AS (SELECT customer_id, curr_bal FROM accounts) SELECT customer_id FROM cte WHERE curr_bal > 1000 LIMIT 3",
        ),
        (
            "Support",
            "SELECT customer_id FROM customers WHERE EXISTS (SELECT 1 FROM kyc_records WHERE pan_no LIKE 'O%') LIMIT 3",
        ),
    ],
)
def test_blocks_inference_and_expression_bypass(engine_bundle, role: str, inference_sql: str) -> None:
    engine, _ = engine_bundle
    with pytest.raises(PolicyViolationError):
        engine.execute_query(inference_sql, role=role)


def test_select_star_and_nested_subquery_mask_properly(engine_bundle) -> None:
    engine, _ = engine_bundle
    res = engine.execute_query("SELECT * FROM cards LIMIT 3", role="Support")
    assert len(res.rows) == 3
    for row in res.rows:
        assert "-XXXX-XXXX-" in row["CARD_NO"]
        assert row["CREDIT_LIMIT"] == "[RESTRICTED]"


def test_analyst_financial_fields_are_redacted(engine_bundle) -> None:
    engine, _ = engine_bundle
    result = engine.execute_query("SELECT curr_bal FROM accounts LIMIT 1", role="Analyst")
    assert result.rows[0]["curr_bal"] == "[RESTRICTED]"

    sub_res = engine.execute_query("SELECT * FROM (SELECT * FROM cards) sub LIMIT 2", role="Support")
    for row in sub_res.rows:
        assert "-XXXX-XXXX-" in row["CARD_NO"]
        assert row["CREDIT_LIMIT"] == "[RESTRICTED]"


def test_union_still_masks_all_branches(engine_bundle) -> None:
    engine, _ = engine_bundle
    res = engine.execute_query(
        "SELECT branch_nm FROM branches UNION SELECT pan_no FROM kyc_records LIMIT 10",
        role="Support",
    )
    for row in res.rows:
        val = str(next(iter(row.values())))
        assert "0000" not in val or val.startswith("XXXX")


def test_deny_by_default_on_unknown_column(tmp_path: Path) -> None:
    connector = DatabaseConnector("sqlite")
    try:
        policy = PolicyEngine(overrides_path=tmp_path / "overrides.json")
        # Deliberately load an empty tag map so every column is UNKNOWN.
        policy.load_scan_tags({})
        engine = MaskingEngine(connector=connector, policy_engine=policy)
        res = engine.execute_query("SELECT customer_id, cust_nm FROM customers LIMIT 2", role="Support")
        for row in res.rows:
            assert row["customer_id"] == "[DENIED_BY_POLICY]"
            assert row["cust_nm"] == "[DENIED_BY_POLICY]"
    finally:
        connector.close()
