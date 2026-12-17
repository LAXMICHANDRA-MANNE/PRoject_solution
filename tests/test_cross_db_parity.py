"""Cross-database compatibility and 20-query dialect parity suite."""

from __future__ import annotations

import hashlib
import hmac
import sys
from pathlib import Path
from typing import List, Tuple

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import settings
from src.db.connector import DatabaseConnector
from src.engine import MaskingEngine
from src.engine.rewriter import _rfc2104_pads_hex, rewrite_query_ast
from src.engine.validator import validate_and_normalize_sql
from src.policy.registry import PolicyEngine
from src.scanner.detector import PIIScanner

# 20 representative BFSI queries covering joins, CTEs, uppercase cards, and free text.
TWENTY_PARITY_QUERIES: List[Tuple[str, str]] = [
    ("Admin", "SELECT branch_code, branch_nm, city, region FROM branches ORDER BY branch_code LIMIT 5"),
    ("Support", "SELECT customer_id, cust_nm, mob_no, emailid FROM customers LIMIT 5"),
    ("Analyst", "SELECT customer_id, cust_nm, mob_no, emailid FROM customers LIMIT 5"),
    ("Support", "SELECT kyc_id, customer_id, pan_no, aadhaar_no, kyc_status FROM kyc_records LIMIT 5"),
    ("Analyst", "SELECT kyc_id, customer_id, pan_no, aadhaar_no, kyc_status FROM kyc_records LIMIT 5"),
    ("Support", "SELECT customer_id, ssn, us_addr, us_phone, residency_status FROM international_customers LIMIT 5"),
    ("Analyst", "SELECT customer_id, ssn, us_city, us_state, fatca_flag FROM international_customers LIMIT 5"),
    ("Support", "SELECT account_no, customer_id, acct_type, curr_bal, acct_status FROM accounts LIMIT 5"),
    ("Analyst", "SELECT account_no, customer_id, acct_type, curr_bal, acct_status FROM accounts LIMIT 5"),
    ("Support", "SELECT CARD_REF, CUSTOMER_ID, CARD_NO, CARD_NETWORK, CARD_STATUS FROM cards LIMIT 5"),
    ("Analyst", "SELECT CARD_REF, CUSTOMER_ID, CARD_NO, CARD_NETWORK, CARD_STATUS FROM cards LIMIT 5"),
    ("Support", "SELECT txn_id, account_no, amount_inr, dr_cr, channel, bal_after FROM transactions LIMIT 5"),
    ("Analyst", "SELECT channel, dr_cr, COUNT(*) AS cnt, SUM(amount_inr) AS total FROM transactions GROUP BY channel, dr_cr"),
    ("Support", "SELECT ticket_id, customer_id, category, priority, ticket_text, notes FROM support_tickets LIMIT 5"),
    ("Analyst", "SELECT ticket_id, customer_id, category, status, ticket_text FROM support_tickets LIMIT 5"),
    ("Support", "SELECT app_id, customer_id, loan_type, col_7, decision FROM loan_applications LIMIT 5"),
    ("Analyst", "SELECT app_id, customer_id, loan_type, declared_income_inr, credit_score, col_7 FROM loan_applications LIMIT 5"),
    ("Analyst", "SELECT c.customer_id, c.city, COUNT(a.account_no) AS num_accts FROM customers c JOIN accounts a ON c.customer_id = a.customer_id GROUP BY c.customer_id, c.city LIMIT 5"),
    ("Support", "SELECT c.customer_id, c.cust_nm, a.curr_bal, cd.CARD_NO FROM customers c JOIN accounts a ON c.customer_id = a.customer_id JOIN cards cd ON a.account_no = cd.LINKED_ACCT LIMIT 5"),
    ("Analyst", "WITH active_accts AS (SELECT account_no, customer_id, curr_bal FROM accounts WHERE acct_status = 'ACTIVE') SELECT customer_id, COUNT(account_no) AS active_cnt FROM active_accts GROUP BY customer_id LIMIT 5"),
]


def test_rfc2104_hmac_matches_across_sqlite_postgres_mysql_formulas() -> None:
    """Prove Python hmac_mask and native Postgres/MySQL nested SHA256 pads yield identical hashes."""
    sample = "OFSPG0000G"
    key = settings.hmac_key.encode("utf-8")
    expected = "tok_" + hmac.new(key, sample.encode("utf-8"), hashlib.sha256).hexdigest()[:16]

    ipad_hex, opad_hex = _rfc2104_pads_hex(key)
    ipad = bytes.fromhex(ipad_hex)
    opad = bytes.fromhex(opad_hex)
    inner = hashlib.sha256(ipad + sample.encode("utf-8")).digest()
    outer = hashlib.sha256(opad + inner).hexdigest()
    assert f"tok_{outer[:16]}" == expected


def test_twenty_queries_rewrite_across_all_three_dialects() -> None:
    """Verify all 20 benchmark queries transpile cleanly for sqlite, postgres, and mysql."""
    connector = DatabaseConnector("sqlite")
    try:
        schema = connector.get_schema()
        report = PIIScanner().scan_database(connector)
        policy = PolicyEngine()
        policy.load_scan_tags(report.to_tag_map())

        assert len(TWENTY_PARITY_QUERIES) == 20
        for dialect in ("sqlite", "postgres", "mysql"):
            for role, sql in TWENTY_PARITY_QUERIES:
                validated = validate_and_normalize_sql(sql, schema=schema, dialect=dialect)
                rewritten = rewrite_query_ast(validated, role=role, policy_engine=policy, schema=schema)
                assert rewritten.rewritten_sql.strip().upper().startswith(("SELECT", "WITH"))
                if dialect == "postgres" and "cards" in sql:
                    assert '"CARD_NO"' in rewritten.rewritten_sql
    finally:
        connector.close()


def test_twenty_queries_execute_cleanly_on_sqlite() -> None:
    """Execute all 20 queries live against Saffron Bank SQLite and verify masking invariants."""
    connector = DatabaseConnector("sqlite")
    try:
        report = PIIScanner().scan_database(connector)
        policy = PolicyEngine()
        policy.load_scan_tags(report.to_tag_map())
        engine = MaskingEngine(connector=connector, policy_engine=policy)

        for idx, (role, sql) in enumerate(TWENTY_PARITY_QUERIES, start=1):
            res = engine.execute_query(sql, role=role)
            assert res.row_count > 0, f"Query {idx} returned 0 rows"

            if role == "Support" and "CARD_NO" in res.columns:
                assert "-XXXX-XXXX-" in res.rows[0]["CARD_NO"]
            if role == "Support" and "curr_bal" in res.columns:
                assert res.rows[0]["curr_bal"] == "[RESTRICTED]"
            if role == "Analyst" and "pan_no" in res.columns:
                assert str(res.rows[0]["pan_no"]).startswith("tok_")
            if role == "Support" and "ticket_text" in res.columns:
                # Ensure raw 16-digit Luhn card strings do not survive inline scrubbing.
                for row in res.rows:
                    assert "5105105184750255" not in str(row["ticket_text"])
    finally:
        connector.close()
