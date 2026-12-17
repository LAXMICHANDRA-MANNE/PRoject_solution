"""PII scanner accuracy, confusion matrix, and unseen-schema generalization tests."""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.db.connector import DatabaseConnector
from src.scanner.detector import PIIScanner

# Ground-truth sensitive columns across all 9 Saffron Bank tables.
SENSITIVE_GROUND_TRUTH = {
    ("branches", "addr"): "PII_CONTACT",
    ("branches", "pincode"): "PII_CONTACT",
    ("branches", "branch_phone"): "PII_CONTACT",
    ("branches", "branch_email"): "PII_CONTACT",
    ("customers", "cust_nm"): "PII_IDENTITY",
    ("customers", "gender"): "PII_IDENTITY",
    ("customers", "dob_dt"): "PII_IDENTITY",
    ("customers", "mob_no"): "PII_CONTACT",
    ("customers", "emailid"): "PII_CONTACT",
    ("customers", "addr_line1"): "PII_CONTACT",
    ("customers", "addr_line2"): "PII_CONTACT",
    ("customers", "pincode"): "PII_CONTACT",
    ("customers", "pita_nm"): "PII_IDENTITY",
    ("customers", "alt_mob"): "PII_CONTACT",
    ("customers", "occupation"): "PII_IDENTITY",
    ("kyc_records", "pan_no"): "PII_GOV_ID",
    ("kyc_records", "aadhaar_no"): "PII_GOV_ID",
    ("kyc_records", "kyc_meta"): "TEXT_EMBEDDED_PII",
    ("international_customers", "ssn"): "PII_GOV_ID",
    ("international_customers", "us_addr"): "PII_CONTACT",
    ("international_customers", "us_zip"): "PII_CONTACT",
    ("international_customers", "us_phone"): "PII_CONTACT",
    ("international_customers", "residency_status"): "PII_IDENTITY",
    ("accounts", "curr_bal"): "FINANCIAL_CONFIDENTIAL",
    ("accounts", "nominee_nm"): "PII_IDENTITY",
    ("accounts", "od_limit_inr"): "FINANCIAL_CONFIDENTIAL",
    ("accounts", "int_rate_pct"): "FINANCIAL_CONFIDENTIAL",
    ("accounts", "extra_info"): "TEXT_EMBEDDED_PII",
    ("cards", "CARD_NO"): "PII_CARD",
    ("cards", "NAME_ON_CARD"): "PII_IDENTITY",
    ("cards", "CREDIT_LIMIT"): "FINANCIAL_CONFIDENTIAL",
    ("cards", "OUTSTANDING_AMT"): "FINANCIAL_CONFIDENTIAL",
    ("transactions", "amount_inr"): "FINANCIAL_CONFIDENTIAL",
    ("transactions", "narration"): "TEXT_EMBEDDED_PII",
    ("transactions", "bal_after"): "FINANCIAL_CONFIDENTIAL",
    ("support_tickets", "ticket_text"): "TEXT_EMBEDDED_PII",
    ("support_tickets", "notes"): "TEXT_EMBEDDED_PII",
    ("loan_applications", "amt_requested_inr"): "FINANCIAL_CONFIDENTIAL",
    ("loan_applications", "declared_income_inr"): "FINANCIAL_CONFIDENTIAL",
    ("loan_applications", "employer_nm"): "PII_IDENTITY",
    ("loan_applications", "credit_score"): "FINANCIAL_CONFIDENTIAL",
    ("loan_applications", "sanctioned_amt_inr"): "FINANCIAL_CONFIDENTIAL",
    ("loan_applications", "roi_pct"): "FINANCIAL_CONFIDENTIAL",
    ("loan_applications", "col_7"): "PII_GOV_ID",
    ("loan_applications", "remarks"): "TEXT_EMBEDDED_PII",
}


def test_scanner_f1_score_and_confusion_matrix() -> None:
    connector = DatabaseConnector("sqlite")
    try:
        report = PIIScanner().scan_database(connector)
    finally:
        connector.close()

    predicted = {(f.table, f.column): f.tag for f in report.findings}

    # Verify critical edge cases explicitly.
    assert predicted[("loan_applications", "col_7")] == "PII_GOV_ID"
    assert predicted[("customers", "pita_nm")] == "PII_IDENTITY"
    assert predicted[("cards", "CARD_NO")] == "PII_CARD"
    assert predicted[("international_customers", "ssn")] == "PII_GOV_ID"
    assert predicted[("support_tickets", "ticket_text")] == "TEXT_EMBEDDED_PII"
    assert predicted[("kyc_records", "kyc_meta")] == "TEXT_EMBEDDED_PII"
    assert predicted[("transactions", "rrn")] == "INTERNAL_REF"

    # Compute exact confusion counts across sensitive tags.
    sensitive_tags = set(SENSITIVE_GROUND_TRUTH.values())
    tp = fp = fn = tn = 0
    for key, tag in predicted.items():
        expected = SENSITIVE_GROUND_TRUTH.get(key)
        if expected is not None:
            if tag == expected:
                tp += 1
            else:
                fn += 1
        elif tag in sensitive_tags:
            fp += 1
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    assert (tp, fp, fn, tn) == (45, 0, 0, 75)
    assert f1 >= 0.95, f"Expected F1 >= 0.95, got {f1:.3f}"


def test_scanner_generalizes_to_unseen_schema(tmp_path: Path) -> None:
    """Verify scanner detects sensitive patterns on unseen tables with unfamiliar names."""
    unseen_db = tmp_path / "unseen.db"
    raw_conn = sqlite3.connect(str(unseen_db))
    raw_conn.execute(
        """
        CREATE TABLE unseen_customer_ext (
            rec_pk INTEGER PRIMARY KEY,
            fld_a TEXT,
            fld_b TEXT,
            fld_c TEXT,
            fld_d TEXT,
            mystery_blob TEXT,
            promo_tier TEXT
        );
        """
    )
    rows = [
        (1, None, "4111111199541924", "935-22-8793", "user1@bank.example", "Customer called about PAN OFSPG0000G and card 4111111199541924", "GOLD"),
        (2, "ABCDE0000F", "5555555555554444", "960-46-5982", "user2@bank.example", "Regular inquiry with no sensitive data attached here at all", "SILVER"),
        (3, None, "4111 1111 5465 5149", "912-34-5678", "user3@bank.example", "Need address update and email confirmation please", "GOLD"),
    ]
    raw_conn.executemany(
        "INSERT INTO unseen_customer_ext VALUES (?, ?, ?, ?, ?, ?, ?)", rows
    )
    raw_conn.commit()
    raw_conn.close()

    connector = DatabaseConnector("sqlite", db_url=f"sqlite:///{unseen_db}")
    try:
        report = PIIScanner().scan_database(connector)
    finally:
        connector.close()

    tags = {f.column: f.tag for f in report.findings}
    assert tags["fld_a"] == "PII_GOV_ID"
    assert tags["fld_b"] == "PII_CARD"
    assert tags["fld_c"] == "PII_GOV_ID"
    assert tags["fld_d"] == "PII_CONTACT"
    assert tags["mystery_blob"] == "TEXT_EMBEDDED_PII"
    assert tags["promo_tier"] == "UNKNOWN"
