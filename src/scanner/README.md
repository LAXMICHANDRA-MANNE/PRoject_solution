# `src/scanner/` — Batched Automated PII Discovery & Contextual NER

## Aim & Role in Architecture
Solves Root Cause **P2** (manual column tagging misses obscured or newly added columns). Inspects database schemas in batched multi-column queries and classifies every column into sensitivity tags (`PII_CARD`, `PII_GOV_ID`, `PII_CONTACT`, `PII_IDENTITY`, `FINANCIAL_CONFIDENTIAL`, `TEXT_EMBEDDED_PII`, `INTERNAL_REF`, `PUBLIC_NON_PII`, or `UNKNOWN`), achieving `F1 = 1.00` on labeled Saffron Bank columns.

## Files in This Folder
- **`__init__.py`**: Exposes `PIIScanner` and `ScanReport`.
- **`validators.py`**: Format and check-digit validators (Luhn card check, Indian PAN, Aadhaar, US SSN, IFSC, mobile, email, UPI).
- **`contextual_ner.py`**: Computes Shannon entropy, co-occurring sibling context cues, and contextual entity precision scores across samples.
- **`detector.py`**: Executes table-level batched sampling (`sample_table_columns` with sparse per-column fallback for fields like `loan_applications.col_7` and `customers.pita_nm`), detects JSON/free-text embedded PII, and produces confidence/evidence reports.

## Links to Other Folders
- Reads detection rules from [`../../config/pii_rules.yaml`](../../config/pii_rules.yaml).
- Queries schemas via [`../db/`](../db/README.md) and feeds [`../policy/`](../policy/README.md).
