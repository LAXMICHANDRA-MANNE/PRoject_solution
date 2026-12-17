# `src/scanner/` — Automated PII Discovery & Classification Engine

## Aim & Role in Architecture
Solves Root Cause **P2** (manual column tagging misses new or obscured columns). Automatically inspects database schemas and samples non-null rows to classify columns into sensitivity tags (`PII_CARD`, `PII_GOV_ID`, `PII_CONTACT`, `PII_IDENTITY`, `FINANCIAL_CONFIDENTIAL`, `TEXT_EMBEDDED_PII`, `INTERNAL_REF`, `PUBLIC_NON_PII`) with target accuracy `F1 >= 0.95`.

## Files in This Folder
- **`__init__.py`**: Exposes `PIIScanner` and `ScanResult` models.
- **`validators.py`**: Pure, unit-tested format and check-digit validators: Luhn check for card numbers, Indian PAN (`[A-Z]{5}[0-9]{4}[A-Z]`), 12-digit Aadhaar pattern, US SSN (`900-999` synthetic / standard ranges), IFSC, Indian/US phone normalization, email, and UPI handle detection.
- **`detector.py`**: Executes metadata inspection + `WHERE col IS NOT NULL LIMIT N` value sampling via `src/db/`, scores regex/validator hit ratios alongside column-name hints (catching generic columns like `loan_applications.col_7` and Hinglish names like `pita_nm`), detects JSON/free-text columns with embedded PII, and emits structured tag confidence reports.

## How It Helps & Links to Other Folders
- Loads detection rules from [`../../config/pii_rules.yaml`](../../config/pii_rules.yaml).
- Queries target tables via [`../db/`](../db/README.md).
- Feeds discovered column classifications into [`../policy/`](../policy/README.md) (where manual overrides can also be applied).
- Benchmarked for `F1 >= 0.95` in [`../../tests/`](../../tests/README.md).
