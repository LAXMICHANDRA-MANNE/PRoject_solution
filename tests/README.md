# `tests/` — Automated Verification & Benchmark Suite

## Aim & Role in Architecture
Provides objective, reproducible proof for all five quantitative metrics defined in the Round-1 specification (`BFSI_01.pdf`) and guards against regressions as features or hackathon-day rules are added.

## Files in This Folder
- **`test_scanner.py`**: Compares automated PII detection output against a manually labeled ground-truth manifest of all columns across the 9 Saffron Bank tables, asserting `F1 >= 0.95` (including `loan_applications.col_7` and `customers.pita_nm`).
- **`test_engine_security.py`**: Automated attack suite verifying `100%` blocking of DML/DDL, stacked queries, `SELECT *` bypass attempts, `WHERE`/`ORDER BY`/`LIKE`/arithmetic inference probes on restricted columns, and unknown-column `DENY` fallback.
- **`test_cross_db_parity.py`**: Runs 20 representative banking queries across SQLite, PostgreSQL, and MySQL dialects (live DBs when available, plus dialect AST parity) and verifies identical masked outputs.
- **`test_api.py`**: End-to-end FastAPI JWT role-isolation, audit logging, and pre/post bank DB checksum invariance (`0` mutations).
- **`test_ui.py`**: Headless Streamlit `AppTest` verification ensuring `streamlit_app.py` renders, executes masked queries, and runs 3-role comparison without exceptions.

## How It Helps & Links to Other Folders
- Tests modules in [`../src/`](../src/README.md) against policies in [`../config/`](../config/README.md).
- Executed via `pytest` and complemented by CLI profilers in [`../scripts/`](../../scripts/README.md).
