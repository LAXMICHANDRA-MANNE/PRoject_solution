# `tests/` — Automated Verification & Benchmark Suite

## Aim & Role in Architecture
Provides reproducible checks for key prototype behaviors and guards against regressions. Passing this suite does not prove universal security or generalize scanner accuracy beyond the labeled data.

## Files in This Folder
- **`test_scanner.py`**: Compares automated PII detection output against a manually labeled ground-truth manifest of all columns across the 9 Saffron Bank tables, asserting `F1 >= 0.95` (including `loan_applications.col_7` and `customers.pita_nm`).
- **`test_engine_security.py`**: Tests blocking of a defined set of DML/DDL, stacked-query, system-table, function, and masked-column inference cases, plus unknown-tag denial.
- **`test_cross_db_parity.py`**: Transpiles 20 representative queries for SQLite, PostgreSQL, and MySQL; executes all 20 against SQLite. A separate manual smoke check ran one representative masked card query live on all three backends.
- **`test_api.py`**: End-to-end FastAPI JWT role-isolation, audit logging, and pre/post bank DB checksum invariance (`0` mutations).
- **`test_ui.py`**: Headless Streamlit `AppTest` verification ensuring `streamlit_app.py` renders, executes masked queries, and runs 3-role comparison without exceptions.

## How It Helps & Links to Other Folders
- Tests modules in [`../src/`](../src/README.md) against policies in [`../config/`](../config/README.md).
- Executed via `pytest` and complemented by CLI profilers in [`../scripts/`](../../scripts/README.md).
