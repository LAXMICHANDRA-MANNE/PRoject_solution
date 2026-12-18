# `src/engine/` — SQLGlot AST Validator, Inference Guard, Row Caps & Rewriter

## Aim & Role in Architecture
Core security heart of the platform. Parses every query into a `sqlglot` AST, blocks write statements and side-channel inference attacks, applies lightweight outer `LIMIT` clamping (`1,000` rows default), rewrites projected columns into dialect-native masked expressions (`sqlite`, `postgres`, `mysql`), and scrubs embedded PII from free-text/JSON cells.

## Files in This Folder
- **`__init__.py`**: Orchestrates `validate -> guard -> rewrite -> limit_cap -> execute -> post_scrub` via `MaskingEngine` (default `max_rows=1000` returning `truncated` and `applied_limit`).
- **`exceptions.py`**: Typed domain exceptions (`MaskingEngineError`, `QueryValidationError`, `PolicyViolationError`).
- **`validator.py`**: Enforces single-statement `SELECT`/`WITH` AST safety, blocks DDL/DML/system catalogs/unsafe functions, and expands `SELECT *` via schema metadata.
- **`guard.py`**: Blocks indirect inference attacks (`WHERE`, `HAVING`, `ORDER BY`, `GROUP BY`, `SUBSTR`, `COALESCE`, casts, arithmetic) referencing non-`RAW` columns.
- **`rewriter.py`**: Rewrites expressions according to `src/policy/` (`RAW`, `PARTIAL`, `HASH` via `HMAC-SHA256`, `REDACT`, `DENY`, or generalized bands) preserving aliases and identifier quoting (`"CARD_NO"`).
- **`text_scrubber.py`**: Scrubs inline cards, PAN, Aadhaar, SSN, phones, and emails inside free-text/JSON columns and AI prompts.

## Links to Other Folders
- Resolves policies from [`../policy/`](../policy/README.md) and executes via [`../db/`](../db/README.md).
- Tested thoroughly in [`../../tests/test_engine_security.py`](../../tests/test_engine_security.py) and [`../../tests/test_cross_db_parity.py`](../../tests/test_cross_db_parity.py).
