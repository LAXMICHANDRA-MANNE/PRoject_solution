# `src/engine/` — SQLGlot AST Validator, Inference Guard & Masking Rewriter

## Aim & Role in Architecture
Core security heart of the system. Instead of pulling raw PII into Python and masking afterward—or relying on fragile regex string edits—it parses SQL into an AST via `sqlglot`, blocks unsafe queries and side-channel inference attacks, rewrites projections into dialect-compatible masked SQL expressions, and scrubs unstructured free-text/JSON columns.

## Files in This Folder
- **`__init__.py`**: Orchestrates the `validate -> guard -> rewrite -> execute -> post_scrub` pipeline via `MaskingEngine`.
- **`exceptions.py`**: Typed domain exceptions (`MaskingEngineError`, `QueryValidationError`, `PolicyViolationError`) with machine-readable error codes for HTTP 403 responses and audit logging.
- **`validator.py`**: Rejects multi-statement SQL, blocks all DDL/DML/admin statements (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `PRAGMA`, `ATTACH`), blocks system catalogs and unsafe functions, and expands `SELECT *` against `src/db/` schema metadata so hidden columns cannot slip past policy.
- **`guard.py`**: Prevents indirect data leakage (inference attacks). Rejects `WHERE`, `HAVING`, `ORDER BY`, `GROUP BY`, or arithmetic/substring expressions that reference columns for which the caller lacks `RAW` (or safe `HASH` join) permission.
- **`rewriter.py`**: Replaces AST projection expressions according to `src/policy/` (`RAW`, `PARTIAL`, `HASH` via `HMAC-SHA256`, `REDACT`, `DENY`), preserves aliases, properly quotes mixed/uppercase identifiers (`"CARD_NO"`), and transpiles cleanly for `sqlite`, `postgres`, and `mysql`.
- **`text_scrubber.py`**: Compiled inline regex scrubber applied only to rows/columns tagged `TEXT_EMBEDDED_PII` or `JSON_PII` (e.g., `support_tickets.ticket_text`, `notes`, `accounts.extra_info`, `kyc_records.kyc_meta`) so embedded cards, PANs, Aadhaar numbers, phones, and emails inside Hinglish/SMS text are masked dynamically.

## How It Helps & Links to Other Folders
- Resolves column permissions via [`../policy/`](../policy/README.md) and schema metadata via [`../db/`](../db/README.md).
- Invoked by [`../api/`](../api/README.md) on every `/query` call.
- Heavily tested for SQLi, inference blocking, and 20-query cross-DB parity in [`../../tests/`](../../tests/README.md).
