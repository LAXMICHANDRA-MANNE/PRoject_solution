# `src/audit/` — Isolated Audit Logger

## Aim & Role in Architecture
Solves Root Cause **P3** (untracked access and maintenance drift across apps) while preserving **0 mutations** on the Saffron Bank database. Stores every allowed, masked, and blocked query event in a dedicated audit SQLite database (`audit_data/audit.db`) completely separate from the bank database.

## Files in This Folder
- **`__init__.py`**: Exposes `AuditLogger` and `AuditEntry`.
- **`logger.py`**: Initializes the isolated `audit_events` table and writes structured records: timestamp (UTC), username, role, backend dialect, raw SQL, rewritten SQL (or block reason), referenced tables/columns, PII tags triggered, decision (`ALLOWED` / `BLOCKED`), row count, and processing latency (`ms`).

## How It Helps & Links to Other Folders
- Uses `AUDIT_DB_PATH` from [`../../config/settings.py`](../../config/settings.py).
- Called by [`../api/`](../api/README.md) after every query execution or policy block.
- Surfaced in the Audit Log tab of [`../../ui/`](../../ui/README.md).
