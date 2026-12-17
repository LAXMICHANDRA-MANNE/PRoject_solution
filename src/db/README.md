# `src/db/` — Database Abstraction & Integrity Layer

## Aim & Role in Architecture
Provides a uniform, read-only SQLAlchemy interface across **SQLite**, **PostgreSQL**, and **MySQL** so the scanner and masking engine remain backend-agnostic. Guarantees zero mutation of the bank database and handles dialect quirks such as quoted uppercase identifiers (`"CARD_NO"` in PostgreSQL).

## Files in This Folder
- **`__init__.py`**: Exposes public connector and checksum interfaces.
- **`connector.py`**: Builds backend engines from `config/settings.py`, enforces read-only session modes (`mode=ro` / `default_transaction_read_only=on`), registers the deterministic `hmac_mask` SQLite scalar helper when needed, and fetches exact table/column/type metadata while preserving identifier case.
- **`checksum.py`**: Computes deterministic row-count and content hashes across all 9 tables to verify `0` source mutations before and after test/demo runs.

## How It Helps & Links to Other Folders
- Reads backend URLs from [`../../config/settings.py`](../../config/settings.py).
- Used by [`../scanner/`](../scanner/README.md) for non-null column sampling.
- Used by [`../engine/`](../engine/README.md) for catalog column resolution (`SELECT *` expansion) and executing rewritten queries.
- Verified by [`../../tests/`](../../tests/README.md) and [`../../scripts/`](../../scripts/README.md).
