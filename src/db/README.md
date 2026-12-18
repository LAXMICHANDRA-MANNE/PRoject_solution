# `src/db/` — Read-Only Database Abstraction, Encrypted Company DBs & SSRF Protection

## Aim & Role in Architecture
Provides a uniform, pooled, read-only SQLAlchemy layer across **SQLite**, **PostgreSQL** (tested with Supabase Session Pooler), and **MySQL**, plus encrypted external Company DB registration, SSRF private-URL safeguards, and 10-lakh lightweight query caps.

## Files in This Folder
- **`__init__.py`**: Exports `DatabaseConnector`, `CompanyConnectionRegistry`, and checksum utilities.
- **`connector.py`**:
  - Normalizes bare `postgres://` and `postgresql://` DSNs cleanly to installed `psycopg2`.
  - Configures SQLAlchemy pools (`pool_size=5`, `max_overflow=5`, `pool_recycle=300`, `pool_timeout=10`, `pool_pre_ping=True`) and read-only session options (SQLite `mode=ro` + `PRAGMA query_only=ON`; Postgres `-c default_transaction_read_only=on -c statement_timeout=8000`; MySQL `SET SESSION TRANSACTION READ ONLY`).
  - Streams capped queries with `fetchmany(max_rows + 1)` (`last_query_truncated`), performs batched multi-column sampling (`sample_table_columns`), and uses `pg_class.reltuples` estimates for large Postgres tables (`>= 100,000` rows).
- **`connections_registry.py`**:
  - Stores encrypted DSNs (`dsn_enc` via Encrypt-then-MAC) and redacted display URLs.
  - Enforces SSRF protection via `classify_target_host_ssrf()` (always blocking cloud metadata IPs like `169.254.169.254`, requiring explicit allowlisting for RFC1918/localhost URLs, and rejecting unencoded `@` credentials).
  - Exposes `probe_url_security()` and untruncated (`350`-char) redacted ping error diagnostics.
- **`checksum.py`**: Deterministic table row-count and SHA256 digest snapshots confirming `0` source DB mutations.

## Links to Other Folders
- Reads default DSNs from [`../../config/settings.py`](../../config/settings.py).
- Consumed by [`../scanner/`](../scanner/README.md), [`../engine/`](../engine/README.md), and [`../privacy/`](../privacy/README.md).
