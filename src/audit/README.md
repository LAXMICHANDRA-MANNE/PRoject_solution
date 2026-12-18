# `src/audit/` — Tamper-Evident Audit Logger & Live ML Anomaly Telemetry

## Aim & Role in Architecture
Solves accountability and compliance drift while preserving **0 mutations** on target banking tables. Records every auth attempt, SQL query, AI Agent call, policy edit, and equivalence job inside an isolated SHA256 hash-chained SQLite log (`audit_data/audit.db`) and runs live `IsolationForest` anomaly scoring over real platform telemetry.

## Files in This Folder
- **`__init__.py`**: Exposes `AuditLogger` and `AuditEntry`.
- **`logger.py`**:
  - Maintains sequential SHA256 hash chaining (`prev_hash` -> `entry_hash`) and `verify_hash_chain()`.
  - Logs `AUTH`, `SQL_QUERY`, `AI_BOT`, `USER_ADMIN`, `POLICY_CHANGE`, and `EQUIVALENCE_JOB` events with latency, risk score, tags triggered, and department hierarchy metadata.
  - Computes real-time Admin statistics (`get_admin_statistics()`): `p50`/`p95` latency, `<50ms` SLA compliance, login success/failure totals, per-user activity (`by_user`), minute timelines, and live `IsolationForest` anomaly detection (`ml_telemetry`) using real events (zero synthetic graphs).

## Links to Other Folders
- Uses `AUDIT_DB_PATH` from [`../../config/settings.py`](../../config/settings.py).
- Consumed by [`../api/`](../api/README.md) and [`../../ui/app_pages/admin_stats.py`](../../ui/app_pages/admin_stats.py).
