# Smart Data Masking System (BFSI-01)

A database-agnostic dynamic data masking and PII discovery proxy built for **Saffron Bank Ltd** (Problem Statement `BFSI-01`, Team **Reigns**, Vardhaman College of Engineering).

The system inspects target relational databases to automatically classify sensitive columns, enforces role-based masking policies at SQL execution time via AST query rewriting without modifying underlying tables, and records every query decision in an isolated audit store.

---

## Aim & Expected Outcome

Financial institutions expose sensitive customer attributes (PAN, Aadhaar, SSN, card numbers, balances, free-text support notes) when support staff and analysts query shared operational databases. Duplicating databases or hardcoding masking in every application creates drift and bypass risks.

This prototype solves that with four core guarantees:

1. **Zero Source Mutation:** Source tables remain untouched (verified via pre/post database checksums and read-only connections).
2. **Automated PII Discovery:** Combines column metadata heuristics with non-null value sampling, regex matching, and domain validators (Luhn, PAN, Aadhaar, SSN) to reach `F1 >= 0.95`, including catching obfuscated columns such as `loan_applications.col_7` and `customers.pita_nm`.
3. **Query-Time Dynamic Masking:** Uses `sqlglot` AST parsing and rewriting to enforce `Admin`, `Support`, and `Analyst` views directly in SQL across **SQLite**, **PostgreSQL**, and **MySQL**, with consistent `HMAC-SHA256` tokens for analytical joins and inline scrubbing for unstructured/JSON text columns.
4. **Interactive Verification:** Provides a FastAPI + JWT gateway and a Streamlit role-switcher console where evaluators can toggle roles against the live 129,260-row Saffron Bank database and verify masking and audit logs in real time.

---

## Project Directory Map

Every directory contains its own `README.md` detailing the purpose of each file inside it, how it fits the architecture, and which other modules it connects to.

| Path | Responsibility |
| :--- | :--- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | End-to-end architecture, AST rewriting pipeline, threat model, and latency design |
| [ROADMAP.md](ROADMAP.md) | Resumable implementation checkpoints (`CP-0` to `CP-6`) and validation gates |
| [streamlit_app.py](streamlit_app.py) | Root Streamlit Community Cloud entrypoint delegating to `ui/app.py` |
| [data/](data/README.md) | Bundled read-only Saffron Bank SQLite DB & demo users for standalone cloud deployment |
| [docs/](docs/README.md) | Captured verification reports (`VERIFICATION_EVIDENCE.md`) and confusion matrix |
| [media/](media/README.md) | Rendered 1080p animated project explainer video |
| [config/](config/README.md) | Externalized YAML policies (`masking_policy.yaml`, `pii_rules.yaml`) and multi-DB settings |
| [src/](src/README.md) | Core engine modules (`db`, `scanner`, `policy`, `engine`, `audit`, `api`) |
| [ui/](ui/README.md) | Streamlit role-switcher dashboard, PII tag reviewer, and audit viewer |
| [tests/](tests/README.md) | Automated verification suite covering accuracy, integrity, parity, security, and latency |
| [scripts/](scripts/README.md) | CLI utilities for environment setup, benchmarking, and cross-DB checks |

---

## External Dataset Reference

All bank schemas and synthetic records live read-only outside this project directory at:

- `../Problem_statement_requirement/B1_Smart_Data_Masking_PII/`
  - SQLite database: `sql/sqlite/saffron_bank.db` (9 tables, 129,260 rows)
  - Demo users: `data/users.csv` (9 users across `Admin`, `Support`, `Analyst`)
  - Containerized PostgreSQL 16 & MySQL 8.0: `docker-compose.yml`

---

## Target Benchmarks (From Round-1 Specification)

| Metric | Target | Verification Method |
| :--- | :--- | :--- |
| PII Detection Accuracy | `F1 >= 0.95` | Automated comparison against manually labeled Saffron Bank schema |
| Source Data Integrity | `0` mutations | Database SHA-256 / row-count checksum before and after test suite |
| Cross-DB Compatibility | `20 / 20` parity | Identical benchmark queries executed across SQLite, PostgreSQL, MySQL |
| Security Hardening | `100%` blocked | Automated SQL injection and masked-column inference attack suite |
| Proxy Latency Overhead | `< 50 ms` added | Query timing delta on the 100,000-row `transactions` table |

---

## Quick Start (Run & Verify)

From inside `smart_data_masking/`:

```bash
# 1. Verify database connectivity and baseline checksum
.venv/bin/python scripts/verify_dbs.py --backends sqlite

# 2. Run automated verification suite (F1, security, cross-DB parity, API & DB integrity)
.venv/bin/pytest -v tests

# 3. Run 100k-row latency benchmark
.venv/bin/python scripts/benchmark_latency.py

# 4. Generate reproducible confusion matrix + test + latency evidence report
.venv/bin/python scripts/run_evidence_report.py

# 5. Start FastAPI + JWT gateway (Terminal 1)
.venv/bin/uvicorn src.api.app:app --reload --port 8000

# 6. Start Streamlit Role-Switcher Dashboard (Terminal 2)
.venv/bin/streamlit run ui/app.py
```

*(Note: Demo credentials default to `SaffronDemo#2026` via `.env.example` and are verified via PBKDF2-HMAC-SHA256 for controlled evaluation; production deployments must replace seeded demo credentials with enterprise SSO/IdP. Live PostgreSQL/MySQL testing requires starting Docker Desktop and running `docker compose up -d` inside `../Problem_statement_requirement/B1_Smart_Data_Masking_PII`, then verifying with `.venv/bin/python scripts/verify_dbs.py --backends sqlite postgres mysql`.)*
