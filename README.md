# Smart Data Masking System (BFSI-01)

A database-agnostic dynamic data masking and PII discovery proxy built for **Saffron Bank Ltd** (Problem Statement `BFSI-01`, Team **Reigns**, Vardhaman College of Engineering).

The system inspects target relational databases to automatically classify sensitive columns, enforces role-based masking policies at SQL execution time via AST query rewriting without modifying underlying tables, and records every query decision in an isolated audit store.

---

## Aim & Expected Outcome

Financial institutions expose sensitive customer attributes (PAN, Aadhaar, SSN, card numbers, balances, free-text support notes) when support staff and analysts query shared operational databases. Duplicating databases or hardcoding masking in every application creates drift and bypass risks.

This prototype addresses that with four capabilities. Its security checks are prototype controls, not a production security certification.

1. **Read-Only Source Access:** Source connections are configured read-only; tests compare checksums around representative operations.
2. **Automated PII Discovery:** Combines column metadata heuristics with non-null value sampling, regex matching, and domain validators (Luhn, PAN, Aadhaar, SSN) to reach `F1 >= 0.95`, including catching obfuscated columns such as `loan_applications.col_7` and `customers.pita_nm`.
3. **Query-Time Dynamic Masking:** Uses `sqlglot` AST parsing and rewriting to apply `Admin`, `Support`, and `Analyst` policies across **SQLite**, **PostgreSQL**, and **MySQL**. Twenty representative queries are transpiled for all three dialects and executed on SQLite; a representative masked query was also run live on all three backends. Inline scrubbing for free text/JSON is best-effort.
4. **Interactive Verification:** Provides a FastAPI + JWT gateway and a Streamlit evaluator site. In gateway mode, users sign in with a seeded account; query execution, PII scan, policy review and Admin-only overrides, audit history, and integrity checks all use authenticated API requests. A local role picker remains only for offline demo fallback.

---

## Project Directory Map

Every directory contains its own `README.md` detailing the purpose of each file inside it, how it fits the architecture, and which other modules it connects to.

| Path | Responsibility |
| :--- | :--- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | End-to-end architecture, AST rewriting pipeline, threat model, and latency design |
| [docs/PROJECT_DOCUMENTATION.md](docs/PROJECT_DOCUMENTATION.md) | Complete reference for architecture, stack, setup, API, modules, functions, tests, and limitations |
| [ROADMAP.md](ROADMAP.md) | Resumable implementation checkpoints (`CP-0` to `CP-6`) and validation gates |
| [streamlit_app.py](streamlit_app.py) | Root Streamlit Community Cloud entrypoint delegating to `ui/app.py` |
| [data/](data/README.md) | Bundled read-only Saffron Bank SQLite DB & demo users for standalone cloud deployment |
| [docs/](docs/README.md) | Evaluator guides, live SQL security cases, deployment notes, and verification evidence |
| [docs/RENDER_DEPLOYMENT.md](docs/RENDER_DEPLOYMENT.md) | Recommended public Streamlit + private API Render layout and demo security limits |
| [media/](media/README.md) | Rendered 1080p animated project explainer video |
| [config/](config/README.md) | Externalized YAML policies (`masking_policy.yaml`, `pii_rules.yaml`) and multi-DB settings |
| [src/](src/README.md) | Core engine modules (`db`, `scanner`, `policy`, `engine`, `audit`, `api`) |
| [ui/](ui/README.md) | Streamlit evaluator site, PII tag reviewer, and audit viewer |
| [tests/](tests/README.md) | Automated verification suite covering accuracy, integrity, parity, security, and latency |
| [scripts/](scripts/README.md) | CLI utilities for environment setup, benchmarking, and cross-DB checks |

---

## External Dataset Reference

The project can use the original problem pack outside this directory, and includes a bundled SQLite fallback for standalone deployment. `config/settings.py` prefers the external problem pack when present, then falls back to `data/`:

- `../Problem_statement_requirement/B1_Smart_Data_Masking_PII/`
  - SQLite database: `sql/sqlite/saffron_bank.db` (9 tables, 129,260 rows)
  - Demo users: `data/users.csv` (9 users across `Admin`, `Support`, `Analyst`)
  - Containerized PostgreSQL 16 & MySQL 8.0: `docker-compose.yml`

---

## Prototype Verification Snapshot

These are project validation checks, not official thresholds stated by the problem pack. Latest outputs are recorded in [`docs/VERIFICATION_EVIDENCE.md`](docs/VERIFICATION_EVIDENCE.md).

| Area | Latest evidence | Scope |
| :--- | :--- | :--- |
| PII detection | F1 `1.00` | 45 labeled sensitive and 75 non-sensitive columns in the included synthetic database; not a guarantee on other data |
| Test suite | `42 passed` | One Starlette deprecation warning; includes API, UI, scanner, masking, and query-safety cases |
| Database support | `SQLite`, `PostgreSQL`, `MySQL` | 20-query suite transpiles all dialects and executes on SQLite. Earlier smoke run exercised all three; in the latest report PostgreSQL/MySQL services were unavailable. |
| Query safety | Defined attack cases blocked | Tested cases only; no universal security guarantee |
| Latency | `7.82 ms` max median added overhead | Local benchmark on 100,000 transaction rows; exact output in the evidence report |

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

**Deployment note:** Demo credentials default to `SaffronDemo#2026` and are for controlled evaluation only. Users and roles are seeded from CSV/YAML; the site does not yet create accounts or roles. Production deployments need enterprise identity, server-assigned roles, login throttling and token revocation, durable audit storage, managed secrets, and a security review. For a hosted evaluator deployment, set `REQUIRE_API=true` so every protected site panel uses the gateway and the UI fails closed if it is unavailable. See [Render deployment notes](docs/RENDER_DEPLOYMENT.md). For local PostgreSQL/MySQL verification, start the supplied Docker services and run `scripts/verify_dbs.py --backends sqlite postgres mysql`.
