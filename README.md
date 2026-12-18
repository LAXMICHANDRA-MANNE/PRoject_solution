# Smart Data Masking System (BFSI-01)

A database-agnostic dynamic data masking, PII discovery, privacy governance, and support ticket intelligence platform built for **Saffron Bank Ltd** (Problem Statement `BFSI-01`, Team **Reigns**, Vardhaman College of Engineering).

The system inspects target relational databases (built-in SQLite, PostgreSQL/Supabase, MySQL, or encrypted external **Company DBs**) to automatically classify sensitive columns, enforces strict RBAC masking policies at SQL execution time via `sqlglot` AST rewriting without mutating source tables, logs every request in a tamper-evident hash-chained audit store with ML anomaly detection, and provides a read-only multi-mode AI Agent (**App Guider**, **SQL Writer**, **Cleaner Dashboard**, and **Summarizer**).

---

## Core Capabilities

> Its security checks are application-layer engineering controls verified by automated tests, not an external security certification.

1. **Strict JWT + Hierarchical RBAC Auth:** Authenticates employees (`Admin`, `Support`, `Analyst`) with PBKDF2-HMAC-SHA256 password hashing, HS256 JWT access/refresh tokens, immediate token revocation (`jti`), sliding-window login rate limiting (`429`), reporting-hierarchy governance (`UserStore`), and `STRICT_BOOTSTRAP_ONLY` production bootstrap mode.
2. **Automated PII Discovery & Batched Sampling:** Combines schema heuristics, non-null batched table sampling (`sample_table_columns`), domain validators (Luhn card, PAN, Aadhaar, SSN, IFSC, mobile, email, UPI), and contextual NER scoring to reach `F1 = 1.00` on labeled Saffron Bank columns (including `loan_applications.col_7` and `customers.pita_nm`).
3. **Query-Time AST Masking & 10-Lakh Lightweight Safeguards:** Uses `sqlglot` AST validation, expression/inference blocking, and dialect-aware rewriting across **SQLite**, **PostgreSQL**, and **MySQL**, with default outer `LIMIT` clamping (`1,000` rows), `fetchmany()` streaming, Postgres `statement_timeout=8000ms`, pooled SQLAlchemy engines, and best-effort inline PII scrubbing for unstructured text/JSON.
4. **Encrypted Company DBs & SSRF Private URL Probe:** Registers external databases with Encrypt-then-MAC encrypted DSNs at rest (`CompanyConnectionRegistry`), automatically maps bare `postgres://` / `postgresql://` DSNs to `psycopg2`, blocks cloud metadata IPs (`169.254.169.254`, link-local, metadata DNS) unconditionally, and provides an Admin **Private URL & SSRF security probe**.
5. **Privacy ML Lab (`k`-Anonymity & `l`-Diversity):** Evaluates prosecutor re-identification risk and generalizes quasi-identifiers (`prefix_3`, `year_only`, `numeric_band`) on bounded `2,000`-row samples via `EquivalenceJobRunner`.
6. **Support Ticket Intelligence & Unseen OOD Benchmark:** Classifies tickets across 17 categories using PII-scrubbed word + character n-gram TF-IDF (`FeatureUnion`) + Logistic Regression, evaluated on **both** the 600-row held-out synthetic split (`100.0%`) **and** an independent **85-sample unseen real-world banking conversation benchmark** (`89.4%` accuracy, `0.896` macro F1, zero leakage), plus trends and Markdown/CSV exports.
7. **In-App AI Agent & Real-Telemetry Command Center:** Multi-mode guardrailed `BFSIReadOnlyAIBot` supporting **Gemini**, **OpenAI**, and **Anthropic Claude (`claude-haiku-4-5`)** alongside deterministic offline App Guider / SQL Writer / Cleaner modes, paired with real login/query telemetry, `IsolationForest` anomaly scoring, and `/health/detailed` checks across a 10-page Royal Blue & crisp White Streamlit UI.

---

## Project Directory Map

Every folder contains a `README.md` detailing its files, architecture role, and module dependencies:

| Path | Responsibility |
| :--- | :--- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | End-to-end architecture, AST rewriting pipeline, threat model, and latency design |
| [docs/PROJECT_DOCUMENTATION.md](docs/PROJECT_DOCUMENTATION.md) | Complete reference for architecture, stack, setup, API, modules, tests, and limitations |
| [ROADMAP.md](ROADMAP.md) | Resumable implementation checkpoints and validation gates |
| [streamlit_app.py](streamlit_app.py) | Root Streamlit Community Cloud entrypoint syncing `st.secrets` before rendering `ui/app.py` |
| [data/](data/README.md) | Bundled read-only Saffron Bank SQLite DB & demo user roster |
| [analytics/](analytics/README.md) | Trained ticket classifier artifact, metrics JSON, example seeds, and 85-sample unseen OOD suite |
| [docs/](docs/README.md) | Evaluator guides, live SQL security cases, deployment notes, and verification evidence |
| [docs/RENDER_DEPLOYMENT.md](docs/RENDER_DEPLOYMENT.md) | Public Streamlit + private FastAPI Render deployment guide |
| [media/](media/README.md) | Rendered 1080p animated project explainer video |
| [config/](config/README.md) | Externalized YAML policies (`masking_policy.yaml`, `pii_rules.yaml`) and multi-DB settings |
| [src/](src/README.md) | Core engine, scanner, policy, DB, audit, privacy, NLP, analytics, AI agent, and FastAPI packages |
| [ui/](ui/README.md) | 10-page Royal Blue Streamlit app, target DB router, live health & stats, and AI Agent dock |
| [tests/](tests/README.md) | 64 automated tests covering security, SSRF, parity, ML, privacy, API, and headless Streamlit UI |
| [scripts/](scripts/README.md) | CLI utilities for DB verification, latency benchmarking, evidence reports, and media generation |

---

## Verification Snapshot

Latest measured results from automated runs:

| Area | Latest Evidence | Scope |
| :--- | :--- | :--- |
| Automated test suite | **64 passed** (`1` Starlette deprecation warning) | `pytest -v tests` (SQLi, inference, XSS/CORS/CSRF/CSV, JWT, SSRF, cross-DB, AI guardrails, ticket ML, privacy ML, UI) |
| PII detection | `F1 = 1.00` | 45 sensitive and 75 public columns on the included Saffron Bank schema |
| Ticket ML (held-out) | `100.0%` accuracy · `1.000` macro F1 | 600 held-out synthetic rows vs `10.8%` majority baseline (regular synthetic templates) |
| Ticket ML (unseen OOD) | **89.4%** accuracy · **0.896** macro F1 | **85** independent unseen Hinglish/typo/formal banking conversations ([`independent_ticket_eval.json`](analytics/independent_ticket_eval.json)) |
| Proxy latency | `7.82 ms` max median added overhead | Local benchmark on 100,000 `transactions` rows (SQLite) |
| Database support | `SQLite`, `PostgreSQL` (tested with Supabase), `MySQL` | 20-query suite transpiles across all three dialects and executes on SQLite |

---

## Quick Start (Run & Verify)

From inside `smart_data_masking/`:

```bash
# 1. Verify database connectivity and baseline checksum
.venv/bin/python scripts/verify_dbs.py --backends sqlite

# 2. Run all 64 automated verification tests
.venv/bin/python -m pytest -v tests

# 3. Retrain ticket classifier and evaluate held-out + 5-fold CV + 85-sample unseen OOD suite
.venv/bin/python analytics/train_ticket_classifier.py

# 4. Run 100k-row latency benchmark
.venv/bin/python scripts/benchmark_latency.py

# 5. Start FastAPI + JWT gateway (Terminal 1)
.venv/bin/uvicorn src.api.app:app --reload --port 8000

# 6. Start Streamlit app (Terminal 2)
.venv/bin/streamlit run streamlit_app.py
```

**Production / Cloud Security Notes:** Set `APP_ENV=production`, `STRICT_BOOTSTRAP_ONLY=true`, `ADMIN_BOOTSTRAP_PASSWORD` (>= 8 chars), `JWT_SECRET`, `MASKING_HMAC_KEY`, `POSTGRES_URL`, and an optional LLM key (`OPENAI_API_KEY`, `GEMINI_API_KEY`, or `ANTHROPIC_API_KEY`) in Streamlit Cloud **Settings -> Secrets** or a gitignored `.env`. Set `REQUIRE_API=true` when hosting behind the FastAPI gateway so the UI fails closed if the API is unreachable. See [`docs/RENDER_DEPLOYMENT.md`](docs/RENDER_DEPLOYMENT.md).
