# Smart Data Masking, Privacy Governance & Ticket Intelligence Platform (BFSI-01)

A database-agnostic **Dynamic SQL Data Masking Proxy**, **Automated PII Discovery Engine**, **Privacy Risk Lab ($k$-Anonymity / $l$-Diversity)**, **Guardrailed Multi-LLM AI Agent**, and **Support Ticket Intelligence Platform** built for **Saffron Bank Ltd (BFSI-01)** by Team **Reigns** (Vardhaman College of Engineering).

Instead of duplicating operational banking tables or trusting client applications to hide sensitive data after fetching raw rows, this platform enforces **zero-mutation, query-time masking inside SQL Abstract Syntax Trees (ASTs)** across **SQLite**, **PostgreSQL / Supabase**, **MySQL**, and encrypted external **Company DBs**.

> [!NOTE]
> The security, masking, and privacy checks in this codebase are application-layer engineering controls verified by **64 automated tests**; they serve as a technical reference implementation rather than an external compliance certification.

---

## Table of Contents

1. [Problems Solved](#1-problems-solved)
2. [Full System Architecture](#2-full-system-architecture)
3. [Technology Stack](#3-technology-stack)
4. [Algorithms & Core Mechanisms](#4-algorithms--core-mechanisms)
5. [How It Works End-to-End](#5-how-it-works-end-to-end)
6. [Role Masking Matrix & Lightweight Scale Safeguards](#6-role-masking-matrix--lightweight-scale-safeguards)
7. [Interactive Demo Walkthrough](#7-interactive-demo-walkthrough)
8. [How to Start on macOS, Linux & Windows](#8-how-to-start-on-macos-linux--windows)
9. [Streamlit Cloud, Supabase & Secrets Configuration](#9-streamlit-cloud-supabase--secrets-configuration)
10. [API Endpoints & Verification Benchmarks](#10-api-endpoints--verification-benchmarks)
11. [Directory Map](#11-directory-map)

---

## 1. Problems Solved

| Challenge | What Fails in Traditional Apps | How BFSI-01 Solves It |
| :--- | :--- | :--- |
| **P1 · Role Isolation & Drift** | Duplicating masked DB copies causes sync lag; per-app regexes diverge. | Single YAML/JSON RBAC policy enforces `RAW`, `PARTIAL`, `HASH`, `REDACT`, `SCRUB_TEXT`, or `DENY` at SQL AST rewrite time with **Deny-by-Default** on unknown columns. |
| **P2 · Hidden & Unstructured PII** | Generic names (`loan_applications.col_7`), Hinglish columns (`customers.pita_nm`), and embedded card/PAN/phone numbers in ticket text bypass column-name rules. | Batched non-null sampling (`sample_table_columns`) + check-digit validators + Shannon entropy contextual NER + compiled inline text/JSON scrubbing. |
| **P3 · Inference & Side-Channel Leaks** | Attackers infer masked salaries or PANs via `WHERE curr_bal > 100000`, `LIKE 'A%'`, `SUBSTR(...)`, or `ORDER BY 1 DESC`. | Pre-execution `sqlglot` AST Inference Guard rejects predicates, functions, casts, sorting, and grouping over non-`RAW` columns before queries reach the DB. |
| **P4 · Multi-DB & AI Data Leaks** | Connecting external company DBs or LLM chatbots exposes raw PII or opens SSRF / prompt-injection holes. | Encrypt-then-MAC DSN storage, SSRF metadata/RFC1918 checks, read-only session flags, and guardrailed AI Agent routing all SQL through `MaskingEngine`. |

---

## 2. Full System Architecture

```text
┌───────────────────────────────────────────────────────────────────────────────┐
│                  Streamlit Multipage UI (ui/app.py · 10 Pages)                │
│  Royal Blue & Crisp White Theme · Target DB Router · Moving-Light Pipeline    │
│  Floating AI Agent Dock (App Guider · SQL Writer · Cleaner · LLM Summarizer)  │
└───────────────────────────────┬───────────────────────────────────────────────┘
                                │ HTTP/JSON + Bearer JWT (or Embedded Mode)
                                ▼
┌───────────────────────────────────────────────────────────────────────────────┐
│              FastAPI Security Gateway (src/api/app.py & tickets_router.py)     │
│  • PBKDF2-HMAC-SHA256 UserStore + HS256 JWT + JTI Revocation + 429 Throttling │
│  • Security Headers (CSP, X-Frame-Options: DENY, nosniff, no-store) & CORS    │
│  • Detailed Subsystem Health Probes (/health, /health/detailed)               │
└──────┬──────────────────────┬──────────────────────────┬──────────────────────┘
       │                      │                          │
       ▼                      ▼                          ▼
┌─────────────────┐  ┌─────────────────────┐  ┌─────────────────────────────────┐
│ SQL Proxy Core  │  │ ML, NLP & Privacy   │  │ External DBs & Tamper-Evident   │
│ (src/engine/)   │  │ (src/analytics,     │  │ Audit (src/db/ & src/audit/)    │
│                 │  │  scanner, privacy)  │  │                                 │
│ 1. AST Parse    │  │ • Batched PII Scan  │  │ • Read-Only Pooled SQLAlchemy   │
│ 2. DDL/Sys Blk  │  │   & Contextual NER  │  │ • Encrypt-then-MAC DSN Store    │
│ 3. * Expand     │  │ • k-Anonymity &     │  │ • SSRF Metadata & IP Classifier │
│ 4. Infer. Guard │  │   l-Diversity Jobs  │  │ • SHA256 Hash-Chained Audit DB  │
│ 5. AST Rewrite  │  │ • Word+Char Ticket  │  │ • IsolationForest Live Anomaly  │
│ 6. 1k Row Cap   │  │   ML + 85-OOD Eval  │  │   Detection on Real Traffic     │
│ 7. Text Scrub   │  │ • Guardrailed AI    │  │                                 │
└────────┬────────┘  └─────────────────────┘  └────────────────┬────────────────┘
         │                                                     │
         └──────────────────────► Read-Only SQL ◄──────────────┘
                                        │
                                        ▼
         SQLite (saffron_bank.db) · PostgreSQL / Supabase · MySQL
```

---

## 3. Technology Stack

| Layer | Technologies Used (`requirements.txt` & Core Modules) | Purpose |
| :--- | :--- | :--- |
| **API & Transport** | `fastapi>=0.110.0`, `uvicorn>=0.27.0`, `pydantic>=2.6.0`, `requests>=2.31.0` | Strict schema-validated REST API, CORS/security headers, SSRF probing, and LLM REST clients |
| **Frontend UI** | `streamlit>=1.32.0`, `pandas>=2.1.0`, Apache ECharts (`st.echarts_chart`) | 10-page role-scoped multipage UI, Royal Blue `.streamlit/config.toml` theme, interactive ECharts & `st.status` timelines |
| **SQL Parsing & Multi-DB** | `sqlglot>=23.0.0`, `SQLAlchemy>=2.0.25`, `psycopg2-binary>=2.9.9`, `PyMySQL>=1.1.0` | Dialect-neutral AST validation/rewriting and pooled read-only execution across SQLite, Postgres, and MySQL |
| **ML, NLP & Privacy** | `scikit-learn==1.9.1`, `joblib`, Python `re` / `math` / `collections` | Ticket classifier (`FeatureUnion` TF-IDF + `LogisticRegression`), `IsolationForest` anomaly scoring, Contextual NER, $k$-anonymity & $l$-diversity |
| **Auth & Cryptography** | `PyJWT>=2.8.0`, `hashlib`, `hmac`, `secrets` | HS256 JWT tokens, PBKDF2-HMAC-SHA256 passwords, RFC-2104 `HMAC-SHA256` tokenization, SHA256-CTR + HMAC-SHA256 field encryption, hash-chained audit logs |
| **Configuration & Tests** | `PyYAML>=6.0.1`, `pytest>=8.0.0`, `httpx>=0.27.0`, `streamlit.testing.v1.AppTest` | Externalized RBAC/PII YAML policies and 64 automated unit, security, API, and headless UI tests |

---

## 4. Algorithms & Core Mechanisms

### 4.1 AST Validation, Inference Guard & Dialect Rewriting (`src/engine/`)
- **Single-Statement AST Parsing:** Parses SQL with `sqlglot` into a typed syntax tree, blocking stacked queries, all DDL/DML/session commands (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `PRAGMA`, `ATTACH`, `GRANT`), system schemas (`sqlite_*`, `pg_*`, `information_schema`, `performance_schema`), and dangerous functions (`load_extension`, `pg_read_file`, `pg_sleep`, `dblink`).
- **Wildcard (`SELECT *`) Expansion:** Resolves wildcards dynamically against inspected table metadata so no column can slip past RBAC rules.
- **Inference Guard (`guard.py`):** Traverses non-projection clauses (`WHERE`, `HAVING`, `ORDER BY`, `GROUP BY`, subqueries, `COALESCE`, `SUBSTR`, casts, math expressions) and blocks predicates over restricted columns (`FINANCIAL_CONFIDENTIAL` / masked PII) so attackers cannot binary-search hidden balances or PAN prefixes.
- **SQL-Pushdown Masking (`rewriter.py`):** Compiles masking directly into native SQL per dialect:
  - **Admin:** `RAW` (`col`)
  - **Support:** `PARTIAL` (regex/slice masking keeping last 4 characters, e.g. `XXXXXX3210` / `XXXXX234F`) or `REDACT` (`'[REDACTED]'`)
  - **Analyst:** Deterministic `HMAC-SHA256` pseudonymization (`tok_<16 hex>` using database-native expressions or SQLite `hmac_mask()` UDF) preserving `JOIN` and `GROUP BY` consistency across tables without exposing raw identifiers.

### 4.2 Batched PII Discovery & Contextual NER (`src/scanner/`)
- **25-Column Batched Sampling:** Samples up to `200` rows per table in 25-column batches (`sample_table_columns`), falling back to `WHERE col IS NOT NULL LIMIT 200` only when a sparse column yields `< 5` non-null samples (e.g., `loan_applications.col_7`).
- **Check-Digit & Format Validators (`validators.py`):** Runs Luhn verification on normalized card numbers, Indian PAN (`[A-Z]{5}[0-9]{4}[A-Z]`), 12-digit Aadhaar, synthetic/standard SSN, IFSC, mobile, email, and UPI handle patterns.
- **Contextual NER & Shannon Entropy (`contextual_ner.py`):** Computes Shannon entropy $H(X) = -\sum p_i \log_2 p_i$ across sampled strings and scores co-occurring sibling column context to elevate obfuscated or Hinglish attributes (`pita_nm`, `col_7`).

### 4.3 Privacy Risk: $k$-Anonymity, Shannon $l$-Diversity & Prosecutor Risk (`src/privacy/`)
Given quasi-identifier attributes $Q$ and optional sensitive attribute $S$ on a bounded read-only sample (`<= 2,000` rows):
- **Hierarchical Generalization:** Maps values via configurable hierarchies (`prefix_3` pincodes, `year_only` dates, `numeric_band` income/balance ranges).
- **Equivalence Class Sizing ($k$-Anonymity):** Partitions records by generalized $Q$ into equivalence classes $\{E_1, \dots, E_m\}$ and computes:
  - $\min k = \min_j |E_j|$, median $k$, average $k$, and suppression rate ($\sum_{|E_j| < k_{target}} |E_j| / N$).
  - **Prosecutor Re-Identification Risk:** $100 \times (m / N)$% and **Max Re-Identification Risk:** $100 / \min k$%.
- **Shannon Entropy $l$-Diversity:** Computes distinct sensitive counts and effective entropy diversity $\exp(-\sum_s p_s \ln p_s)$ within each equivalence class, grading utility/risk from `A` to `D`.

### 4.4 Support Ticket Classifier & Independent OOD Evaluation (`src/analytics/`)
- **Feature Pipeline (`_build_ticket_pipeline`):** Scrubs inline PII literals from ticket text first, then applies a `FeatureUnion` combining **word n-grams `(1, 2)`** (`min_df=2`, sublinear TF) with **subword character n-grams `char_wb (3, 5)`** (`min_df=3`) and fits a class-balanced `LogisticRegression(C=3.0, max_iter=1500)`. Subword character features improve resilience on banking typos (`rveerse`, `submittde`), Hinglish code-mixing, and short acronyms (`TDS`, `FATCA`, `KYC`, `UPI`).
- **Dual-Track Evaluation:**
  - **Synthetic Held-Out Split & 5-Fold CV:** `StratifiedGroupKFold(n_splits=5)` over normalized text (`2,400` train / `600` held-out) achieves **`100.0%` accuracy / `1.000` macro F1** vs `10.8%` majority baseline — explicitly annotated in the UI as regular synthetic template performance.
  - **Independent Unseen OOD Suite (`analytics/independent_ticket_eval.json`):** `85` completely unseen real-world banking conversations (`5` × `17` categories, zero leakage from training/seeds) achieve **`89.4%` accuracy (`0.896` macro F1)** with transparent display of the `9` edge-case misclassifications.

### 4.5 Live ML Anomaly Detection (`src/audit/logger.py`)
- Computes an unsupervised `IsolationForest(contamination=0.15, n_estimators=50)` model over live `audit_events` feature vectors `[latency_ms, risk_score, is_blocked, tag_count]` (once `>= 5` real events exist) to flag latency spikes, repeated blocked inference probes, and failed login bursts without synthetic/dummy graphs.

### 4.6 Cryptography, SSRF Guard & Guardrailed AI Agent (`src/api/`, `src/db/`, `src/ai/`)
- **Encrypt-then-MAC (`crypto.py`):** Derives separate encryption and MAC subkeys via HMAC-SHA256 and encrypts sensitive fields (user emails, external Company DB DSNs) using `SHA256-CTR + HMAC-SHA256` (`enc_v1$<iv>$<ct>$<mac>`).
- **Tamper-Evident Audit Chain (`logger.py`):** Every audit row links `prev_hash -> entry_hash` via SHA256; `/health/detailed` and the Admin panel verify zero log tampering.
- **SSRF Protection (`connections_registry.py`):** `classify_target_host_ssrf()` inspects resolved DNS/IPs, unconditionally blocks cloud metadata endpoints (`169.254.169.254`, `100.100.100.200`, `metadata.google.internal`, `fd00:ec2::254`, link-local `169.254.0.0/16`), requires explicit allowlisting for private RFC1918/loopback hosts, and rejects unencoded `@` characters in DSN passwords.
- **Multi-Mode Guardrailed AI Agent (`src/ai/`):** Screens every prompt with regex/jailbreak/view-tampering rules and inline PII scrubbing (`inspect_ai_prompt`), caps generated SQL to single `SELECT`/`WITH ... LIMIT <= 25`, executes strictly via `MaskingEngine` under the caller's RBAC role, and supports offline deterministic **App Guider**, **SQL Writer**, and **Cleaner Dashboard** modes plus **Google Gemini**, **OpenAI**, and **Anthropic Claude (`claude-haiku-4-5`)** summarization.

---

## 5. How It Works End-to-End

1. **Startup & Secrets Sync:** `streamlit_app.py` / `ui/app.py` synchronizes Streamlit Secrets (or `.env`) into environment variables. `UserStore` bootstraps either demo accounts (development) or a single private Admin account (`STRICT_BOOTSTRAP_ONLY=true`).
2. **Authentication:** The user submits credentials on the JWT login screen. After checking the sliding-window rate limiter (`10` failures / `60s`), `UserStore.authenticate()` verifies the PBKDF2-HMAC-SHA256 hash and issues a short-lived HS256 JWT (checked against `revoked_tokens` on every request).
3. **Target Selection:** Users run against the built-in SQLite DB (`9` tables, `129,260` rows), live PostgreSQL (`POSTGRES_URL`), MySQL (`MYSQL_URL`), dialect-preview fallback, or any encrypted **Company DB** registered in `/company_dbs`.
4. **Query & AI Flow:** Every SQL query or AI SQL request runs `validate -> inference guard -> AST rewrite -> outer LIMIT <= 1000 cap -> read-only fetchmany -> inline text scrub -> hash-chained audit log`, returning masked rows, rewritten SQL diff, and stage latencies (`validate_ms`, `guard_ms`, `rewrite_ms`, `db_ms`, `total_ms`).

---

## 6. Role Masking Matrix & Lightweight Scale Safeguards

### Role Masking Matrix
| Sensitivity Tag | Example Columns | Admin | Support | Analyst |
| :--- | :--- | :--- | :--- | :--- |
| `PII_CARD` | `cards.CARD_NO` | `RAW` | `PARTIAL` (`XXXX-...-1111`) | `HASH` (`tok_...`) |
| `PII_GOV_ID` | `pan_no`, `aadhaar_no`, `ssn`, `col_7` | `RAW` | `PARTIAL` (last 4 only) | `HASH` (`tok_...`) |
| `PII_CONTACT` | `mob_no`, `emailid`, `us_phone` | `RAW` | `PARTIAL` | `HASH` (`tok_...`) |
| `FINANCIAL_CONFIDENTIAL` | `curr_bal`, `declared_income_inr`, `credit_limit` | `RAW` | `REDACT` | `REDACT` |
| `TEXT_EMBEDDED_PII` | `ticket_text`, `notes`, `kyc_meta`, `extra_info` | `RAW` | `SCRUB_TEXT` (partial) | `SCRUB_TEXT` (tokenized) |
| `PUBLIC_NON_PII` | `city`, `acct_type`, `channel`, `decision` | `RAW` | `RAW` | `RAW` |
| `UNKNOWN` | Unclassified / unseen columns | `RAW` | **`DENY`** | **`DENY`** |

### Lightweight 10-Lakh (`1,000,000`) Row & Wide-Schema Safeguards
- **Bounded Queries:** `MaskingEngine` injects/clamps outer `LIMIT <= 1000` by default on interactive queries (`truncated=True` warning banner shown in Query Console), while `DatabaseConnector` streams via `result.fetchmany(max_rows + 1)` to prevent memory spikes.
- **SQL-Pushdown Execution:** `HASH` / `PARTIAL` / `REDACT` expressions compile into native SQL so aggregation and pagination run inside Postgres/MySQL rather than Python RAM.
- **Query Timeouts & Pool Sizing:** Postgres engines enforce `-c default_transaction_read_only=on -c statement_timeout=8000` with `pool_size=5`, `max_overflow=5`, `pool_recycle=300`, `pool_pre_ping=True`.
- **Fast Schema Discovery & Counts:** `PIIScanner` batches 25 columns per table query, `get_table_row_counts()` uses `pg_class.reltuples` for Postgres tables `>= 100,000` rows, and equivalence jobs cap samples at `2,000` rows.

---

## 7. Interactive Demo Walkthrough

Default development demo credentials (when `APP_ENV=development` and `STRICT_BOOTSTRAP_ONLY=false`; password `SaffronDemo#2026`):
- **Admin:** `admin_anita` — Full access: raw view (audited), Users & RBAC, Company DBs + SSRF probe, Live telemetry + `IsolationForest` anomalies + Health Checks, Model retraining.
- **Support:** `support_ravi` — Partial PII masking (`XXXXXX3210`), redacted balances, Support & PII entity lookup, Ticket predictions, AI Agent.
- **Analyst:** `analyst_kavya` — `HMAC-SHA256` tokenized joins (`tok_...`), Analyst Privacy ML (`k`-anonymity / `l`-diversity), Company DB jobs, Ticket Trends & OOD evaluation.

### 5-Minute Live Evaluation Script
1. **Home & Pipeline Tracker:** Sign in as `support_ravi` -> observe live audited metrics and the animated moving-light pipeline on **Home** & **Roadmap**.
2. **Dynamic Masking & Hidden PII:** Open **Query console** -> run `"KYC & Hidden PAN Column (col_7)"` (`loan_applications.col_7` masked automatically for Support) and `"Customer + Card + Balance"` (compare partial masks as `support_ravi` vs `tok_...` join tokens as `analyst_kavya`).
3. **Blocked Attack Test:** Run `"Blocked Attack Test: Inference Filter on Balance"` (`WHERE curr_bal > 100000`) and `"Blocked Attack Test: SQL Injection / DDL"` -> both return `403` policy/AST blocks and log `risk_score=75` in the audit trail.
4. **Support Ticket ML & OOD Benchmark:** Open **Ticket analytics**:
   - Paste `"Urgent fraud: 12000 debited via UPI call 9876543210 PAN ABCDE1234F"` -> observes PII scrubbing + category prediction.
   - Switch to **Model evaluation** -> inspect held-out (`100.0%`) vs **85-sample unseen OOD (`89.4%`)** breakdown and misclassified examples.
5. **External DB / SSRF Probe & AI Agent:** Sign in as `admin_anita` -> open **Company DBs** -> test `169.254.169.254` in **Private URL & SSRF security probe** (`BLOCKED`) or connect Supabase Postgres -> click the bottom-right **AI Agent** pill to test **App Guider**, **SQL Writer** (loads straight into Query Console), **Cleaner**, or **Gemini/OpenAI/Claude Summarizer**.
6. **Live Command Center & Health Checks:** Open **Live statistics** to view real login counts, user leaderboards, `IsolationForest` anomaly flags, `/health/detailed`, and DB checksum verification (`0` mutations).

---

## 8. How to Start on macOS, Linux & Windows

> [!IMPORTANT]
> Run all commands from inside the `smart_data_masking/` directory. Python **3.11+** is recommended (verified on Python `3.11.8`).

### Prerequisites
- Python `3.11+` (`python3 --version` / `py --version`)
- Git
- *(Optional)* Docker Desktop for running local containerized PostgreSQL 16 / MySQL 8.0 (`docker-compose.yml` in the problem pack)

---

### Option A — macOS (zsh / bash)

```bash
git clone https://github.com/LAXMICHANDRA-MANNE/PRoject_solution.git
cd PRoject_solution   # or cd smart_data_masking if already inside your workspace

# 1. Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 2. Install dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt

# 3. Verify SQLite connectivity & run all 64 automated tests
python scripts/verify_dbs.py --backends sqlite
pytest -v tests

# 4. Run Option 1 (Standalone Streamlit — single terminal, embedded engine)
streamlit run streamlit_app.py

# OR Run Option 2 (Full FastAPI Gateway + Streamlit Frontend — 2 terminals)
# Terminal 1:
uvicorn src.api.app:app --reload --host 127.0.0.1 --port 8000
# Terminal 2 (activate .venv first, then):
REQUIRE_API=true API_BASE_URL=http://127.0.0.1:8000 streamlit run streamlit_app.py
```

---

### Option B — Linux (Ubuntu / Debian / Fedora / WSL2)

```bash
git clone https://github.com/LAXMICHANDRA-MANNE/PRoject_solution.git
cd PRoject_solution

# Ensure venv module & build headers exist on Debian/Ubuntu if needed:
# sudo apt-get update && sudo apt-get install -y python3-venv python3-dev

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt

# Verify DB & run full test suite
python scripts/verify_dbs.py --backends sqlite
pytest -v tests

# Start FastAPI Gateway (Terminal 1)
uvicorn src.api.app:app --host 127.0.0.1 --port 8000

# Start Streamlit Frontend (Terminal 2)
REQUIRE_API=true API_BASE_URL=http://127.0.0.1:8000 streamlit run streamlit_app.py
```
*(For single-process local launch without FastAPI, run `streamlit run streamlit_app.py` directly.)*

---

### Option C — Windows 10 / 11 (PowerShell)

```powershell
git clone https://github.com/LAXMICHANDRA-MANNE/PRoject_solution.git
cd PRoject_solution

# 1. Create and activate virtual environment
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
# If PowerShell blocks script execution, run once:
# Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser

# 2. Install dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt

# 3. Verify SQLite & run all 64 automated tests
python scripts\verify_dbs.py --backends sqlite
pytest -v tests

# 4a. Standalone Streamlit (single terminal):
streamlit run streamlit_app.py

# 4b. OR FastAPI Gateway + Streamlit Frontend (2 PowerShell terminals):
# Terminal 1:
uvicorn src.api.app:app --host 127.0.0.1 --port 8000
# Terminal 2:
$env:REQUIRE_API = "true"
$env:API_BASE_URL = "http://127.0.0.1:8000"
streamlit run streamlit_app.py
```

#### Windows Command Prompt (`cmd.exe`) Alternative
```cmd
py -3 -m venv .venv
.venv\Scripts\activate.bat
pip install -r requirements.txt
pytest -v tests

:: Single-process launch:
streamlit run streamlit_app.py

:: Or Gateway + UI (2 CMD windows):
uvicorn src.api.app:app --host 127.0.0.1 --port 8000
set REQUIRE_API=true && set API_BASE_URL=http://127.0.0.1:8000 && streamlit run streamlit_app.py
```

---

### Option D — Connecting Docker PostgreSQL & MySQL (All Platforms)
If the Docker Compose bundle from `Problem_statement_requirement/B1_Smart_Data_Masking_PII/` is running:
```bash
docker compose -f ../Problem_statement_requirement/B1_Smart_Data_Masking_PII/docker-compose.yml up -d
python scripts/verify_dbs.py --backends sqlite postgres mysql
```

---

## 9. Streamlit Cloud, Supabase & Secrets Configuration

When deploying to **Streamlit Community Cloud** (entrypoint: `streamlit_app.py`):

1. **Manage App -> Settings -> Secrets:** Paste your production TOML configuration (never commit secrets to Git):
   ```toml
   APP_ENV = "production"
   STRICT_BOOTSTRAP_ONLY = "true"
   DEFAULT_DB_BACKEND = "postgres"

   ADMIN_BOOTSTRAP_USERNAME = "admin_anita"
   ADMIN_BOOTSTRAP_PASSWORD = "<STRONG-PASSWORD-MIN-8-CHARS>"

   JWT_SECRET = "<64-CHAR-HEX-SECRET>"
   MASKING_HMAC_KEY = "<DIFFERENT-64-CHAR-HEX-SECRET>"

   # Supabase Session Pooler (port 5432, IPv4-compatible, SSL required)
   POSTGRES_URL = "postgresql+psycopg2://postgres.<PROJECT_REF>:<DB_PASSWORD>@<POOLER_HOST>.pooler.supabase.com:5432/postgres?sslmode=require"

   # Choose one or more LLM providers for the AI Agent Summarizer:
   LLM_PROVIDER = "openai"          # "gemini" | "openai" | "anthropic"
   OPENAI_API_KEY = "<YOUR-OPENAI-KEY>"
   GEMINI_API_KEY = "<OPTIONAL-GEMINI-KEY>"
   ANTHROPIC_API_KEY = "<OPTIONAL-CLAUDE-KEY>"
   ```
2. **Private Sharing:** Under **Settings -> Sharing**, select **"Only specific people can view this app"** and add invited team emails.
3. **External Supabase Setup:** Use SQL seeds and RLS policies from the `supabase/` workspace folder inside your Supabase SQL Editor, then connect via `POSTGRES_URL` or dynamically in **Company DBs** using the **Session Pooler** (port `5432`, required for `-c default_transaction_read_only=on`).

---

## 10. API Endpoints & Verification Benchmarks

### Key FastAPI Endpoints (`src/api/`)
- **Health & Integrity:** `GET /health`, `GET /health/detailed`, `GET /integrity`
- **Authentication & IAM:** `POST /auth/login`, `POST /auth/refresh`, `POST /auth/logout`, `GET /auth/me`, `GET /auth/users`, `GET /admin/hierarchy`, `POST /admin/users`, `PATCH /admin/users/{username}`, `POST /admin/tokens/revoke`
- **Masking, Scan & Policy:** `POST /scan`, `GET /policies`, `PUT/DELETE /policies/override`, `PUT /admin/policies/role`, `POST /query`
- **Company DBs & Privacy ML:** `GET/POST/DELETE /admin/connections`, `POST /admin/connections/{conn_id}/test`, `POST /admin/connections/probe`, `POST/GET /jobs/equivalence`
- **Audit & Analytics:** `GET /audit`, `GET /audit/stats`, `POST /nlp/sentiment`, `POST /ai/chat`, `POST /ai/assist`
- **Ticket Intelligence (`/analytics/tickets/`):** `POST /predict`, `POST /predict/batch`, `GET /model/evaluation`, `POST /model/retrain`, `GET /trends`, `GET /recent`, `GET /report`

### Verified Benchmarks
| Metric | Result | Condition / Scope |
| :--- | :--- | :--- |
| **Automated Test Suite** | **`64 passed`** (`1` warning) | `pytest -v tests` across all 10 test modules |
| **PII Scanner** | **`F1 = 1.00`** | 45 sensitive, 75 public columns across 9 Saffron Bank tables |
| **Ticket ML (Held-out)** | **`100.0%` accuracy / `1.000` F1** | `600` held-out synthetic tickets vs `10.8%` majority baseline (`5`-fold CV = `1.000`) |
| **Ticket ML (Unseen OOD)** | **`89.4%` accuracy / `0.896` F1** | `85` completely independent unseen banking conversations (`9` documented edge errors) |
| **Proxy Overhead** | **`7.82 ms` max median added** | `100,000`-row `transactions` latency benchmark on SQLite |
| **Cross-DB Parity** | **SQLite / Postgres / MySQL** | `20`-query suite transpiles across all 3 dialects and executes on SQLite |

---

## 11. Directory Map

| Path | Documentation | Purpose |
| :--- | :--- | :--- |
| Root Entrypoint | [streamlit_app.py](streamlit_app.py) | Streamlit Cloud boot & `st.secrets` -> env synchronization |
| Architecture Deep Dive | [ARCHITECTURE.md](ARCHITECTURE.md) | AST rewriting design, threat model & dataset-specific engineering |
| Checkpoints | [ROADMAP.md](ROADMAP.md) | Implementation milestones & validation gates |
| Engine & API | [src/README.md](src/README.md) | Core packages (`engine`, `scanner`, `policy`, `db`, `audit`, `ai`, `nlp`, `privacy`, `analytics`, `api`) |
| Frontend UI | [ui/README.md](ui/README.md) | 10-page Royal Blue Streamlit app & AI Agent dock |
| Config & Rules | [config/README.md](config/README.md) | `pii_rules.yaml`, `masking_policy.yaml`, `settings.py` |
| Ticket ML Assets | [analytics/README.md](analytics/README.md) | Training CLI, `.joblib`, `ticket_category_metrics.json`, `independent_ticket_eval.json` |
| Bundled Dataset | [data/README.md](data/README.md) | Read-only `saffron_bank.db` (`9` tables, `129,260` rows) & `users.csv` |
| Guides & Evidence | [docs/README.md](docs/README.md) | Runbooks, evaluator guides, SQL security cases & `PROJECT_DOCUMENTATION.md` |
| Verification Suite | [tests/README.md](tests/README.md) | 64 security, parity, ML, privacy & UI tests |
| CLI Scripts | [scripts/README.md](scripts/README.md) | DB health, latency profiler, evidence generator & explainer video builder |
| Explainer Media | [media/README.md](media/README.md) | Rendered 1080p animated explainer video (`saffron_masking_explainer.mp4`) |
