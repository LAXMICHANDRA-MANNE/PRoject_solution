# Implementation Roadmap & Checkpoints

This roadmap structures development into discrete, testable checkpoints (`CP-0` through `CP-6`). Each checkpoint leaves the repository in a clean, runnable state so work can pause, resume, or absorb surprise hackathon-day requirements without rework.

---

## Checkpoint 0: Foundation, Documentation & Policy Config — `[DONE]`
**Goal:** Establish modular repository layout, architecture docs, per-folder documentation, and externalized YAML schemas.
- [x] Inspect problem statement, Round-1 proposal (`BFSI_01.pdf`), guidelines, and Saffron Bank dataset edge cases
- [x] Create project directory tree with `README.md` in every folder
- [x] Write `ARCHITECTURE.md`, `ROADMAP.md`, `requirements.txt`, `.gitignore`
- [x] Author `config/pii_rules.yaml`, `config/masking_policy.yaml`, `config/settings.py`
- **Exit Gate:** Directory structure complete; dataset and policy paths verified.

---

## Checkpoint 1: Database Abstraction & Environment Verification — `[DONE]`
**Goal:** Verify Python 3.11 environment and build read-only SQLAlchemy connectivity for SQLite, PostgreSQL, and MySQL.
- [x] Set up Python 3.11 virtual environment and install dependencies
- [x] Implement `src/db/connector.py` (engine factory, read-only enforcement, schema & column-case introspection)
- [x] Implement `src/db/checksum.py` (deterministic table row counts + content checksums for integrity verification)
- [x] Verify SQLite (`saffron_bank.db`) connection and check Docker Postgres/MySQL availability
- **Exit Gate:** `scripts/verify_dbs.py` connects, inspects all 9 tables (129,260 rows), and computes baseline checksum.

---

## Checkpoint 2: Automated PII Scanner & RBAC Policy Registry — `[DONE]`
**Goal:** Build the rule-based PII scanner and YAML policy resolver with `F1 >= 0.95` on Saffron Bank.
- [x] Implement `src/scanner/validators.py` (Luhn card check, PAN, Aadhaar, SSN, IFSC, UPI, mobile, email)
- [x] Implement `src/scanner/detector.py` (metadata + `WHERE col IS NOT NULL` sampling + confidence scoring + JSON/free-text detection)
- [x] Implement `src/policy/registry.py` (YAML loader, Deny-by-Default resolver, manual tag override persistence)
- [x] Create labeled ground-truth test manifest in `tests/test_scanner.py`
- **Exit Gate:** Automated scan catches `col_7`, `pita_nm`, `CARD_NO`, `ssn`, `ticket_text`, etc. with `F1 = 1.0000`.

---

## Checkpoint 3: SQLGlot AST Query Rewriter & Inference Guard — `[DONE]`
**Goal:** Build the SQL validator, wildcard expander, inference blocker, dialect-aware masking rewriter, and inline text scrubber.
- [x] Implement `src/engine/validator.py` (single-statement check, read-only AST check, `SELECT *` expansion)
- [x] Implement `src/engine/guard.py` (reject `WHERE`/`ORDER BY`/`GROUP BY`/expressions referencing restricted columns)
- [x] Implement `src/engine/rewriter.py` (AST projection replacement for `RAW`, `PARTIAL`, `HASH`, `REDACT`, `DENY` across `sqlite`, `postgres`, `mysql`)
- [x] Implement `src/engine/text_scrubber.py` (inline regex masking for free-text & JSON fields)
- [x] Write `tests/test_engine_security.py` and `tests/test_cross_db_parity.py`
- **Exit Gate:** The defined SQL mutation/inference cases are blocked; 20 benchmark queries transpile across `sqlite`/`postgres`/`mysql` and execute on SQLite.

---

## Checkpoint 4: Separate Audit Store & FastAPI + JWT Gateway — `[DONE]`
**Goal:** Wire authentication, query execution pipeline, and isolated audit logging.
- [x] Implement `src/audit/logger.py` (isolated `audit.db` schema and query event writer)
- [x] Implement `src/api/auth.py` (JWT token issuance/verification loaded from `users.csv`)
- [x] Implement `src/api/app.py` (`/auth/login`, `/scan`, `/policies`, `/query`, `/audit`, `/integrity`, `/health`)
- [x] Write `tests/test_api.py` covering role isolation and audit persistence
- **Exit Gate:** End-to-end API flow verified via `pytest` with zero mutations to `saffron_bank.db`.

---

## Checkpoint 5: Interactive Streamlit Role-Switcher Dashboard — `[DONE]`
**Goal:** Deliver a responsive, demo-ready UI for mentor validation (Dec 18) and jury evaluation.
- [x] Implement `ui/app.py` with:
  - Instant role/user switcher (`Admin`, `Support`, `Analyst` from `users.csv`)
  - Side-by-side query comparison across roles on preset banking queries & custom SQL
  - Live PII Scanner run & manual tag override tab
  - Audit Log & Security Blocks viewer
  - Integrity & Latency metrics panel
- **Exit Gate:** UI compiles cleanly and connects via FastAPI + JWT or embedded local engine fallback.

---

## Checkpoint 6: Benchmarking, Hardening & On-Site Readiness — `[DONE]`
**Goal:** Validate quantitative targets from `BFSI_01.pdf` and prepare extension hooks for hackathon-day surprises.
- [x] Run full `pytest` suite (latest verified run: `42 passed`; see `docs/VERIFICATION_EVIDENCE.md`)
- [x] Run `scripts/benchmark_latency.py` on 100,000-row `transactions` table (latest verified max median overhead: `7.82 ms`, below `< 50 ms` project target)
- [x] Previously verified all three live backends and a masked sample query; PostgreSQL/MySQL were unavailable during the latest evidence run. The 20-query suite transpiles across dialects and executes on SQLite.
- **Exit Gate:** Core prototype checks and evaluator documentation are current; see `docs/VERIFICATION_EVIDENCE.md` and `docs/HACKATHON_RUNBOOK.md`.
