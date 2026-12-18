# `tests/` — Automated Verification & Security Suite

## Aim & Role in Architecture
Provides **64 automated pytest checks** covering SQL safety, inference blocking, PII discovery, cross-database SQL parity, web security, JWT hierarchy, SSRF private-URL rules, privacy ML, ticket classification (including independent unseen OOD checks), AI guardrails, and headless Streamlit `AppTest` workflows.

## Files in This Folder
- **`test_scanner.py`**: Asserts automated PII classification (`F1 >= 0.95`) against manually labeled Saffron Bank columns and generalization to unseen schemas (`col_7`, `pita_nm`).
- **`test_engine_security.py`**: Verifies blocking of DML/DDL/stacked queries, system tables, unsafe functions, masked-column inference bypasses, UNION masking, and unknown-column `DENY`.
- **`test_cross_db_parity.py`**: Confirms RFC-2104 HMAC parity across SQLite/Postgres/MySQL expressions and transpiles/executes 20 representative BFSI queries.
- **`test_privacy_ml.py`**: Tests contextual NER precision/entropy, hierarchical generalization rewrites, and `k`-anonymity / `l`-diversity + NLP sentiment.
- **`test_ticket_analytics.py`**: Tests single/batch ticket prediction, PII scrubbing, held-out & independent 85-sample unseen OOD evaluation, Admin-only retraining, trends, RBAC triage masking, and CSV/Markdown report exports.
- **`test_auth_hierarchy.py`**: Verifies Encrypt-then-MAC field encryption, DSN credential redaction, hierarchical IAM provisioning, JWT revocation, Company DB equivalence jobs, `/health/detailed`, and `STRICT_BOOTSTRAP_ONLY` admin password sync.
- **`test_ai_guardrails.py`**: Verifies prompt-injection/jailbreak/view-tampering blocking, external key checks for Gemini/OpenAI/Claude, and offline App Guider / SQL Writer / Cleaner Agent modes.
- **`test_web_security.py`**: Tests CORS/CSP/security headers, XSS & CSV formula injection defenses, SQLi resilience, unencoded-`@` and bare `postgres://` DSN checks, SSRF metadata/RFC1918 blocking, 1,000-row cap truncation, forged JWT rejection, and login brute-force `429` throttling.
- **`test_api.py`**: End-to-end FastAPI JWT role isolation, audit scrubbing, production secret checks, and zero DB mutation verification.
- **`test_ui.py`**: Headless Streamlit `AppTest` suite verifying strict login gating, PostgreSQL dialect fallback, fail-closed `REQUIRE_API`, error-free navigation across all 10 pages, Company DB querying, AI Agent actions, and SSRF probe UI.

## How to Run
```bash
cd /path/to/smart_data_masking
.venv/bin/python -m pytest -v tests
```
