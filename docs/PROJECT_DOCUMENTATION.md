# Smart Data Masking System — Complete Project Documentation

**Project:** BFSI-01 Smart Data Masking System for PII Protection  
**Dataset:** Synthetic Saffron Bank dataset  
**Status:** Hackathon / evaluator prototype  
**Audience:** Developers, evaluators, maintainers, and automated documentation or code-review tools

> This document describes the repository as implemented. For current test, benchmark, and database availability results, see [`VERIFICATION_EVIDENCE.md`](VERIFICATION_EVIDENCE.md). It is not a production security certification.

## Contents

1. [Purpose and scope](#1-purpose-and-scope)
2. [Technology stack](#2-technology-stack)
3. [Architecture and request flow](#3-architecture-and-request-flow)
4. [PII discovery](#4-pii-discovery)
5. [Roles and masking actions](#5-roles-and-masking-actions)
6. [SQL validation and inference protection](#6-sql-validation-and-inference-protection)
7. [Authentication, audit, and integrity](#7-authentication-audit-and-integrity)
8. [Setup and operation](#8-setup-and-operation)
9. [Configuration reference](#9-configuration-reference)
10. [API reference](#10-api-reference)
11. [File-by-file and function reference](#11-file-by-file-and-function-reference)
12. [Tests and evidence](#12-tests-and-evidence)
13. [Known limitations and future work](#13-known-limitations-and-future-work)
14. [Glossary](#14-glossary)

## 1. Purpose and scope

The project demonstrates a read-only SQL proxy for a synthetic banking database. It scans database schemas for columns that may contain personally identifiable information (PII), associates those columns with sensitivity tags, and applies role-based masking when users query the data. The source tables are intended to remain unchanged.

The prototype focuses on these capabilities:

- Discover sensitive columns using column-name rules, sampled values, format validators, and patterns in text or JSON.
- Apply RBAC policies for `Admin`, `Support`, and `Analyst`.
- Parse SQL into an Abstract Syntax Tree (AST), reject unsafe query forms, and rewrite selected columns using the target SQL dialect.
- Block tested attempts to infer masked values through predicates, sorting, aggregates, expressions, and nested query structures.
- Scrub common PII patterns in selected free-text and JSON results.
- Record allowed and blocked query events in a separate audit database.
- Demonstrate SQLite, PostgreSQL, and MySQL support, with evidence scope described in Section 12.

The system is a prototype. Accounts and roles are seeded from files; the website does not create users or roles. Production use requires enterprise identity, operational security controls, durable managed storage, and a formal security review.

## 2. Technology stack

| Technology | Role in this repository |
|---|---|
| Python | Application, scanner, masking engine, API, scripts, and tests. |
| Streamlit | Browser-based evaluator site in `ui/app.py`. |
| FastAPI | HTTP gateway in `src/api/app.py`. |
| Pydantic | Validation of API request bodies. |
| PyJWT | Signed HS256 authentication tokens. |
| SQLAlchemy | Database connections, metadata inspection, and query execution. |
| SQLGlot | SQL parsing to AST, validation support, and SQL generation for SQLite, PostgreSQL, and MySQL. |
| SQLite | Bundled demo database and separate local audit database. |
| PostgreSQL / psycopg2 | Optional relational backend and SQLAlchemy driver. |
| MySQL / PyMySQL | Optional relational backend and SQLAlchemy driver. |
| PyYAML | Loads PII discovery rules and masking policies. |
| pandas | Displays scan findings and query results in Streamlit. |
| requests | Server-side HTTP calls from Streamlit to FastAPI. |
| pytest / Starlette TestClient | Automated verification of scanner, API, UI, SQL safety, masking, and dialect behavior. |
| NumPy / Pillow / FFmpeg (optional media workflow) | Generates the animated project explainer; macOS `say` is used for narration. These are not required to run the core app and are not in `requirements.txt`. |

Dependency ranges for the application and tests are in [`requirements.txt`](../requirements.txt). The video generator has additional machine-level requirements described in [`scripts/generate_video.py`](../scripts/generate_video.py).

## 3. Architecture and request flow

### Components

```text
Browser
  └── Streamlit site (ui/app.py)
        ├── API mode: server-side requests to FastAPI
        │     └── FastAPI gateway (src/api/app.py)
        │           ├── authentication (src/api/auth.py)
        │           ├── scanner + policy registry
        │           ├── SQL engine
        │           ├── read-only database connector
        │           └── isolated audit store
        └── Local fallback: embedded engine for offline evaluator demo
```

On a hosted evaluator deployment, set `REQUIRE_API=true`; the UI then refuses to execute locally if the gateway is unavailable. In API mode, query execution, scan reports, policy reads and overrides, audit history, and integrity checks use authenticated API endpoints. The browser does not connect directly to a private database service.

### Query lifecycle

1. The user signs in through the site. FastAPI checks the seeded username and password and returns a signed JWT containing the username and role.
2. The site sends the SQL and selected database backend to `POST /query` with the bearer token.
3. FastAPI resolves the authenticated user and obtains the backend connector, database schema, scanner tags, and policy engine.
4. The validator parses the SQL using SQLGlot, checks the statement type and structure, resolves database objects against inspected metadata, normalizes identifiers, and expands `SELECT *` into explicit columns.
5. The inference guard examines restricted references in query clauses and expressions for the requesting role.
6. The policy engine resolves each selected column's sensitivity tag and role-specific action.
7. The rewriter replaces protected projections with SQL expressions for the active dialect. The database executes the rewritten read-only query.
8. The text scrubber processes projected fields classified as embedded-text/JSON PII for non-Admin roles.
9. The API logs allowed or blocked activity to the separate audit database and returns the result, rewritten SQL, decisions, and timing metrics.

Validation and inference protection are separate checks: a query may be syntactically valid but violate a masking policy. Likewise, a selected column may be allowed but returned redacted; that is different from blocking the whole query.

## 4. PII discovery

The scanner is rule-based; it does not use a machine-learning model. Rules live in [`config/pii_rules.yaml`](../config/pii_rules.yaml), and the implementation is in [`src/scanner/detector.py`](../src/scanner/detector.py) and [`src/scanner/validators.py`](../src/scanner/validators.py).

### Discovery steps

1. `DatabaseConnector.get_schema()` reads tables, columns, types, nullability, and primary keys.
2. The scanner samples up to 200 non-null values per column (configurable in YAML).
3. It compares names against regular-expression rules for domain aliases such as `pan_no`, `aadhaar_no`, `cust_nm`, `pita_nm`, `mob_no`, `curr_bal`, and `ticket_text`.
4. It applies structured-value validators such as Luhn card validation, Indian PAN/Aadhaar formats, SSN, email, phone, and UPI checks. A value-based tag needs at least a 40% match ratio in the sample by default. This lets it classify some generic names, such as `loan_applications.col_7`, based on values.
5. It scans sufficiently long free text and JSON-like samples for known embedded PII patterns. The configured hit threshold is 5% of sampled rows; JSON with a recognized embedded pattern can also trigger the text tag.
6. It emits a finding with table, column, SQL type, sensitivity tag, confidence, match method, sample count, and rule evidence. When no rule matches, the tag is `UNKNOWN`.

The confidence score is a rule score, not a statistically calibrated probability. Structured value matches use the hit ratio and may receive a name-match increment; name-only matches use a fixed score. Sampling can miss rare values or novel formats, and text scrubbing is best-effort.

### Tags

The YAML defines `PII_CARD`, `PII_GOV_ID`, `PII_CONTACT`, `PII_IDENTITY`, `FINANCIAL_CONFIDENTIAL`, `TEXT_EMBEDDED_PII`, `INTERNAL_REF`, and `PUBLIC_NON_PII`. `UNKNOWN` is the fallback tag when rules do not classify the field.

## 5. Roles and masking actions

The access model is **RBAC**. The policy configuration maps `(role, sensitivity tag)` to an action. The current roles are:

| Role | Intended use | Example policy behavior |
|---|---|---|
| Admin | Controlled administrator/evaluator view | Raw fields; filtering on masked fields is enabled in this demo policy. |
| Support | Customer support workflows | Partial identifiers, financial redaction, embedded text scrubbing, selected identity fields may remain visible. Filtering on masked fields is disabled. |
| Analyst | Analysis with reduced identifier exposure | Deterministic HMAC pseudonyms for many identifiers, financial redaction, embedded text scrubbing. Filtering on masked fields is disabled. |

Available actions are `RAW`, `PARTIAL`, `HASH`, `REDACT`, `SCRUB_TEXT`, and `DENY`. Unknown columns default to `DENY` for Support and Analyst. Exact behavior is in [`config/masking_policy.yaml`](../config/masking_policy.yaml).

`HASH` here means deterministic keyed HMAC pseudonymization, not encryption. Stable tokens can support joins, but key control matters. The role matrix is editable in YAML; MAC, DAC, ABAC, and site-based role creation are not implemented. These extensions are parked as `TODO-1 AC` in the runbook.

## 6. SQL validation and inference protection

### SQL validator

`src/engine/validator.py` parses one SQL statement and permits read-only `SELECT`-style queries. It rejects tested DDL/DML and administrative statements, stacked statements, selected forbidden functions, system catalog tables, cross-schema references, and unknown tables or columns. It expands wildcards against live schema metadata so the rewriter can evaluate each selected column.

### Inference guard

`src/engine/guard.py` resolves references to masked columns and rejects supported risky patterns for roles that cannot filter on masked data. Covered/tested examples include protected fields in `WHERE`, `HAVING`, `ORDER BY`, positional ordering, grouping/join checks, arithmetic or function projections, scalar subqueries, CTEs, and derived subqueries. The current test cases are in [`tests/test_engine_security.py`](../tests/test_engine_security.py) and the copy-ready demo cases are in [`LIVE_SQL_SECURITY_CASES.md`](LIVE_SQL_SECURITY_CASES.md).

These checks cover tested query shapes; they do not prove that every possible SQL expression or inference strategy is blocked.

### SQL rewriting and execution

`src/engine/rewriter.py` rewrites projections in the AST. `PARTIAL` produces dialect-specific string expressions, `HASH` produces deterministic HMAC-SHA256 tokens, and `REDACT`/`DENY` produce configured labels. The connector executes only the rewritten SQL using read-only connection settings. Embedded text/JSON scrubbing occurs after query execution and is explicitly a best-effort layer.

## 7. Authentication, audit, and integrity

### Authentication

- User profile data is read from `data/users.csv` (or the dataset-selected users CSV).
- Demo passwords are hashed with PBKDF2-HMAC-SHA256, a per-process salt, and 100,000 iterations.
- Successful sign-in produces a signed HS256 JWT with username, role, display name, email, issue time, and expiry.
- Protected endpoints read the role from the validated token; Admin-only routes use a separate dependency.
- `/auth/me` validates the current token and returns the signed identity for the site.

This is demo authentication, not enterprise SSO. There is no login throttling or server-side token revocation. Sign-out clears Streamlit's session token; a copied token remains usable until expiry. Production mode requires configured JWT/HMAC secrets and unique per-user demo password variables, but the seeded-account design still needs replacement with an enterprise identity provider for real deployment.

### Audit

`src/audit/logger.py` stores events in an SQLite database separate from the bank database. Each event includes timestamp, user, role, backend, status, error information, scrubbed SQL, rewritten SQL when available, tags, row count, latency, SQL hash, previous hash, and entry hash. A SHA-256 chain can be checked for modification. This is tamper-evident storage, not an externally anchored or immutable compliance archive.

### Source integrity

`src/db/checksum.py` computes row counts and deterministic content digests by table, plus a file SHA-256 for SQLite. The integrity view and tests compare snapshots to detect changes. A checksum is evidence of matching content at the time of comparison; it is not a substitute for database access controls or backups.

## 8. Setup and operation

### Requirements

- Python with dependencies from `requirements.txt`.
- Bundled `data/saffron_bank.db` for SQLite operation.
- Optional PostgreSQL/MySQL services with URLs in environment variables.
- macOS and Docker are optional for the media generator and local multi-database launcher paths.

### Start manually

From the project directory, install dependencies in an isolated environment, then run:

```bash
python -m pip install -r requirements.txt
uvicorn src.api.app:app --host 127.0.0.1 --port 8000
```

In a second terminal:

```bash
streamlit run ui/app.py --server.address 127.0.0.1 --server.port 8501
```

Set `API_BASE_URL=http://127.0.0.1:8000` for the UI if needed. The Streamlit app uses the API when its health endpoint is reachable. For hosted evaluation, set `REQUIRE_API=true` so it fails closed instead of using the local demo fallback.

The convenience script `./start.sh` attempts to start the supplied Docker PostgreSQL/MySQL services, refresh verification evidence, launch FastAPI, and run Streamlit. The script derives the project directory from its own location and expects the optional problem-pack directory beside the project at `../Problem_statement_requirement/B1_Smart_Data_Masking_PII`.

### Useful commands

```bash
python scripts/verify_dbs.py --backends sqlite
python -m pytest -v tests
python scripts/benchmark_latency.py
python scripts/run_evidence_report.py
```

The evidence script runs the test suite, benchmark, backend checks, scanner confusion matrix, and representative masking smoke queries, then writes `docs/VERIFICATION_EVIDENCE.md`. PostgreSQL/MySQL can be unavailable locally; the evidence report distinguishes unavailable services from failed checks.

### Site workflow

1. Select a backend.
2. Sign in with a seeded demo account when API mode is active.
3. Use **Query console** to run preset or custom SQL and inspect results, rewritten SQL, decisions, and timing.
4. Use **Side-by-side role comparison** in local demo mode (or an explicitly enabled controlled API demo).
5. Use **PII scanner & overrides** to review classifications; only Admin may save manual sensitivity overrides in API mode.
6. Use **Audit & integrity** to review events, hash-chain status, and source snapshots.

## 9. Configuration reference

The complete central settings implementation is [`config/settings.py`](../config/settings.py). Common variables:

| Variable | Purpose |
|---|---|
| `APP_ENV` | `development` permits generated local secrets; `production` requires runtime secrets. |
| `DATASET_ROOT` | Selects external problem pack or bundled project data root. |
| `SQLITE_DB_PATH` | Overrides the SQLite source database path. |
| `USERS_CSV_PATH` | Overrides the seeded user CSV. |
| `PII_RULES_PATH` | Overrides PII scan rules. |
| `MASKING_POLICY_PATH` | Overrides RBAC policy YAML. |
| `DEFAULT_DB_BACKEND` | Default backend name. |
| `POSTGRES_URL`, `MYSQL_URL` | SQLAlchemy backend connection URLs. |
| `JWT_SECRET`, `MASKING_HMAC_KEY` | Signing and pseudonymization keys; required when `APP_ENV=production`. |
| `JWT_EXP_MINUTES` | Token expiry duration; defaults to 480 minutes. |
| `DEMO_USER_PASSWORD` | Shared local demo password default; controlled evaluation only. |
| `DEMO_PW_<USERNAME>` | Per-user seeded password required for each account in production mode. |
| `API_BASE_URL` | FastAPI URL used by Streamlit. |
| `REQUIRE_API` | When true, disables embedded local execution if FastAPI is unavailable. |
| `ENABLE_DEMO_ROLE_COMPARISON` | Optional controlled demo comparison; it is disabled automatically in production. |
| `AUDIT_DATA_DIR`, `AUDIT_DB_PATH`, `TAG_OVERRIDES_PATH` | Paths for separate audit and override files. |

Local development secrets are generated into `audit_data/.dev_secrets.json` and excluded from Git. Do not commit `.env`, generated secret files, or real PII.

## 10. API reference

Interactive OpenAPI documentation is available from FastAPI at `/docs` while the service runs.

| Method and path | Authentication | Purpose |
|---|---|---|
| `GET /health` | Public | Check configured backend connectivity and return basic schema/policy status. |
| `POST /auth/login` | Public | Verify credentials and return a JWT plus user profile. |
| `GET /auth/me` | Bearer JWT | Validate the token and return the current identity and role. |
| `GET /auth/users` | Admin JWT | List seeded demo account profiles. |
| `POST /scan` | Bearer JWT | Scan the requested backend and return findings. |
| `GET /policies` | Bearer JWT | Return RBAC roles, tag mappings, and manual overrides. |
| `PUT /policies/override` | Admin JWT | Save a table/column sensitivity tag override. |
| `DELETE /policies/override` | Admin JWT | Remove a saved table/column tag override. |
| `POST /query` | Bearer JWT | Validate, guard, rewrite, execute, scrub, audit, and return a query result. |
| `GET /audit` | Bearer JWT | Return summary and recent audit events; accepts limit/status/role filters. |
| `GET /integrity` | Bearer JWT | Compute a source database snapshot for the requested backend. |

`POST /query` accepts `sql` and `backend`. It returns the resolved role/backend, original and rewritten SQL, columns, rows, row count, masking decisions, and rewrite/database/total milliseconds. Validation and policy errors use HTTP error responses with machine-readable codes where implemented.

## 11. File-by-file and function reference

This catalog describes tracked project source, configuration, scripts, tests, and documentation. Virtual environments, caches, generated secrets, logs, and database files are runtime assets rather than source modules.

### Root files

| File | Purpose |
|---|---|
| `README.md` | Project summary, feature list, directory map, current evidence snapshot, quick start, and deployment caveats. |
| `ARCHITECTURE.md` | Design rationale, request flow, dataset-specific cases, role matrix, security controls, and limits. |
| `ROADMAP.md` | Implementation checkpoints and remaining work, including `TODO-1 AC`. |
| `requirements.txt` | Python dependency ranges for the app, database drivers, and tests. |
| `.env.example` | Example environment variables; copy and replace secrets for local setup. |
| `.gitignore` | Excludes virtual environments, caches, `.env`, audit data, and generated files. |
| `start.sh` | Convenience launcher for optional Docker services, verification report, FastAPI, and Streamlit. Paths are now relative to the script. |
| `streamlit_app.py` | Streamlit hosting entry point; imports and calls `ui.app.render_dashboard()`. |

### `config/`

| File / symbol | Purpose |
|---|---|
| `config/settings.py::_resolve_runtime_secrets` | Reads JWT/HMAC secrets from environment, requires them in production, or generates and stores local development secrets outside version control. |
| `config/settings.py::Settings` | Immutable runtime settings for dataset paths, secrets, API URL, and backend connection URLs. |
| `Settings.get_db_url(backend)` | Maps normalized backend names to the SQLAlchemy URL. |
| `config/pii_rules.yaml` | Sampling limits, sensitivity tags, column-name regular expressions, structured validators, and inline text pattern names. |
| `config/masking_policy.yaml` | Role definitions, role/tag actions, default denial, labels, partial-mask formats, and filter-on-masked behavior. |
| `config/README.md` | Configuration folder overview. |

### `ui/app.py`

| Function | Purpose |
|---|---|
| `_resolve_secret_db_url(backend)` | Reads optional PostgreSQL/MySQL URLs from environment or Streamlit secrets. |
| `_init_backend_services(backend, db_url_override)` | Initializes connector, scanner report, policy engine, and audit logger; uses cached resources and can choose SQLite fallback for a remote-dialect preview. |
| `_api_available(api_url)` | Checks the API health endpoint. |
| `_login_via_api(api_url, username, password)` | Submits login credentials and returns the JWT/profile payload. |
| `_api_request(api_url, token, method, path, **kwargs)` | Performs authenticated gateway calls and translates common authorization/backend errors. |
| `_run_via_api(api_url, token, sql, backend)` | Sends a query to `POST /query`. |
| `_transpile_target_sql(services, sql, role, target_dialect)` | Builds target-dialect rewritten SQL when the local evaluator uses SQLite execution fallback. |
| `_run_locally(services, username, role, sql, target_dialect, is_live_target)` | Executes through the local engine and records allowed or blocked audit events. |
| `render_dashboard()` | Builds login, backend selector, query console, role comparison, scanner/override, and audit/integrity panels; API mode routes protected actions through FastAPI. |

The file also defines `PRESET_QUERIES`, a dictionary of demo SQL for customer/card/account, KYC, support text, international customers, aggregates, wildcard expansion, and blocked attack cases.

### `src/api/`

| File / symbol | Purpose |
|---|---|
| `auth.py::UserAccount` | Immutable username, display name, role, and email identity. |
| `_hash_password` / `verify_password` | Create salted PBKDF2-HMAC-SHA256 password hashes and compare credentials in constant time. |
| `load_demo_users` | Reads seeded user profiles from CSV. |
| `build_demo_credential_store` | Builds credential hashes; in production, requires unique `DEMO_PW_<USERNAME>` values. |
| `create_access_token` / `decode_access_token` | Issue and validate signed HS256 JWTs with role and expiry claims. |
| `get_current_user` / `require_admin` | FastAPI dependencies for bearer authentication and Admin-only endpoints. |
| `list_demo_users_sorted` | Returns seeded user profiles for the Admin users endpoint and UI. |
| `app.py` request models | `LoginRequest`, `QueryRequest`, `ScanRequest`, and `TagOverrideRequest` validate incoming JSON/query parameters. |
| `AppState.__init__` | Creates connectors registry, scanner, policy engine, audit logger, credential hashes, and last scan slot. |
| `AppState.get_connector(backend)` | Normalizes and lazily creates a backend connector. |
| `AppState.run_scan(backend)` | Scans the backend, loads discovered tags into the policy engine, and stores the report. |
| `create_app()` | Creates FastAPI, lifespan cleanup, and all routes listed in Section 10. Its query route logs allowed and blocked activity. |
| `api/README.md` | API package and endpoint overview. |

### `src/engine/`

| File / symbol | Purpose |
|---|---|
| `MaskingEngine.__init__` | Receives connector and policy engine dependencies. |
| `MaskingEngine.prepare_query(sql, role)` | Loads schema; validates SQL; enforces inference policy; returns rewritten SQL and decision metadata without executing. |
| `MaskingEngine.execute_query(sql, role)` | Calls preparation, executes rewritten SQL, scrubs marked result columns, and returns rows plus timings and decisions. |
| `QueryExecutionResult` | Structured engine result object. |
| `exceptions.py::MaskingEngineError` | Base domain error with machine-readable code. |
| `QueryValidationError` / `PolicyViolationError` | Distinguish invalid/unsafe SQL from policy/inference violations. |
| `validator.py::ValidatedQuery` | Holds parsed AST, dialect, referenced tables, and alias map. |
| `_resolve_exact_table_name` / `_resolve_exact_column_name` | Match query references to exact schema names; reject unknown or prohibited tables/columns. |
| `_collect_cte_names` | Collects common table expression identifiers. |
| `_validate_ast_safety` | Rejects non-SELECT operations, forbidden AST nodes, `SELECT INTO`, and selected risky functions. |
| `_build_select_alias_map` | Resolves table aliases in each select against schema metadata and rejects cross-schema references. |
| `_expand_wildcards_in_select` | Expands `*` or `alias.*` into explicit schema columns for policy checks. |
| `validate_and_normalize_sql` | Parses exactly one statement, validates safety and schema references, normalizes identifier case, expands wildcards, and returns `ValidatedQuery`. |
| `guard.py::resolve_column_table` | Maps a column AST node to an exact table/column pair or detects ambiguous columns. |
| `_select_local_aliases` | Builds aliases local to a select scope. |
| `_is_safe_col_join_equality`, `_is_direct_column_or_alias`, `_is_safe_count_projection` | Recognize limited safe join/projection/COUNT forms used by guard/rewrite rules. |
| `_collect_tainted_cte_columns`, `_lookup_tainted_action`, `_check_tainted_reference` | Track masked columns through CTE/subquery outputs and reject unsafe outer references. |
| `_expression_contains_restricted_column` | Detects restricted fields inside expressions and nested select ownership. |
| `enforce_inference_guard` | Rejects supported filter/sort/group/join/expression inference paths for roles whose policy disallows them. |
| `rewriter.py::RewriteResult` | Rewritten SQL, dialect, masking decisions, and columns requiring post-query text scrubbing. |
| `_rfc2104_pads_hex` | Computes HMAC inner/outer pads for dialect-native SQL hashing. |
| `_sql_col_ref`, `_cast_text_sql`, `_concat_sql`, `_quote_literal` | Emit safely quoted or dialect-specific SQL fragments. |
| `_build_hash_sql` | Creates deterministic HMAC-SHA256 expressions for SQLite, PostgreSQL, or MySQL. |
| `_build_partial_sql` | Creates format-aware partial mask expressions. |
| `_rewrite_projection_expr` | Converts a policy action to a replacement AST expression or preserves raw/text-scrub projection. |
| `rewrite_query_ast` | Rewrites direct projections and supported hash/count cases; returns SQL, decisions, and scrub metadata. |
| `text_scrubber.py::_hmac_token`, `_mask_inline_value` | Build deterministic text tokens or role-appropriate partial masks for recognized embedded entities. |
| `scrub_text_value` | Scrubs plain text or parses JSON dictionaries and handles configured sensitive keys for non-Admin roles. |
| `_scrub_plain_string` | Applies PII regex replacements in a deliberate order, with Luhn validation for cards. |
| `scrub_result_rows` | Applies text scrubbing only to explicitly tagged projected columns. |
| `engine/README.md` | Engine package overview. |

### `src/scanner/`

| File / symbol | Purpose |
|---|---|
| `validators.py::_digits_only` | Normalizes digit-bearing values for format checks. |
| `is_luhn_valid` | Checks card-number check digit. |
| `is_indian_pan`, `is_indian_aadhaar`, `is_us_ssn` | Validate supported government identifier formats. |
| `is_email`, `is_indian_mobile`, `is_us_phone`, `is_upi_id` | Validate contact and payment-handle formats. |
| `VALIDATOR_REGISTRY` | Maps YAML validator names to functions. |
| `INLINE_PII_PATTERNS` | Compiled regular expressions for embedded card, PAN, Aadhaar, SSN, email, phone, UPI, and account-number patterns. |
| `detector.py::ColumnScanFinding` | One classified column plus confidence/method/evidence metadata. |
| `ScanReport.to_tag_map()` / `to_dict()` | Converts findings into policy registry mapping or API/UI JSON. |
| `PIIScanner.__init__` | Loads rules and sampling thresholds. |
| `_compile_tag_rules` | Compiles column-name regexes and associates validators/inline patterns with tags. |
| `_match_column_name` | Returns the highest-priority matching name rule. |
| `_match_value_validators` | Scores validators across sampled values and selects the best threshold-qualified match. |
| `_detect_inline_text_pii` | Detects known PII patterns in text or JSON samples. |
| `classify_column` | Combines value, embedded-text, and name evidence to produce a finding or UNKNOWN. |
| `scan_database` | Iterates through all tables/columns and returns a timestamped report. |
| `scanner/README.md` | Scanner overview and data-sampling description. |

### `src/policy/`

| File / symbol | Purpose |
|---|---|
| `MaskingDecision` | Immutable resolved tag/action/source plus partial-mask settings and label. |
| `PolicyEngine.__init__` / `reload` | Load YAML role policy and persisted manual overrides. |
| `load_scan_tags` | Normalize scanner-produced table/column names into the live registry. |
| `set_tag_override` / `clear_tag_override` | Persist Admin manual sensitivity corrections outside the source bank database. |
| `list_roles` / `allow_filter_on_masked` | Report roles and their filter permission. |
| `resolve_column_tag` | Resolve manual override first, then scanner tag, then UNKNOWN. |
| `resolve_column_action` | Map role + resolved tag to a masking decision, with deny-by-default handling. |
| `policy/README.md` | Policy package overview. |

### `src/db/`

| File / symbol | Purpose |
|---|---|
| `ColumnMetadata` / `TableMetadata` | Normalized schema data; `column_names` returns names for a table. |
| `DatabaseConnector.__init__` / `_normalize_backend` | Set backend URL/key, normalize backend alias, create engine and schema cache. |
| `sqlglot_dialect` | Return dialect name used by SQLGlot. |
| `_hmac_mask` | SQLite callback producing deterministic `tok_` pseudonyms. |
| `_build_engine` | Create SQLAlchemy engine; enable read-only SQLite/PostgreSQL/MySQL connection settings and register SQLite HMAC function. |
| `_configure_sqlite` / `_configure_mysql` | Per-connection read-only and helper-function setup callbacks. |
| `ping` | Run a lightweight connection check. |
| `get_schema(refresh=False)` | Inspect and cache schema metadata, preserving identifier case. |
| `quote_identifier` | Quote a database identifier for the selected dialect. |
| `execute_query` | Execute a query and return columns, rows, and database duration. |
| `sample_non_null_values` | Fetch up to a configured number of non-null field values for scanner classification. |
| `get_table_row_counts` | Return row counts by table. |
| `close` | Dispose of engine resources. |
| `default_sqlite_exists` | Check the configured SQLite path. |
| `checksum.py::DatabaseSnapshot` | Snapshot metadata with `total_rows` and `to_dict()`. |
| `compute_file_sha256` | Hash an on-disk database file. |
| `compute_database_snapshot` | Hash ordered table contents and counts; include SQLite file hash when available. |
| `verify_snapshot_match` | Compare before/after snapshots and report differences. |
| `db/README.md` | Connector and integrity overview. |

### `src/audit/`

| File / symbol | Purpose |
|---|---|
| `AuditEntry.to_dict()` | Convert one event to a dictionary. |
| `AuditLogger.__init__` / `_connect` | Prepare separate SQLite audit store and connections. |
| `_init_schema` | Create/migrate `audit_events` table and index. |
| `_compute_entry_hash` | Hash canonical event fields and previous link. |
| `log_event` | Scrub SQL literals, hash original SQL, link to prior event, and store the record. |
| `verify_hash_chain` | Check previous/entry hashes in order. |
| `get_recent_events` | Return filtered recent records. |
| `get_summary` | Compute allowed/blocked counts, latency summary, and chain validity. |
| `audit/README.md` | Audit design overview. |

### `scripts/`

| File / function | Purpose |
|---|---|
| `verify_dbs.py::verify_backend` | Connect to one backend and print schema, counts, and integrity snapshot. |
| `verify_dbs.py::main` | Parse backend arguments and return success only if requested backends verify. |
| `benchmark_latency.py::main` | Warm up raw/proxy paths, run benchmark queries 10 times, report medians and added overhead. |
| `run_evidence_report.py::build_confusion_matrix_markdown` | Compare scanner tags with the included labeled ground truth and format precision/recall/F1. |
| `run_live_masking_smoke` | Run representative Support/Analyst masking queries for SQLite/Postgres/MySQL and label each PASS/UNAVAILABLE/FAIL. |
| `run_evidence_report.py::main` | Run tests, benchmark, backend verification, smoke queries, and snapshots; write `VERIFICATION_EVIDENCE.md`. |
| `generate_video.py::ease_out_cubic`, `ease_in_out`, `lerp`, `lerp_color` | Animation easing, interpolation, and color blending helpers. |
| `load_font`, `get_font` | Load preferred fonts with fallback. |
| `build_base_background`, `draw_rounded_card`, `draw_pill`, `draw_header_bar`, `draw_footer_progress`, `draw_ambient_particles` | Create and decorate animation frames. |
| `render_scene_1` … `render_scene_7` | Draw the seven explainer scenes: intro, problem, scanner, engine, roles, security, and measurements. |
| `SceneSpec` | Holds narration/subtitle/duration/renderer metadata for a scene. |
| `_probe_duration` | Ask `ffprobe` for audio duration. |
| `prepare_audio` | Generate narration, synthesize/mix background audio, and determine scene timings. |
| `render_video` | Render frames and invoke FFmpeg to create the final MP4. |
| `scripts/README.md` | Script purposes and invocation notes. |

### `tests/`

| File / test group | What it verifies |
|---|---|
| `test_scanner.py` | Labeled-set confusion matrix/F1 and behavior on an unseen test schema. |
| `test_engine_security.py` | Rejects DDL/DML, stacked statements, system catalog access, forbidden functions, tested inference paths; checks wildcard masking, nested queries, redaction, union behavior, and deny-by-default. |
| `test_api.py` | Invalid credentials, production credential requirements, role isolation, Admin permissions, query/audit scrubbing, and source integrity behavior. |
| `test_cross_db_parity.py` | HMAC formula parity, query rewriting for three dialects, and execution of supported cases on SQLite. |
| `test_ui.py` | Streamlit render/query/role demo, PostgreSQL dialect preview fallback, and fail-closed `REQUIRE_API` behavior. |
| `tests/README.md` | Test suite overview. |

### Data, media, and documentation files

| Path | Purpose |
|---|---|
| `data/saffron_bank.db` | Bundled synthetic SQLite database used when the external problem pack is absent. Git ignores `*.db` generally but explicitly allows this bundled file. |
| `data/users.csv` | Seeded demo user profiles and roles; passwords are configured separately. |
| `data/README.md` | Dataset and user-file overview. |
| `media/saffron_masking_explainer.mp4` | Generated project explainer video. |
| `media/README.md` | Media artifact description. |
| `docs/EXPLAIN_IT_TO_EVALUATORS.md` | Architecture explanation and presentation prep. |
| `docs/LIVE_SQL_SECURITY_CASES.md` | Copy-ready SQL safety and role demonstrations. |
| `docs/HACKATHON_RUNBOOK.md` | Event-day workflow and recovery checklist. |
| `docs/RENDER_DEPLOYMENT.md` | Hosted topology, setup, and deployment limits. |
| `docs/VERIFICATION_EVIDENCE.md` | Latest generated test, metric, backend, and smoke evidence. |
| `docs/README.md` | Documentation index. |

## 12. Tests and evidence

Use [`docs/VERIFICATION_EVIDENCE.md`](VERIFICATION_EVIDENCE.md) as the source for latest results. The repository's evidence snapshot has reported:

- Scanner F1 `1.00` on the included 120-column labeled synthetic database (45 sensitive / 75 non-sensitive labels). This is not a guarantee for other schemas or real banking data.
- `42 passed` in the automated test suite at the most recent recorded run, with a Starlette/httpx deprecation warning.
- Maximum median added latency of `7.82 ms` on the included local benchmark workload.
- Twenty representative queries rewritten/transpiled for SQLite, PostgreSQL, and MySQL, then executed on SQLite. A representative masked query was run live on all three backends in an earlier smoke run; the latest recorded report marked PostgreSQL/MySQL unavailable.
- Source integrity snapshots and explicit tested blocked-query cases.

Always distinguish the earlier all-backend smoke result from the latest run's unavailable services. Benchmarks and scanner metrics are dataset- and machine-specific.

## 13. Known limitations and future work

- This is a prototype over a synthetic dataset, not a production security control or compliance certification.
- Scanner coverage is based on fixed rules and bounded sampling; it can miss unusual or sparse PII and can classify columns incorrectly.
- Regex-based free-text and JSON scrubbing is best-effort.
- SQL validator and inference guard cover implemented/tested AST patterns, not every SQL dialect feature, query plan, side channel, or attack.
- Demo accounts are seeded, and there is no in-site account or role creation, enterprise SSO, login throttling, or token revocation.
- Local API audit and policy override files may be ephemeral in hosting unless stored on a persistent volume or moved to managed storage.
- SQLGlot dialect support and the 20-query parity suite do not mean all queries execute identically on all databases. Live service availability must be verified.
- Current policy is RBAC. MAC, DAC, and ABAC remain future work as `TODO-1 AC`.
- Add persistent administrative role/user lifecycle, centralized identity, rate limiting and revocation, durable audit/policy storage, expanded adversarial query corpus, production-grade observability, and independent review before real-data use.

## 14. Glossary

| Term | Meaning here |
|---|---|
| PII | Information that can identify or contact an individual, such as government IDs, phone numbers, and email. |
| Sensitivity tag | Classification label assigned to a column, such as `PII_GOV_ID` or `FINANCIAL_CONFIDENTIAL`. |
| RBAC | Role-Based Access Control; role assignment selects policy behavior. |
| AST | Abstract Syntax Tree; structured representation of SQL used for checks and rewriting. |
| Dynamic masking | Altering returned query values without rewriting stored source data. |
| HMAC pseudonym | Stable keyed token used in place of an identifier; it is not encryption. |
| Inference attack | Learning a hidden value indirectly through filters, aggregates, ordering, or transformations. |
| Deny by default | Unknown classifications or unsupported permissions resolve to denial for non-Admin roles. |
| TODO-1 AC | Parked exploration of MAC, DAC, and ABAC access-control extensions. |
