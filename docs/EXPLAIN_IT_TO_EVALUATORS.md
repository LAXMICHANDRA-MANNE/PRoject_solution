# Explain the Project to Evaluators

Use this as a study guide. Explain the implementation in your own words; it is fine to say “I’ll check that exact detail” instead of guessing.

## 30-second introduction

“We built a read-only SQL proxy for a synthetic bank dataset. It scans database columns for sensitive information, applies masking policies based on the authenticated user’s role, blocks risky query patterns that could reveal masked values, and records query decisions in a separate audit database. It supports SQLite, PostgreSQL, and MySQL. The current access-control model is RBAC: Admin, Support, and Analyst roles map to different masking actions.”

## The problem and our solution

The problem is that staff may need to query shared customer data but should not all see the same sensitive values. Masking a separate copy of the database can become stale. This prototype keeps the source records intact and changes the query result at read time.

The request path is:

```text
User signs in and sends SQL from the site
  → API verifies the password, then validates the signed JWT on each protected request
  → scanner/policy registry supplies sensitivity tags and role rules
  → validator parses SQL and checks it is one safe SELECT
  → inference guard blocks indirect access to protected fields
  → rewriter replaces protected projections with masking expressions
  → read-only database connector executes the rewritten SQL
  → text scrubber masks embedded PII in free text/JSON
  → audit logger records the decision separately
```

## The important folders and files

| File or folder | What it does |
|---|---|
| `ui/app.py` | Streamlit site: authenticated query console, evaluator comparison, scan/policy review, audit and integrity views. The role picker appears only in local demo fallback. |
| `src/api/app.py` | FastAPI endpoints for login/session identity, scanning, policy inspection/overrides, query execution, audit, health, and integrity. |
| `src/api/auth.py` | Demo user loading, PBKDF2 password verification, JWT issue/verification, Admin authorization dependency. |
| `src/scanner/validators.py` | Pattern/format checks for values such as cards, PAN, Aadhaar, SSN, email, and phone. |
| `src/scanner/detector.py` | Combines column-name clues and non-null sample values to create tagged findings and confidence. |
| `config/pii_rules.yaml` | Scanner rules and aliases, including domain terms and formats. |
| `config/masking_policy.yaml` | Role-to-tag policy table and masking formats; currently RBAC. |
| `src/policy/registry.py` | Loads policies, resolves a (role, table, column) decision, applies manual tag overrides. |
| `src/engine/validator.py` | Parses SQL with SQLGlot, blocks unsafe statements/functions/system tables, resolves schema names, expands `SELECT *`. |
| `src/engine/guard.py` | Blocks filters, sorting, and transformations that could infer masked values, including supported CTE/subquery cases. |
| `src/engine/rewriter.py` | Rewrites selected columns as raw, partial, hashed, redacted, denied, or text-scrubbed output, using backend dialect expressions. |
| `src/engine/text_scrubber.py` | Best-effort regex/JSON scrubbing for embedded PII after SQL execution. |
| `src/db/connector.py` | SQLAlchemy connection, schema introspection, dialect selection, read-only settings, SQLite HMAC function, query execution. |
| `src/audit/logger.py` | Writes query events to a separate audit database, not the bank database. |
| `tests/` | Covers scanner labels, query safety, role masking, API behavior, dialect rewriting, and SQLite execution. |
| `docs/HACKATHON_RUNBOOK.md` | Demo sequence, event schedule mapping, recovery steps, and accurate claims. |

## How to explain the core Python syntax

- `def function_name(...):` defines a function. `self` refers to the current object in a class.
- `class MaskingEngine:` groups related behavior and state. The engine receives a connector and policy object in `__init__` (dependency injection).
- `@dataclass` creates a data container such as `QueryExecutionResult`; type hints like `List[Dict[str, Any]]` describe expected shapes.
- `try / except` handles expected failures. The API catches masking/validation errors, logs a blocked event, and returns an HTTP error.
- `with engine.connect() as conn:` manages the connection lifetime and closes it when the block ends.
- `@event.listens_for(engine, "connect")` registers setup that runs whenever SQLAlchemy opens a connection.
- `Depends(get_current_user)` is FastAPI dependency injection: it requires a valid bearer token before the endpoint runs.
- `BaseModel` defines and validates JSON request shapes. `Field(...)` adds constraints and API documentation.
- In API mode, the site presents a username/password sign-in form, retains the signed JWT in server-side Streamlit session state, and reads the role from the API response. The role picker is shown only in local evaluator fallback mode.
- In API mode, the scan report, policy view and overrides, audit history, and integrity check also go through authenticated FastAPI endpoints. Manual sensitivity overrides require the Admin role. `REQUIRE_API=true` disables the local fallback if the gateway is unavailable.
- Accounts and roles are still seeded from `data/users.csv` and `config/masking_policy.yaml`; the site does not yet provide account creation or role creation. Production use needs enterprise identity, session revocation/rate limiting, and durable audit/policy storage.
- `@st.tabs(...)`, `st.selectbox(...)`, and `st.button(...)` are Streamlit UI building blocks.
- YAML is configuration data, not executable Python. The policy file maps role + sensitivity tag to actions such as `PARTIAL`, `HASH`, or `REDACT`.

## Explain SQL AST in plain English

SQLGlot parses SQL into a tree of operations called an Abstract Syntax Tree. The engine inspects that tree rather than trying to secure SQL with string replacement. For example, `SELECT CARD_NO FROM cards` becomes a tree with a Select node and a Column node. The policy lookup decides the action for `cards.CARD_NO`; the rewriter substitutes a SQL expression that returns a partial mask for Support. Then the database executes that rewritten query.

“AST rewriting lets us reason about query structure—columns, clauses, aliases, and nested selects—instead of matching SQL text. It still requires tests for each supported query shape and dialect.”

## RBAC, MAC, DAC, and ABAC

- **RBAC (implemented):** role assignment controls permissions. Example: Support gets partial card masking; Admin gets raw values.
- **MAC (not implemented):** central classification/clearance labels decide access; users cannot grant themselves access.
- **DAC (not implemented):** an object owner grants access to a resource.
- **ABAC (not implemented):** user, resource, action, and context attributes determine access, such as department, branch, requested action, or time.

Data sensitivity tags are policy inputs, but tags alone do not make the project MAC. Say: “The prototype currently implements RBAC with data sensitivity tags. MAC, DAC, and ABAC are future extensions, parked as TODO-1 AC.”

## Role behavior to demonstrate

| Role | Typical behavior |
|---|---|
| Admin | Full values; allowed to filter on protected data in the demo policy. |
| Support | Partial masks for identifiers, redaction for financial values, scrubbed free text. |
| Analyst | Deterministic pseudonyms for identifiers, redacted financial fields, scrubbed free text. |

Explain the tradeoff honestly: deterministic hashes allow linking records for analysis, but are pseudonyms rather than encryption. Financial fields are redacted for Analysts to match the problem statement's example; aggregate analytics should not expose protected raw amounts without a separately justified policy.

## Likely evaluator questions and answers

**Why not mask data in the database?**  
“We wanted one source of truth. The proxy changes the returned result while the source database is opened read-only.”

**How do you prevent `SELECT *` leaks?**  
“The validator expands wildcards using schema metadata into explicit column references, then the same policy rewriter evaluates each projected column.”

**How do you prevent filtering on a hidden value?**  
“The inference guard inspects clauses such as WHERE, HAVING, and ORDER BY and rejects references to restricted fields for roles that cannot filter on them. We test representative nested-query and expression cases.”

**Is regex text scrubbing guaranteed?**  
“No. It covers known patterns and is best-effort. Novel wording or formats may evade regex detection, so production would need stronger controls and ongoing validation.”

**Are the hashes reversible?**  
“They are keyed HMAC pseudonyms, not encryption. They are intended to be consistent for joins; anyone holding the secret can generate/check tokens, so key management matters.”

**Does it really support three databases?**  
“We previously verified connectivity and a representative masked query on SQLite, PostgreSQL, and MySQL. In the latest evidence run, PostgreSQL and MySQL services were unavailable. The 20-query parity suite transpiles all three dialects but executes those 20 cases on SQLite.”

**What did you measure?**  
“The included labeled dataset gives scanner F1 1.00 across 120 columns (45 sensitive labels, 75 non-sensitive). The latest recorded latency benchmark’s maximum median added overhead is 7.82 ms. These are prototype measurements on this synthetic dataset and local environment.”

**Is this production-ready?**  
“No. It is a working prototype. Production needs enterprise identity integration, stronger operational key management, broader adversarial testing, monitoring, and formal security review.”

## Five-minute demo talk track

1. “Here is our problem: different bank staff need different visibility into the same data.”
2. Show a scan result and explain why `loan_applications.col_7` is an interesting hidden PII case.
3. Run the same card/account query as Admin, Support, and Analyst. Name the policy action shown for each role.
4. Attempt a Support query filtering by `curr_bal` or PAN; explain the inference risk and show the block.
5. Open audit history and show the recorded role, backend, decision, and timing.
6. Show the integrity view and close with measured results plus the stated limits.

## How to prove a value is masked live

Run the same query under each role:

```sql
SELECT CARD_NO, CREDIT_LIMIT FROM cards LIMIT 1
```

Expected result under the current policy:

| Role | `CARD_NO` result | `CREDIT_LIMIT` result |
|---|---|---|
| Admin | Full stored card value | Full stored amount |
| Support | Partial value such as `4111-XXXX-XXXX-1924` | `[RESTRICTED]` |
| Analyst | Deterministic `tok_...` pseudonym | `[RESTRICTED]` under the evaluator-aligned policy |

In the UI, compare the returned **Rows** and the **Decisions** for each role. The **Rewritten SQL** should show the generated masking expression for protected projections. Seeing different returned values from the same query under different roles is the direct masking demonstration.

To show the underlying data was not overwritten, use the **Integrity** view and compare the source database checksum with the recorded baseline. Explain that masking changes the query result, while the database remains read-only.

If the evaluator changes the query or backend, point out that exact output values may differ because it is a different record/backend. The policy behavior should remain: Admin raw, Support partial/redacted, Analyst hashed identifiers and redacted financial fields.

## Surprise-check drill

For full copy-ready SQL statements and short explanations, use [Live SQL Security Cases](LIVE_SQL_SECURITY_CASES.md).

| Try | Expected behavior to demonstrate |
|---|---|
| `SELECT * FROM cards LIMIT 3` as Support | Wildcard expands; card number is partial and credit limit is redacted. |
| Filter on a protected balance or PAN as Support | Request is blocked by the inference guard. |
| Sort by a protected field or a masked output position | Request is blocked if the protected value could be inferred. |
| Request an unknown field | Unknown table/column is rejected; unknown policy tags are denied for non-Admin. |
| Send multiple statements or a write statement | Validator rejects it; no source mutation should occur. |
| Change SQLite to PostgreSQL/MySQL and rerun | Same role policy is applied with that dialect; fall back to SQLite if a service is unavailable. |
| Display ticket text or JSON metadata | Known embedded PII patterns are scrubbed for non-Admin; explain that this is best-effort. |

After a surprise case, explain which layer handled it: authentication, validator, inference guard, policy registry, rewriter, database connector, text scrubber, or audit logger.

## If you forget a detail

Say: “I know the design intent; I want to verify the exact implementation before I claim that.” Then point to the relevant file in the table above. This is stronger than inventing an answer.
