# Core Architecture & Methodology

## 1. Design Philosophy

Masking sensitive data *after* pulling raw rows into application memory still exposes raw PII inside network buffers and application RAM, and fails completely if a downstream query filters or sorts on a restricted column. Conversely, maintaining separate masked database copies breaks freshness and doubles storage overhead.

This prototype places a **policy-driven SQL proxy** between the demo UI and operational database. The query engine is organized as a pipeline; the FastAPI app keeps connector, scan, and policy state in memory:

1. **Parse and validate** the incoming SQL into an Abstract Syntax Tree (AST) using `sqlglot`.
2. **Resolve** every referenced table and column against the PII Tag Registry and RBAC Policy (`Deny by Default` for unknown columns).
3. **Reject** unsafe queries (non-`SELECT` statements, multi-statement payloads, `WHERE`/`HAVING`/`ORDER BY`/`GROUP BY` predicates or arithmetic/substring expressions that can leak masked values via inference).
4. **Rewrite** `SELECT` projections into dialect-specific SQL expressions (redaction literals, partial-mask string functions, or deterministic `HMAC-SHA256` tokens) and transpile to the target backend (`sqlite`, `postgres`, `mysql`).
5. **Execute** read-only against the target DB, apply lightweight inline regex scrubbing *only* on flagged unstructured free-text/JSON columns, log the decision to an isolated audit database, and return the masked result set.

---

## 2. End-to-End Request Flow

```
User / Streamlit UI
   │  (controlled demo role selection; API mode uses JWT) + SQL query
   ▼
FastAPI Gateway (src/api/)
   │
   ├──► 1. Demo Auth & Role Extraction (JWT in API mode)
   │
   ├──► 2. SQL Validator (src/engine/)
   │        - Single statement only
   │        - Read-only SELECT / WITH CTE only (blocks INSERT/UPDATE/DELETE/DROP/PRAGMA/ATTACH)
   │        - Expands SELECT * using DB schema metadata (prevents unmasked wildcard leaks)
   │
   ├──► 3. Policy & Tag Lookup (src/policy/ + config/)
   │        - Maps (table, column) -> PII tag (e.g., PII_HIGH, FINANCIAL_CONFIDENTIAL)
   │        - Maps (role, tag) -> masking action (RAW | PARTIAL | HASH | REDACT | SCRUB_TEXT | DENY)
   │        - Unknown column -> DENY by default
   │
   ├──► 4. Inference Guard & AST Rewriter (src/engine/)
   │        - Blocks predicates/expressions on restricted columns that allow inference attacks
   │        - Rewrites projection expressions per SQL dialect (SQLite / Postgres / MySQL)
   │
   ├──► 5. Read-Only Execution (src/db/)
   │        - Runs rewritten SQL on saffron_bank (SQLAlchemy, read-only connection flags)
   │        - Optional inline regex scrub on unstructured text/JSON columns (ticket_text, notes, extra_info, kyc_meta)
   │
   └──► 6. Isolated Audit Logging (src/audit/)
            - Writes timestamp, user, role, raw SQL hash, rewritten SQL, tags triggered, status, latency_ms
            - Stored in separate audit.db (zero writes to bank database)
```

---

**Deployment trust boundary:** The role selector and embedded local-engine fallback are evaluator-demo conveniences, not production authorization. A public deployment must assign roles from a server-verified identity and route every query through the authenticated API.

## 3. Dataset-Specific Engineering Challenges Addressed

Inspection of `B1_Smart_Data_Masking_PII/sql/sqlite/saffron_bank.db` surfaced five concrete issues that drive our scanner and engine design:

1. **Generic & Mostly-NULL Columns (`loan_applications.col_7`)**
   - `col_7` carries no semantic hint in its name and is mostly `NULL`, yet populated rows hold PAN numbers (`QWNPS0000H`).
   - *Solution:* `src/scanner/` runs `WHERE col IS NOT NULL` sampling before applying regex and format validators, instead of reading `SELECT * LIMIT N`.
2. **Hinglish & Abbreviated Column Names (`customers.pita_nm`, `cust_nm`, `mob_no`, `curr_bal`)**
   - *Solution:* `config/pii_rules.yaml` encodes domain-specific Indian BFSI naming aliases (`pita`, `aadhaar`, `pan`, `ifsc`, `bal`, `dob`, `nominee`) combined with data-pattern scoring.
3. **Unstructured & JSON PII Leakage (`support_tickets.ticket_text`, `notes`, `accounts.extra_info`, `kyc_records.kyc_meta`, `transactions.narration`)**
   - Free-text fields contain embedded card numbers, Aadhaar, PANs, emails, and phone numbers in Hinglish/SMS shorthand.
   - *Solution:* Columns tagged `TEXT_EMBEDDED_PII` or `JSON_PII` pass through compiled inline regex scrubbers for non-Admin roles so support agents can read ticket context (`"Card number 5105-XXXX-XXXX-0255..."`) without leaking raw identifiers.
4. **Case-Sensitive Identifiers (`cards` table)**
   - Columns in `cards` are uppercase (`CARD_REF`, `CARD_NO`, `LINKED_ACCT`), which fail in PostgreSQL if unquoted.
   - *Solution:* `src/db/` normalizes catalog metadata with exact column casing, and `src/engine/` emits properly quoted `sqlglot` identifiers per dialect.
5. **Inconsistent Value Formatting**
   - Card numbers appear both spaced (`4111 1111 5465 5149`) and compact (`4111111199541924`); SSNs use dashes or spaces; Indian phones appear with or without `+91-`.
   - *Solution:* Validators strip formatting separators before Luhn/length verification, and masking expressions normalize output cleanly.

---

## 4. Masking Strategy Matrix

| Sensitivity Tag | Example Columns | Admin | Support | Analyst |
| :--- | :--- | :--- | :--- | :--- |
| `PII_CARD` | `cards.CARD_NO` | Raw | Partial (`4111-XXXX-XXXX-1111`) | `HMAC-SHA256` token |
| `PII_GOV_ID` | `kyc_records.pan_no`, `aadhaar_no`, `international_customers.ssn`, `loan_applications.col_7` | Raw | Partial (last 4 only) | `HMAC-SHA256` token |
| `PII_CONTACT` | `customers.mob_no`, `alt_mob`, `emailid`, `us_phone`, `addr_line1`, `us_addr` | Raw | Partial (`XXXXXX1099`, `g***@webmail.example`) | `HMAC-SHA256` (email/phone) / Redacted (address) |
| `PII_IDENTITY` | `customers.cust_nm`, `pita_nm`, `dob_dt`, `accounts.nominee_nm`, `cards.NAME_ON_CARD` | Raw | Raw / Partial (`DOB: YYYY-XX-XX`) | `HMAC-SHA256` / Age-band or Redacted |
| `FINANCIAL_CONFIDENTIAL` | `accounts.curr_bal`, `od_limit_inr`, `transactions.bal_after`, `loan_applications.declared_income_inr`, `credit_score` | Raw | Redacted (`[RESTRICTED]`) | Redacted (`[REDACTED]`) |
| `TEXT_EMBEDDED_PII` | `support_tickets.ticket_text`, `notes`, `accounts.extra_info`, `kyc_records.kyc_meta`, `transactions.narration` | Raw | Inline regex masked | Inline regex hashed/redacted |
| `INTERNAL_REF` | `customer_id`, `account_no`, `txn_id`, `branch_code`, `ifsc` | Raw | Raw / Partial account | `HMAC-SHA256` or Raw join key |
| `PUBLIC_NON_PII` | `branches.city`, `region`, `accounts.acct_type`, `transactions.dr_cr` | Raw | Raw | Raw |
| `UNKNOWN` | Any untagged / newly added column | Raw (if Admin) | **DENY** (`[DENIED_BY_POLICY]`) | **DENY** (`[DENIED_BY_POLICY]`) |

*(Exact per-role mappings are maintained in `config/masking_policy.yaml` so rules can be adjusted in seconds—including during on-site hackathon extensions—without editing Python engine code.)*

---

## 5. Security, Auditability & Disclosed Prototype Limits

- **Credential Verification & Secret Hygiene:** `/auth/login` verifies user credentials via salted PBKDF2-HMAC-SHA256 (`100,000` iterations). `JWT_SECRET` and `MASKING_HMAC_KEY` are read from environment variables (`APP_ENV=production` fails fast if unset; local dev generates random 256-bit keys outside version control in `audit_data/.dev_secrets.json`). Seeded demo credentials are for controlled evaluation only and must be replaced with enterprise IdP/SSO in production.
- **HMAC-SHA256 Consistency:** Same input yields the same 16-hex-char `tok_...` token across tables (e.g., `customers.customer_id` and `accounts.customer_id`), enabling `JOIN` and `GROUP BY` analytics without exposing raw values. SQLite executes a registered read-only `hmac_mask()` scalar function, while PostgreSQL and MySQL expressions use precomputed RFC 2104 `ipad`/`opad` nested `SHA256` calls.
- **Inference & Escape Path Guard:** Rejects non-`SELECT`/stacked queries, `EXPLAIN`, `VALUES`, positional `ORDER BY 1`, scalar subqueries inside expressions/`CASE`, CTE column propagation on restricted fields, `WHERE`/`HAVING`/`ORDER BY` filters on restricted columns, and `SUBSTR`/`COALESCE`/`CAST`/arithmetic bypasses (`HTTP 403 PolicyViolationError`).
- **Scrubbed, Hash-Chained Audit Log:** `src/audit/logger.py` scrubs embedded PII literals from `original_sql` before persisting to isolated `audit_data/audit.db`, stores `sql_sha256`, and links rows with a verifiable SHA-256 `prev_hash`/`entry_hash` chain.
- **Best-Effort Unstructured Scrubbing:** `src/engine/text_scrubber.py` uses compiled regex and JSON key rules on free-text columns (`ticket_text`, `notes`, `extra_info`, `kyc_meta`). Regex scrubbing reduces exposure on common formats but is explicitly best-effort against novel phrasing.
- **Latency Budget (< 50 ms overhead):** Regex patterns and YAML policies are compiled once at startup. Schema and PII tag maps are cached in memory; AST rewrite adds ~1 ms (`7.48 ms` max median total overhead measured on the 100,000-row `transactions` table).
