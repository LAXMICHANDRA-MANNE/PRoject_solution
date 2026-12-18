# Live SQL Security Cases for Evaluators

Use this guide to demonstrate what the SQL validator, inference guard, and role policies do. These cases come from `tests/test_engine_security.py`; run them only in this project's UI/API against the bundled synthetic dataset. Do not send the blocked write statements directly to a database client.

## How to run a case

1. Open the Streamlit site and select SQLite for a predictable demo.
2. Sign in as the role named for the case. In local evaluator fallback mode, select that demo role.
3. Open **Query console**, choose any preset, replace the SQL text with the case query, and select **Execute masked query**.
4. For blocked cases, show the policy/validation error. Explain whether the SQL validator or inference guard rejected it.
5. For role comparisons, run the same query as Admin, Support, and Analyst and compare the returned values.

The UI's API mode uses the signed-in account's role. Role comparison in API mode is a local controlled-demo option and is disabled in production. If it is unavailable, sign in to each demo account separately.

## A. SQL validator cases

These are rejected for every role, including Admin. The gateway accepts read-only `SELECT` queries only.

### 1. Reject a table deletion

```sql
DROP TABLE customers
```

**Explain:** “The request is not a `SELECT`. The validator rejects write or schema-changing statements before database execution.”

### 2. Reject a stacked statement

```sql
SELECT customer_id FROM customers; DROP TABLE accounts;
```

**Explain:** “Even though the first statement is a read, the request contains a second command. The validator permits one statement per request.”

### 3. Reject system-catalog access

```sql
SELECT name FROM sqlite_master WHERE type='table'
```

**Explain:** “The query attempts to inspect SQLite's system catalog. The validator blocks system tables instead of exposing database metadata through this interface.”

### 4. Reject a forbidden function

```sql
SELECT load_extension('evil.so') FROM branches LIMIT 1
```

**Explain:** “The validator parses function calls in the SQL tree and blocks functions on its forbidden list. It rejects this request before execution.”

## B. Inference-guard cases for Support and Analyst

These queries target columns whose values are masked for these roles. The guard blocks attempts to learn about the underlying values through filters, sorting, aggregation, or expressions. Admin is configured to allow filtering on masked fields in this demo, so these examples should be run as Support or Analyst.

### 5. Filter by a protected balance

```sql
SELECT customer_id, curr_bal
FROM accounts
WHERE curr_bal > 100000
```

**Explain:** “A masked balance should not become a yes/no test. Filtering by it could reveal which accounts exceed the threshold.”

### 6. Probe a PAN prefix with `LIKE`

```sql
SELECT customer_id
FROM kyc_records
WHERE pan_no LIKE 'A%'
```

**Explain:** “The PAN is not in the output, but the filter still reveals information about it. The guard checks protected columns in predicates too.”

### 7. Sort on a protected balance by position

```sql
SELECT curr_bal
FROM accounts
ORDER BY 1 DESC
LIMIT 5
```

**Explain:** “`ORDER BY 1` means sort by the first selected expression. The guard resolves that position to `curr_bal` and blocks sorting on the masked value.”

### 8. Aggregate a protected balance

```sql
SELECT MAX(curr_bal) AS max_bal
FROM accounts
```

**Explain:** “An aggregate can disclose information even when individual values are hidden. This role's policy blocks transforming a protected balance into a summary.”

### 9. Carry a protected value through a CTE

```sql
WITH cte AS (
    SELECT customer_id, curr_bal FROM accounts
)
SELECT customer_id
FROM cte
WHERE curr_bal > 1000
LIMIT 3
```

**Explain:** “The guard follows the protected column through the CTE. Wrapping a query in a CTE does not make the balance safe to filter.”

### 10. Extract part of a protected Aadhaar value

```sql
SELECT SUBSTR(aadhaar_no, 1, 4) AS leak
FROM kyc_records
LIMIT 5
```

**Explain:** “The query tries to transform the protected value and return a fragment. The guard blocks this projection instead of allowing an expression to bypass masking.”

## C. Show role-based masking

Run this same query as Admin, Support, and Analyst:

```sql
SELECT customer_id, cust_nm, mob_no
FROM customers
LIMIT 3
```

- **Admin:** receives raw values under the demo policy.
- **Support:** receives a partially masked phone number.
- **Analyst:** receives a deterministic pseudonym for the phone number.

Then run:

```sql
SELECT curr_bal FROM accounts LIMIT 3
```

Support and Analyst can see the selected column as `[RESTRICTED]`; their attempts to filter, sort, or derive information from the balance are blocked by the inference guard. This distinction matters: **masking a result and blocking a query are separate outcomes.**

## What to say about the controls

- **SQL validator:** parses SQL into an AST, permits read-only queries, resolves referenced tables and columns, and rejects unsafe statements, system tables, and selected functions.
- **Inference guard:** checks whether a non-Admin role is using a masked field in filters, sort/group clauses, expressions, aggregates, CTEs, and nested queries covered by the implementation.
- **Policy engine and rewriter:** map a detected sensitivity tag plus the signed-in role to an output action such as `PARTIAL`, `HASH`, `REDACT`, `SCRUB_TEXT`, or `DENY`.
- **Audit:** allowed and blocked query attempts are recorded. The audit layer also scrubs recognized PII patterns from stored SQL text.

These are tested examples, not proof that every possible SQL expression or attack is blocked. Describe the supported checks and their test coverage without claiming complete protection against SQL inference.

## Source references

- `src/engine/validator.py` — read-only statement checks, system table checks, forbidden function checks, and schema resolution.
- `src/engine/guard.py` — masking inference checks over query clauses, expressions, CTEs, and subqueries.
- `config/masking_policy.yaml` — role-to-tag actions and whether each role can filter on masked fields.
- `tests/test_engine_security.py` — regression cases for the blocked queries and masking behavior.
now in docs do check that out here like see that there are something for previous once so make a new doc or modifies the non updated content

