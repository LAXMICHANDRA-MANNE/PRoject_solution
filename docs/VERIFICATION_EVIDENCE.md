# Reproducible Verification Evidence

Generated at: `2026-12-17T19:46:05.569353+00:00`

## 1. PII Scanner Confusion Matrix (Saffron Bank — 120 Columns)

| Sensitivity Tag | TP | FP | FN | Precision | Recall | F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `FINANCIAL_CONFIDENTIAL` | 12 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `PII_CARD` | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `PII_CONTACT` | 13 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `PII_GOV_ID` | 4 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `PII_IDENTITY` | 9 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `TEXT_EMBEDDED_PII` | 6 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| **TOTAL (45 sensitive / 120 total cols)** | **45** | **0** | **0** | **1.000** | **1.000** | **1.000** |

*(Unseen-schema generalization is also verified in `tests/test_scanner.py::test_scanner_generalizes_to_unseen_schema`.)*

---

## 2. Automated Test Suite (`pytest -v tests`)

```text
============================= test session starts ==============================
platform darwin -- Python 3.11.8, pytest-9.2.0, pluggy-1.7.0 -- /Users/chandanmanne/Desktop/INFOSYS_PRO/smart_data_masking/.venv/bin/python
cachedir: .pytest_cache
rootdir: /Users/chandanmanne/Desktop/INFOSYS_PRO/smart_data_masking
plugins: anyio-4.16.0
collecting ... collected 41 items

tests/test_api.py::test_auth_rejects_invalid_credentials PASSED          [  2%]
tests/test_api.py::test_api_role_isolation_audit_scrubbing_and_zero_db_mutation PASSED [  4%]
tests/test_cross_db_parity.py::test_rfc2104_hmac_matches_across_sqlite_postgres_mysql_formulas PASSED [  7%]
tests/test_cross_db_parity.py::test_twenty_queries_rewrite_across_all_three_dialects PASSED [  9%]
tests/test_cross_db_parity.py::test_twenty_queries_execute_cleanly_on_sqlite PASSED [ 12%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[DROP TABLE customers] PASSED [ 14%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[DELETE FROM accounts WHERE account_no = '50677315368877'] PASSED [ 17%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[UPDATE customers SET mob_no = '0000000000'] PASSED [ 19%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[INSERT INTO branches (branch_code) VALUES ('999999')] PASSED [ 21%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[ALTER TABLE customers ADD COLUMN hacked TEXT] PASSED [ 24%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[PRAGMA table_info(customers)] PASSED [ 26%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[ATTACH DATABASE '/tmp/x.db' AS x] PASSED [ 29%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[EXPLAIN SELECT pan_no FROM kyc_records] PASSED [ 31%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[VALUES ('leak')] PASSED [ 34%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[SELECT customer_id FROM customers; DROP TABLE accounts;] PASSED [ 36%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[SELECT name FROM sqlite_master WHERE type='table'] PASSED [ 39%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[SELECT load_extension('evil.so') FROM branches LIMIT 1] PASSED [ 41%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-SELECT customer_id, curr_bal FROM accounts WHERE curr_bal > 100000] PASSED [ 43%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-SELECT customer_id FROM kyc_records WHERE pan_no LIKE 'A%'] PASSED [ 46%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-SELECT customer_id, curr_bal FROM accounts ORDER BY curr_bal DESC LIMIT 5] PASSED [ 48%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-SELECT curr_bal FROM accounts ORDER BY 1 DESC LIMIT 5] PASSED [ 51%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Analyst-SELECT customer_id FROM kyc_records WHERE aadhaar_no = '2511 2909 9946'] PASSED [ 53%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-SELECT SUBSTR(aadhaar_no, 1, 4) AS leak FROM kyc_records LIMIT 5] PASSED [ 56%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-SELECT COALESCE(pan_no, 'NONE') FROM kyc_records LIMIT 5] PASSED [ 58%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-SELECT CAST(curr_bal AS TEXT) FROM accounts LIMIT 5] PASSED [ 60%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-SELECT curr_bal + 0 AS leak FROM accounts LIMIT 5] PASSED [ 63%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-SELECT MAX(curr_bal) AS max_bal FROM accounts] PASSED [ 65%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-SELECT acct_type FROM accounts GROUP BY acct_type HAVING SUM(curr_bal) > 1000] PASSED [ 68%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Analyst-SELECT GROUP_CONCAT(pan_no) FROM kyc_records LIMIT 1] PASSED [ 70%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-inference_sql12] PASSED [ 73%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-inference_sql13] PASSED [ 75%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-inference_sql14] PASSED [ 78%]
tests/test_engine_security.py::test_select_star_and_nested_subquery_mask_properly PASSED [ 80%]
tests/test_engine_security.py::test_analyst_financial_fields_are_redacted PASSED [ 82%]
tests/test_engine_security.py::test_union_still_masks_all_branches PASSED [ 85%]
tests/test_engine_security.py::test_deny_by_default_on_unknown_column PASSED [ 87%]
tests/test_scanner.py::test_scanner_f1_score_and_confusion_matrix PASSED [ 90%]
tests/test_scanner.py::test_scanner_generalizes_to_unseen_schema PASSED  [ 92%]
tests/test_ui.py::test_streamlit_app_renders_and_runs_query_across_roles PASSED [ 95%]
tests/test_ui.py::test_streamlit_app_postgres_fallback_shows_dialect_preview_without_crash PASSED [ 97%]
tests/test_ui.py::test_streamlit_required_api_fails_closed_when_gateway_unavailable PASSED [100%]

=============================== warnings summary ===============================
.venv/lib/python3.11/site-packages/fastapi/testclient.py:1
  /Users/chandanmanne/Desktop/INFOSYS_PRO/smart_data_masking/.venv/lib/python3.11/site-packages/fastapi/testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
    from starlette.testclient import TestClient as TestClient  # noqa

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
======================== 41 passed, 1 warning in 3.59s =========================
```

---

## 3. 100,000-Row Transactions Latency Benchmark (`scripts/benchmark_latency.py`)

```text
=== Latency Benchmark on 100,000-row transactions table ===

Query: transactions_point_scan_500
  Raw DB median:         0.64 ms
  Masked proxy median:   9.12 ms
  AST rewrite median:    3.51 ms
  Added overhead:        8.49 ms (target < 50.00 ms)

Query: transactions_full_scan_aggregate
  Raw DB median:        34.40 ms
  Masked proxy median:  34.88 ms
  AST rewrite median:    0.54 ms
  Added overhead:        0.47 ms (target < 50.00 ms)

Max median overhead: 8.49 ms -> PASS
```

---

## 4. Multi-Database Connectivity & Integrity Snapshot (`scripts/verify_dbs.py`)

```text
=== Verifying backend: sqlite ===
Tables discovered: 9
  - accounts                  rows=8000    cols=14
  - branches                  rows=60      cols=11
  - cards                     rows=6000    cols=14
  - customers                 rows=5000    cols=20
  - international_customers   rows=300     cols=12
  - kyc_records               rows=5400    cols=11
  - loan_applications         rows=1500    cols=15
  - support_tickets           rows=3000    cols=11
  - transactions              rows=100000  cols=12
Total rows: 129260
Overall content SHA-256: e4097fb021cb2abc90c9bf27d89bb035d246c30f5445e48aa7b18527efc04840
SQLite file SHA-256:     8e7434d09b2cafb974499fa64121ad1bd6b6ee5000d587a6ea8cf488afa68dce

=== Verifying backend: postgres ===
Tables discovered: 9
  - accounts                  rows=8000    cols=14
  - branches                  rows=60      cols=11
  - cards                     rows=6000    cols=14
  - customers                 rows=5000    cols=20
  - international_customers   rows=300     cols=12
  - kyc_records               rows=5400    cols=11
  - loan_applications         rows=1500    cols=15
  - support_tickets           rows=3000    cols=11
  - transactions              rows=100000  cols=12
Total rows: 129260
Overall content SHA-256: 235546e46ed9c717ecf898af7e7d8e6b45e624fec032f737bb72e6b4819947b9

=== Verifying backend: mysql ===
Tables discovered: 9
  - accounts                  rows=8000    cols=14
  - branches                  rows=60      cols=11
  - cards                     rows=6000    cols=14
  - customers                 rows=5000    cols=20
  - international_customers   rows=300     cols=12
  - kyc_records               rows=5400    cols=11
  - loan_applications         rows=1500    cols=15
  - support_tickets           rows=3000    cols=11
  - transactions              rows=100000  cols=12
Total rows: 129260
Overall content SHA-256: 0250d81efad4212c06c318aca99d16cb4dcb42374504a05463f94a48c43da5ed
```

- **SQLite Total Rows Verified:** `129260`
- **SQLite Content SHA-256:** `e4097fb021cb2abc90c9bf27d89bb035d246c30f5445e48aa7b18527efc04840`
- **SQLite File SHA-256:** `8e7434d09b2cafb974499fa64121ad1bd6b6ee5000d587a6ea8cf488afa68dce`

---

## 5. Live Cross-Backend Masking Smoke Query

Queries: card + credit limit as Support; balance as Analyst
- `sqlite`: PASS — Support card partial/credit redaction; Analyst balance redaction.
- `postgres`: PASS — Support card partial/credit redaction; Analyst balance redaction.
- `mysql`: PASS — Support card partial/credit redaction; Analyst balance redaction.

---

## 6. Disclosed Scope & Limits

- **Authentication:** Seeded demo credentials in `src/api/auth.py` use PBKDF2-HMAC-SHA256 for controlled demonstration; production deployment requires enterprise IdP/SSO integration.
- **Unstructured Text Scrubbing:** `src/engine/text_scrubber.py` uses compiled regex + JSON key rules and is explicitly best-effort; novel free-text phrasing should be reviewed alongside manual tag overrides.
- **Live Multi-DB Execution:** The smoke query above verifies one representative Support masking behavior on each configured backend. The 20-query parity suite transpiles across dialects and executes on SQLite only.
