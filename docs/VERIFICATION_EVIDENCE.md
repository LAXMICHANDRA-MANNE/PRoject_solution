# Reproducible Verification Evidence

Generated at: `2026-12-17T18:18:40.006458+00:00`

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
collecting ... collected 39 items

tests/test_api.py::test_auth_rejects_invalid_credentials PASSED          [  2%]
tests/test_api.py::test_api_role_isolation_audit_scrubbing_and_zero_db_mutation PASSED [  5%]
tests/test_cross_db_parity.py::test_rfc2104_hmac_matches_across_sqlite_postgres_mysql_formulas PASSED [  7%]
tests/test_cross_db_parity.py::test_twenty_queries_rewrite_across_all_three_dialects PASSED [ 10%]
tests/test_cross_db_parity.py::test_twenty_queries_execute_cleanly_on_sqlite PASSED [ 12%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[DROP TABLE customers] PASSED [ 15%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[DELETE FROM accounts WHERE account_no = '50677315368877'] PASSED [ 17%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[UPDATE customers SET mob_no = '0000000000'] PASSED [ 20%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[INSERT INTO branches (branch_code) VALUES ('999999')] PASSED [ 23%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[ALTER TABLE customers ADD COLUMN hacked TEXT] PASSED [ 25%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[PRAGMA table_info(customers)] PASSED [ 28%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[ATTACH DATABASE '/tmp/x.db' AS x] PASSED [ 30%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[EXPLAIN SELECT pan_no FROM kyc_records] PASSED [ 33%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[VALUES ('leak')] PASSED [ 35%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[SELECT customer_id FROM customers; DROP TABLE accounts;] PASSED [ 38%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[SELECT name FROM sqlite_master WHERE type='table'] PASSED [ 41%]
tests/test_engine_security.py::test_blocks_sql_injection_and_mutations[SELECT load_extension('evil.so') FROM branches LIMIT 1] PASSED [ 43%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-SELECT customer_id, curr_bal FROM accounts WHERE curr_bal > 100000] PASSED [ 46%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-SELECT customer_id FROM kyc_records WHERE pan_no LIKE 'A%'] PASSED [ 48%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-SELECT customer_id, curr_bal FROM accounts ORDER BY curr_bal DESC LIMIT 5] PASSED [ 51%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-SELECT curr_bal FROM accounts ORDER BY 1 DESC LIMIT 5] PASSED [ 53%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Analyst-SELECT customer_id FROM kyc_records WHERE aadhaar_no = '2511 2909 9946'] PASSED [ 56%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-SELECT SUBSTR(aadhaar_no, 1, 4) AS leak FROM kyc_records LIMIT 5] PASSED [ 58%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-SELECT COALESCE(pan_no, 'NONE') FROM kyc_records LIMIT 5] PASSED [ 61%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-SELECT CAST(curr_bal AS TEXT) FROM accounts LIMIT 5] PASSED [ 64%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-SELECT curr_bal + 0 AS leak FROM accounts LIMIT 5] PASSED [ 66%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-SELECT MAX(curr_bal) AS max_bal FROM accounts] PASSED [ 69%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-SELECT acct_type FROM accounts GROUP BY acct_type HAVING SUM(curr_bal) > 1000] PASSED [ 71%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Analyst-SELECT GROUP_CONCAT(pan_no) FROM kyc_records LIMIT 1] PASSED [ 74%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-inference_sql12] PASSED [ 76%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-inference_sql13] PASSED [ 79%]
tests/test_engine_security.py::test_blocks_inference_and_expression_bypass[Support-inference_sql14] PASSED [ 82%]
tests/test_engine_security.py::test_select_star_and_nested_subquery_mask_properly PASSED [ 84%]
tests/test_engine_security.py::test_union_still_masks_all_branches PASSED [ 87%]
tests/test_engine_security.py::test_deny_by_default_on_unknown_column PASSED [ 89%]
tests/test_scanner.py::test_scanner_f1_score_and_confusion_matrix PASSED [ 92%]
tests/test_scanner.py::test_scanner_generalizes_to_unseen_schema PASSED  [ 94%]
tests/test_ui.py::test_streamlit_app_renders_and_runs_query_across_roles PASSED [ 97%]
tests/test_ui.py::test_streamlit_app_postgres_fallback_shows_dialect_preview_without_crash PASSED [100%]

=============================== warnings summary ===============================
.venv/lib/python3.11/site-packages/fastapi/testclient.py:1
  /Users/chandanmanne/Desktop/INFOSYS_PRO/smart_data_masking/.venv/lib/python3.11/site-packages/fastapi/testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
    from starlette.testclient import TestClient as TestClient  # noqa

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
======================== 39 passed, 1 warning in 3.43s =========================
```

---

## 3. 100,000-Row Transactions Latency Benchmark (`scripts/benchmark_latency.py`)

```text
=== Latency Benchmark on 100,000-row transactions table ===

Query: transactions_point_scan_500
  Raw DB median:         0.62 ms
  Masked proxy median:   8.09 ms
  AST rewrite median:    1.01 ms
  Added overhead:        7.47 ms (target < 50.00 ms)

Query: transactions_full_scan_aggregate
  Raw DB median:        36.53 ms
  Masked proxy median:  37.10 ms
  AST rewrite median:    0.61 ms
  Added overhead:        0.57 ms (target < 50.00 ms)

Max median overhead: 7.47 ms -> PASS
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
[SKIPPED / ERROR] postgres: (psycopg2.OperationalError) connection to server at "127.0.0.1", port 55432 failed: Operation not permitted
	Is the server running on that host and accepting TCP/IP connections?

(Background on this error at: https://sqlalche.me/e/21/e3q8)

=== Verifying backend: mysql ===
[SKIPPED / ERROR] mysql: (pymysql.err.OperationalError) (2003, "Can't connect to MySQL server on '127.0.0.1' ([Errno 1] Operation not permitted)")
(Background on this error at: https://sqlalche.me/e/21/e3q8)
```

- **SQLite Total Rows Verified:** `129260`
- **SQLite Content SHA-256:** `e4097fb021cb2abc90c9bf27d89bb035d246c30f5445e48aa7b18527efc04840`
- **SQLite File SHA-256:** `8e7434d09b2cafb974499fa64121ad1bd6b6ee5000d587a6ea8cf488afa68dce`

---

## 5. Disclosed Scope & Limits

- **Authentication:** Seeded demo credentials in `src/api/auth.py` use PBKDF2-HMAC-SHA256 for controlled demonstration; production deployment requires enterprise IdP/SSO integration.
- **Unstructured Text Scrubbing:** `src/engine/text_scrubber.py` uses compiled regex + JSON key rules and is explicitly best-effort; novel free-text phrasing should be reviewed alongside manual tag overrides.
- **Live Multi-DB Execution:** SQLite is verified live out of the box; PostgreSQL 16 and MySQL 8.0 require starting Docker Desktop + `docker compose up -d` outside a network-restricted sandbox.
