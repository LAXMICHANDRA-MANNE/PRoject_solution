"""Web security and input validation tests: CORS, security headers, XSS/CSV safety, SQLi, auth, and bounds."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import settings
from src.analytics.ticket_service import format_report_csv
from src.api.app import create_app
from src.api.user_store import UserStore
from src.audit.logger import AuditLogger
from src.db.connections_registry import CompanyConnectionRegistry
from src.db.connector import DatabaseConnector
from src.policy.registry import PolicyEngine


def _isolated_app(tmp_path: Path):
    app = create_app()
    app.state.masking_state.user_store = UserStore(db_path=tmp_path / "sec_auth.db")
    app.state.masking_state.audit_logger = AuditLogger(db_path=tmp_path / "sec_audit.db")
    app.state.masking_state.connections_registry = CompanyConnectionRegistry(
        db_path=tmp_path / "sec_auth.db"
    )
    app.state.masking_state.policy_engine = PolicyEngine(
        overrides_path=tmp_path / "overrides.json",
        role_policies_path=tmp_path / "role_policies.json",
    )
    return app


def _login(client: TestClient, username: str) -> dict:
    resp = client.post(
        "/auth/login",
        json={"username": username, "password": settings.demo_user_password},
    )
    assert resp.status_code == 200
    return resp.json()


def test_cors_and_security_headers(tmp_path: Path) -> None:
    app = _isolated_app(tmp_path)
    with TestClient(app) as client:
        # Allowed origin receives exact CORS header (never wildcard *)
        ok_cors = client.options(
            "/health",
            headers={
                "Origin": "http://127.0.0.1:8501",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert ok_cors.status_code == 200
        assert ok_cors.headers.get("access-control-allow-origin") == "http://127.0.0.1:8501"
        assert ok_cors.headers.get("access-control-allow-credentials") != "true"

        # Disallowed origin does not receive ACAO
        bad_cors = client.get("/health", headers={"Origin": "https://untrusted.example"})
        assert bad_cors.status_code == 200
        assert "access-control-allow-origin" not in bad_cors.headers

        # Security headers present on API responses
        assert bad_cors.headers.get("x-content-type-options") == "nosniff"
        assert bad_cors.headers.get("x-frame-options") == "DENY"
        assert bad_cors.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
        assert "default-src 'none'" in bad_cors.headers.get("content-security-policy", "")

        tok = _login(client, "admin_anita")["access_token"]
        me = client.get("/auth/me", headers={"Authorization": f"Bearer {tok}"})
        assert me.status_code == 200
        assert me.headers.get("cache-control") == "no-store"


def test_xss_no_unsafe_html_in_ui_and_csv_formula_injection_neutralized(tmp_path: Path) -> None:
    # Ensure zero unsafe_allow_html=True across UI Python files
    ui_files = list((PROJECT_ROOT / "ui").rglob("*.py")) + [PROJECT_ROOT / "ticket_analytics_app.py"]
    for path in ui_files:
        text = path.read_text(encoding="utf-8")
        assert "unsafe_allow_html" not in text, f"Found unsafe_allow_html in {path}"

    # Ensure CSV export neutralizes spreadsheet formula prefixes (CWE-1236)
    csv_out = format_report_csv(
        {
            "trends": {
                "by_category": [{"name": "=CMD('calc')", "count": 1, "share_pct": 50.0}],
                "by_channel": [{"name": "+SUM(1,2)", "count": 1, "share_pct": 50.0}],
                "by_priority": [{"name": "-1+1", "count": 1, "share_pct": 50.0}],
                "by_status": [{"name": "@IMPORT", "count": 1, "share_pct": 50.0}],
                "time_series": [
                    {
                        "period": "2026-01",
                        "total": 1,
                        "open_or_in_progress": 0,
                        "closed_or_resolved": 1,
                        "top_category": "=HYPERLINK(\"http://example.com\")",
                    }
                ],
            }
        }
    )
    assert "'=CMD('calc')" in csv_out
    assert "'+SUM(1,2)" in csv_out
    assert "'-1+1" in csv_out
    assert "'@IMPORT" in csv_out
    assert "'=HYPERLINK" in csv_out

    # API returns JSON with nosniff even when input contains script tags
    app = _isolated_app(tmp_path)
    with TestClient(app) as client:
        tok = _login(client, "support_ravi")["access_token"]
        pred = client.post(
            "/analytics/tickets/predict",
            headers={"Authorization": f"Bearer {tok}"},
            json={"text": "<script>alert(1)</script> My loan application is pending."},
        )
        assert pred.status_code == 200
        assert pred.headers.get("content-type", "").startswith("application/json")
        assert pred.headers.get("x-content-type-options") == "nosniff"


def test_sqli_defenses_across_query_nlp_audit_and_ticket_apis(tmp_path: Path) -> None:
    app = _isolated_app(tmp_path)
    with TestClient(app) as client:
        sup_tok = _login(client, "support_ravi")["access_token"]
        adm_tok = _login(client, "admin_anita")["access_token"]
        sup_headers = {"Authorization": f"Bearer {sup_tok}"}
        adm_headers = {"Authorization": f"Bearer {adm_tok}"}

        sqli_queries = [
            "SELECT customer_id FROM customers; DROP TABLE customers;",
            "SELECT name FROM sqlite_master WHERE type='table'",
            "SELECT customer_id FROM kyc_records WHERE pan_no = 'X' OR 1=1",
            "SELECT customer_id FROM customers UNION SELECT sql FROM sqlite_master",
            "PRAGMA table_info(customers)",
        ]
        for sql in sqli_queries:
            res = client.post("/query", headers=sup_headers, json={"sql": sql, "backend": "sqlite"})
            assert res.status_code == 403, f"Expected 403 for SQLi probe: {sql}"

        # /nlp/sentiment rejects SQLi in text_column before SQL construction
        bad_col = client.post(
            "/nlp/sentiment",
            headers=sup_headers,
            json={
                "backend": "sqlite",
                "table_name": "support_tickets",
                "text_column": "ticket_text FROM support_tickets; DROP TABLE customers;--",
            },
        )
        assert bad_col.status_code == 400

        # /audit search parameter safely parameterizes SQL LIKE without error or mutation
        audit_sqli = client.get(
            "/audit?search=' OR '1'='1'; DROP TABLE audit_events; --",
            headers=adm_headers,
        )
        assert audit_sqli.status_code == 200
        assert audit_sqli.json()["summary"]["hash_chain_valid"] is True

        # Ticket analytics filters do not interpolate SQL
        t_sqli = client.get(
            "/analytics/tickets/recent?status=' OR 1=1 --&category=Loan Query' UNION SELECT 1--",
            headers=sup_headers,
        )
        assert t_sqli.status_code == 200
        assert t_sqli.json()["count"] == 0


def test_input_validation_bounds_and_dsn_checks(tmp_path: Path) -> None:
    app = _isolated_app(tmp_path)
    with TestClient(app) as client:
        adm_tok = _login(client, "admin_anita")["access_token"]
        headers = {"Authorization": f"Bearer {adm_tok}"}

        # Invalid backend returns 400 cleanly instead of 500
        assert client.get("/health?backend=oracle").status_code == 400
        assert client.get("/integrity?backend=oracle", headers=headers).status_code == 400
        assert (
            client.post(
                "/nlp/sentiment",
                headers=headers,
                json={"backend": "oracle", "table_name": "support_tickets", "text_column": "ticket_text"},
            ).status_code
            == 400
        )

        # Oversized SQL query rejected by Pydantic length bound
        huge_sql = "SELECT customer_id FROM customers WHERE " + ("1=1 AND " * 3000) + "1=1"
        assert (
            client.post("/query", headers=headers, json={"sql": huge_sql, "backend": "sqlite"}).status_code
            == 422
        )

        # Username with HTML/spaces rejected
        bad_user = client.post(
            "/admin/users",
            headers=headers,
            json={
                "username": "<script>x</script>",
                "display_name": "Test User",
                "password": "StrongPassword#123",
                "role": "Support",
            },
        )
        assert bad_user.status_code == 422

        # Disallowed DSN scheme or missing host rejected
        bad_dsn_scheme = client.post(
            "/admin/connections",
            headers=headers,
            json={"name": "Bad Scheme", "backend": "postgres", "dsn": "http://127.0.0.1:8000/test"},
        )
        assert bad_dsn_scheme.status_code == 400

        bad_dsn_host = client.post(
            "/admin/connections",
            headers=headers,
            json={"name": "Missing Host", "backend": "postgres", "dsn": "postgresql:///localdb"},
        )
        assert bad_dsn_host.status_code == 400

        bad_dsn_at = client.post(
            "/admin/connections",
            headers=headers,
            json={
                "name": "Unencoded At",
                "backend": "postgres",
                "dsn": "postgresql+psycopg2://user:p@ss@db.example.com:5432/app",
            },
        )
        assert bad_dsn_at.status_code == 400

        # Bare postgres:// and postgresql:// URLs map cleanly to the installed driver
        assert DatabaseConnector._normalize_postgres_url(
            "postgresql://user:pw@db.example.com:5432/app"
        ).startswith("postgresql+psycopg2://")
        assert DatabaseConnector._normalize_postgres_url(
            "postgres://user:pw@db.example.com:5432/app"
        ).startswith("postgresql+psycopg2://")

        # SSRF protection: cloud metadata is always blocked, RFC1918 requires explicit allow_private
        meta_probe = client.post(
            "/admin/connections/probe",
            headers=headers,
            json={
                "backend": "postgres",
                "dsn": "postgresql+psycopg2://u:p@169.254.169.254:5432/postgres",
                "allow_private": True,
                "execute_ping": False,
            },
        )
        assert meta_probe.status_code == 200
        assert meta_probe.json()["ssrf_verdict"] == "BLOCKED"
        assert meta_probe.json()["is_metadata_host"] is True

        priv_blocked = client.post(
            "/admin/connections/probe",
            headers=headers,
            json={
                "backend": "postgres",
                "dsn": "postgresql+psycopg2://u:p@10.0.1.25:5432/company",
                "allow_private": False,
                "execute_ping": False,
            },
        )
        assert priv_blocked.status_code == 200
        assert priv_blocked.json()["ssrf_verdict"] == "BLOCKED"

        priv_allowed = client.post(
            "/admin/connections/probe",
            headers=headers,
            json={
                "backend": "postgres",
                "dsn": "postgresql+psycopg2://u:p@10.0.1.25:5432/company",
                "allow_private": True,
                "execute_ping": False,
            },
        )
        assert priv_allowed.status_code == 200
        assert priv_allowed.json()["ssrf_verdict"] == "PRIVATE_ALLOWLISTED"

        # 10-lakh lightweight row cap truncates unbounded SELECT cleanly
        from src.engine import MaskingEngine
        from src.scanner.detector import PIIScanner

        local_conn = DatabaseConnector("sqlite")
        rep = PIIScanner().scan_database(local_conn)
        pe = PolicyEngine()
        pe.load_scan_tags(rep.to_tag_map())
        eng = MaskingEngine(connector=local_conn, policy_engine=pe)
        capped_res = eng.execute_query("SELECT customer_id FROM customers", role="Admin", max_rows=3)
        assert capped_res.row_count == 3
        assert capped_res.truncated is True
        local_conn.close()


def test_jwt_hardening_revocation_and_login_rate_limiting(tmp_path: Path) -> None:
    app = _isolated_app(tmp_path)
    with TestClient(app) as client:
        login_data = _login(client, "support_ravi")
        access_tok = login_data["access_token"]
        refresh_tok = login_data["refresh_token"]

        # Refresh token cannot be used as Bearer access token
        assert (
            client.get("/auth/me", headers={"Authorization": f"Bearer {refresh_tok}"}).status_code
            == 401
        )

        # Forged alg=none JWT rejected
        header_b64 = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
        payload_b64 = (
            base64.urlsafe_b64encode(
                json.dumps({"sub": "admin_anita", "role": "Admin", "token_type": "access"}).encode()
            )
            .decode()
            .rstrip("=")
        )
        forged = f"{header_b64}.{payload_b64}."
        assert client.get("/auth/me", headers={"Authorization": f"Bearer {forged}"}).status_code == 401

        # Logout revokes token immediately
        assert client.post("/auth/logout", headers={"Authorization": f"Bearer {access_tok}"}).status_code == 200
        assert client.get("/auth/me", headers={"Authorization": f"Bearer {access_tok}"}).status_code == 401

        # Brute-force failed logins hit 429 Too Many Requests after 10 failures
        for _ in range(10):
            r = client.post(
                "/auth/login",
                json={"username": "support_ravi", "password": "wrong-password"},
            )
            assert r.status_code == 401
        throttled = client.post(
            "/auth/login",
            json={"username": "support_ravi", "password": "wrong-password"},
        )
        assert throttled.status_code == 429
