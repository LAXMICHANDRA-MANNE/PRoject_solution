"""FastAPI JWT gateway, credential auth, audit log scrubbing, and DB checksum invariance tests."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import settings
from src.api.app import create_app
from src.api.auth import build_demo_credential_store
from src.api.user_store import UserStore
from src.audit.logger import AuditLogger
from src.db.checksum import compute_database_snapshot, verify_snapshot_match
from src.db.connector import DatabaseConnector
from src.policy.registry import PolicyEngine


def _login(client: TestClient, username: str, password: str = settings.demo_user_password) -> str:
    resp = client.post("/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200
    return resp.json()["access_token"]


def test_auth_rejects_invalid_credentials() -> None:
    app = create_app()
    with TestClient(app) as client:
        bad_pw = client.post("/auth/login", json={"username": "admin_anita", "password": "wrong-password"})
        assert bad_pw.status_code == 401
        missing_pw = client.post("/auth/login", json={"username": "admin_anita"})
        assert missing_pw.status_code == 422


def test_production_auth_requires_per_user_password_secrets(monkeypatch) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("DEMO_PW_ADMIN_ANITA", raising=False)
    with pytest.raises(RuntimeError, match="requires a unique DEMO_PW_ADMIN_ANITA"):
        build_demo_credential_store()


def test_api_role_isolation_audit_scrubbing_and_zero_db_mutation(tmp_path: Path) -> None:
    connector = DatabaseConnector("sqlite")
    before_snap = compute_database_snapshot(connector)
    connector.close()

    app = create_app()
    app.state.masking_state.user_store = UserStore(db_path=tmp_path / "test_auth.db")
    app.state.masking_state.audit_logger = AuditLogger(db_path=tmp_path / "test_audit.db")
    app.state.masking_state.policy_engine = PolicyEngine(
        overrides_path=tmp_path / "overrides.json",
        role_policies_path=tmp_path / "role_policies.json",
    )

    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["tables"] == 9
        assert health.json()["auth_mode"] == "jwt_hierarchical_pbkdf2"

        support_tok = _login(client, "support_ravi")
        analyst_tok = _login(client, "analyst_kavya")
        admin_tok = _login(client, "admin_anita")

        assert client.get("/auth/me").status_code == 401
        current_user = client.get("/auth/me", headers={"Authorization": f"Bearer {support_tok}"})
        assert current_user.status_code == 200
        assert current_user.json()["username"] == "support_ravi"
        assert current_user.json()["role"] == "Support"

        assert client.get("/auth/users").status_code == 401
        assert client.get(
            "/auth/users", headers={"Authorization": f"Bearer {support_tok}"}
        ).status_code == 403
        assert client.get(
            "/auth/users", headers={"Authorization": f"Bearer {admin_tok}"}
        ).status_code == 200

        sql = "SELECT customer_id, cust_nm, mob_no FROM customers LIMIT 3"

        r_sup = client.post(
            "/query",
            headers={"Authorization": f"Bearer {support_tok}"},
            json={"sql": sql, "backend": "sqlite"},
        )
        assert r_sup.status_code == 200
        assert "*" in r_sup.json()["rows"][0]["mob_no"]

        r_ana = client.post(
            "/query",
            headers={"Authorization": f"Bearer {analyst_tok}"},
            json={"sql": sql, "backend": "sqlite"},
        )
        assert r_ana.status_code == 200
        assert r_ana.json()["rows"][0]["mob_no"].startswith("tok_")
        assert r_ana.json()["rows"][0]["cust_nm"].startswith("tok_")

        r_adm = client.post(
            "/query",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"sql": sql, "backend": "sqlite"},
        )
        assert r_adm.status_code == 200
        assert not r_adm.json()["rows"][0]["mob_no"].startswith("tok_")

        # Blocked probe containing a raw PAN literal must not leak raw PAN into audit logs.
        r_blk = client.post(
            "/query",
            headers={"Authorization": f"Bearer {support_tok}"},
            json={"sql": "SELECT customer_id FROM kyc_records WHERE pan_no = 'OFSPG0000G'", "backend": "sqlite"},
        )
        assert r_blk.status_code == 403

        # Non-Admin cannot override sensitivity tags.
        r_ov_denied = client.put(
            "/policies/override",
            headers={"Authorization": f"Bearer {support_tok}"},
            json={"table": "customers", "column": "city", "tag": "PII_CONTACT"},
        )
        assert r_ov_denied.status_code == 403

        # Admin can override sensitivity tags.
        r_ov_ok = client.put(
            "/policies/override",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"table": "customers", "column": "city", "tag": "PII_CONTACT"},
        )
        assert r_ov_ok.status_code == 200

        audit_resp = client.get("/audit", headers={"Authorization": f"Bearer {admin_tok}"})
        assert audit_resp.status_code == 200
        payload = audit_resp.json()
        summary = payload["summary"]
        sql_allowed = [
            e for e in payload["events"] if e["status"] == "ALLOWED" and e["event_category"] == "SQL_QUERY"
        ]
        assert len(sql_allowed) == 3
        assert summary["blocked_count"] == 1
        assert summary["hash_chain_valid"] is True

        blocked_event = next(e for e in payload["events"] if e["status"] == "BLOCKED")
        assert "OFSPG0000G" not in blocked_event["original_sql"]
        assert "XXXXX000G" in blocked_event["original_sql"]

    connector = DatabaseConnector("sqlite")
    after_snap = compute_database_snapshot(connector)
    connector.close()
    unchanged, diffs = verify_snapshot_match(before_snap, after_snap)
    assert unchanged, f"Bank database mutated: {diffs}"
