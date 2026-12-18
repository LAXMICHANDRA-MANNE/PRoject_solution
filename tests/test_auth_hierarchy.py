"""Tests for encrypted user store, hierarchical provisioning, JWT revocation, and company DB registry."""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import SQLITE_DB_PATH, settings
from src.api.app import create_app
from src.api.crypto import decrypt_secret, encrypt_secret, redact_dsn
from src.api.user_store import UserStore
from src.audit.logger import AuditLogger
from src.db.connections_registry import CompanyConnectionRegistry
from src.policy.registry import PolicyEngine
from src.privacy.jobs import EquivalenceJobRunner


def test_field_encryption_and_dsn_redaction() -> None:
    secret_text = "anita@saffronbank.in"
    token = encrypt_secret(secret_text, master_secret="unit-test-secret-key")
    assert token.startswith("enc_v1$")
    assert secret_text not in token
    assert decrypt_secret(token, master_secret="unit-test-secret-key") == secret_text

    redacted = redact_dsn("postgresql+psycopg2://saffron:superSecret123@db.company.local:5432/core")
    assert "superSecret123" not in redacted
    assert "saffron:***@db.company.local:5432/core" in redacted


def test_admin_hierarchy_provisioning_revocation_and_company_db_jobs(tmp_path: Path) -> None:
    app = create_app()
    state = app.state.masking_state
    state.user_store = UserStore(db_path=tmp_path / "auth.db")
    state.audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
    state.policy_engine = PolicyEngine(
        overrides_path=tmp_path / "overrides.json",
        role_policies_path=tmp_path / "role_policies.json",
    )
    state.connections_registry = CompanyConnectionRegistry(db_path=tmp_path / "auth.db")
    state.job_runner = EquivalenceJobRunner(db_path=tmp_path / "jobs.db")

    with TestClient(app) as client:
        # Admin logs in
        adm_login = client.post(
            "/auth/login",
            json={"username": "admin_anita", "password": settings.demo_user_password, "purpose": "IAM audit"},
        )
        assert adm_login.status_code == 200
        adm_tok = adm_login.json()["access_token"]
        adm_refresh = adm_login.json()["refresh_token"]

        # Refresh token issues a valid access token
        ref_resp = client.post("/auth/refresh", json={"refresh_token": adm_refresh})
        assert ref_resp.status_code == 200
        assert ref_resp.json()["access_token"]

        # Non-admin cannot create users
        sup_login = client.post(
            "/auth/login",
            json={"username": "support_ravi", "password": settings.demo_user_password},
        )
        sup_tok = sup_login.json()["access_token"]
        denied = client.post(
            "/admin/users",
            headers={"Authorization": f"Bearer {sup_tok}"},
            json={
                "username": "new_emp",
                "display_name": "New Employee",
                "email": "new@bank.local",
                "password": "StrongPassword#1",
                "role": "Support",
            },
        )
        assert denied.status_code == 403

        # Admin provisions hierarchical employee reporting to support_ravi
        created = client.post(
            "/admin/users",
            headers={"Authorization": f"Bearer {adm_tok}"},
            json={
                "username": "support_junior",
                "display_name": "Junior Support",
                "email": "junior@saffronbank.in",
                "password": "StrongPassword#2",
                "role": "Support",
                "department": "Customer Operations",
                "manager_username": "support_ravi",
                "clearance_level": 1,
                "purpose_scope": "Tier-1 KYC Support",
            },
        )
        assert created.status_code == 201
        assert created.json()["user"]["manager_username"] == "support_ravi"

        # Hierarchy tree shows depth 2 for support_junior
        hier = client.get("/admin/hierarchy", headers={"Authorization": f"Bearer {adm_tok}"})
        assert hier.status_code == 200
        junior_node = next(n for n in hier.json()["tree"] if n["username"] == "support_junior")
        assert junior_node["hierarchy_depth"] == 2

        # Logout revokes JWT immediately
        out_resp = client.post("/auth/logout", headers={"Authorization": f"Bearer {sup_tok}"})
        assert out_resp.status_code == 200
        revoked_check = client.get("/auth/me", headers={"Authorization": f"Bearer {sup_tok}"})
        assert revoked_check.status_code == 401

        # Admin registers and tests a company DB connection + runs equivalence job
        conn_resp = client.post(
            "/admin/connections",
            headers={"Authorization": f"Bearer {adm_tok}"},
            json={
                "name": "Saffron Read Replica",
                "backend": "sqlite",
                "dsn": f"sqlite:///{SQLITE_DB_PATH}",
            },
        )
        assert conn_resp.status_code == 201
        cid = conn_resp.json()["connection"]["conn_id"]

        test_resp = client.post(
            f"/admin/connections/{cid}/test",
            headers={"Authorization": f"Bearer {adm_tok}"},
        )
        assert test_resp.status_code == 200
        assert test_resp.json()["connection"]["last_status"] == "CONNECTED_RO"
        assert test_resp.json()["connection"]["table_count"] == 9

        job_resp = client.post(
            "/jobs/equivalence",
            headers={"Authorization": f"Bearer {adm_tok}"},
            json={
                "table_name": "customers",
                "quasi_identifiers": ["city", "pincode", "gender"],
                "sensitive_column": "occupation",
                "target_k": 5,
                "generalize_map": {"pincode": "prefix_3"},
                "connection_id": cid,
                "sample_limit": 200,
            },
        )
        assert job_resp.status_code == 200
        assert job_resp.json()["min_k"] >= 1
        assert job_resp.json()["pii_columns_found"] >= 1

        # Admin live statistics endpoint returns full telemetry
        stats_resp = client.get("/audit/stats", headers={"Authorization": f"Bearer {adm_tok}"})
        assert stats_resp.status_code == 200
        assert stats_resp.json()["hash_chain_valid"] is True
        assert stats_resp.json()["total_events"] >= 3
        assert stats_resp.json()["login_success_count"] >= 2
        assert "ml_telemetry" in stats_resp.json()

        # Detailed health endpoint enforces Admin/Analyst RBAC and checks live subsystems
        sup_health = client.get("/health/detailed", headers={"Authorization": f"Bearer {sup_tok}"})
        assert sup_health.status_code in (401, 403)
        adm_health = client.get("/health/detailed", headers={"Authorization": f"Bearer {adm_tok}"})
        assert adm_health.status_code == 200
        assert adm_health.json()["status"] == "HEALTHY"
        assert adm_health.json()["database"]["ok"] is True
        assert adm_health.json()["scale_guardrails"]["max_rows_cap"] == 1000


def test_strict_bootstrap_updates_existing_admin_password(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "strict_auth.db"
    # First boot with default demo accounts
    UserStore(db_path=db_file)

    # Subsequent boot with STRICT_BOOTSTRAP_ONLY + ADMIN_BOOTSTRAP_PASSWORD syncs admin & disables demo users
    monkeypatch.setenv("STRICT_BOOTSTRAP_ONLY", "true")
    monkeypatch.setenv("ADMIN_BOOTSTRAP_USERNAME", "admin_anita")
    monkeypatch.setenv("ADMIN_BOOTSTRAP_PASSWORD", "NewStrongPass#2026")
    strict_store = UserStore(db_path=db_file)
    assert strict_store.authenticate("admin_anita", "NewStrongPass#2026") is not None
    assert strict_store.authenticate("support_ravi", settings.demo_user_password) is None
