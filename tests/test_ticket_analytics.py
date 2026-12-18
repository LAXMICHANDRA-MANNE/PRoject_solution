"""Integration and unit tests for the support ticket analytics backend and reporting APIs."""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import settings
from src.analytics.ticket_service import TicketAnalyticsService
from src.api.app import create_app
from src.api.user_store import UserStore
from src.audit.logger import AuditLogger
from src.db.checksum import compute_database_snapshot, verify_snapshot_match
from src.db.connector import DatabaseConnector
from src.policy.registry import PolicyEngine


def _setup_isolated_app(tmp_path: Path, ticket_service: TicketAnalyticsService | None = None):
    app = create_app()
    app.state.masking_state.user_store = UserStore(db_path=tmp_path / "test_auth.db")
    app.state.masking_state.audit_logger = AuditLogger(db_path=tmp_path / "test_audit.db")
    app.state.masking_state.policy_engine = PolicyEngine(
        overrides_path=tmp_path / "overrides.json",
        role_policies_path=tmp_path / "role_policies.json",
    )
    if ticket_service is not None:
        app.state.masking_state.ticket_analytics = ticket_service
    return app


def _login(client: TestClient, username: str) -> str:
    resp = client.post(
        "/auth/login",
        json={"username": username, "password": settings.demo_user_password},
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


def test_ticket_prediction_single_batch_and_pii_scrubbing(tmp_path: Path) -> None:
    app = _setup_isolated_app(tmp_path)
    with TestClient(app) as client:
        unauth = client.post("/analytics/tickets/predict", json={"text": "My loan is pending."})
        assert unauth.status_code == 401

        support_tok = _login(client, "support_ravi")
        headers = {"Authorization": f"Bearer {support_tok}"}

        resp = client.post(
            "/analytics/tickets/predict",
            headers=headers,
            json={
                "text": "My loan application is still pending. Call 9876543210 or PAN ABCDE1234F.",
                "top_k": 3,
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["suggested_category"] == "Loan Query"
        assert len(body["top_k"]) == 3
        assert body["top_k"][0]["category"] == "Loan Query"
        assert "9876543210" not in body["scrubbed_text"]
        assert "ABCDE1234F" not in body["scrubbed_text"]
        assert "XXXXXX3210" in body["scrubbed_text"]
        assert "XXXXX234F" in body["scrubbed_text"]

        batch_resp = client.post(
            "/analytics/tickets/predict/batch",
            headers=headers,
            json={
                "messages": [
                    "I lost my debit card and need a replacement.",
                    "My UPI payment failed but amount was debited.",
                    "Please update my registered mobile number.",
                ],
                "top_k": 2,
            },
        )
        assert batch_resp.status_code == 200
        batch = batch_resp.json()
        assert batch["count"] == 3
        cats = [item["suggested_category"] for item in batch["predictions"]]
        assert cats == ["Card - Lost/Stolen", "UPI - Failed Transaction", "Contact Update"]

        empty_resp = client.post(
            "/analytics/tickets/predict",
            headers=headers,
            json={"text": "   "},
        )
        assert empty_resp.status_code == 400


def test_model_evaluation_and_missing_artifact_503(tmp_path: Path) -> None:
    app = _setup_isolated_app(tmp_path)
    with TestClient(app) as client:
        tok = _login(client, "analyst_kavya")
        headers = {"Authorization": f"Bearer {tok}"}

        eval_resp = client.get("/analytics/tickets/model/evaluation", headers=headers)
        assert eval_resp.status_code == 200
        data = eval_resp.json()
        assert data["accuracy"] == 1.0
        assert data["macro_f1"] == 1.0
        assert data["held_out_rows"] == 600
        assert data["classes_count"] == 17
        assert data["accuracy_lift"] > 0.8
        assert len(data["confusion_matrix"]) == 17
        assert data["lowest_support_categories"][0]["category"] == "NRI/FATCA"
        assert data["cv_5fold"]["folds"] == 5
        assert data["independent_ood_eval"]["samples"] == 85
        assert 0.75 <= data["independent_ood_eval"]["accuracy"] < 1.0
        assert len(data["independent_ood_eval"]["misclassified"]) >= 1

        compact = client.get(
            "/analytics/tickets/model/evaluation?include_confusion_matrix=false",
            headers=headers,
        )
        assert compact.status_code == 200
        assert "confusion_matrix" not in compact.json()

    missing_svc = TicketAnalyticsService(
        model_path=tmp_path / "missing.joblib",
        metrics_path=tmp_path / "missing.json",
    )
    app_missing = _setup_isolated_app(tmp_path, ticket_service=missing_svc)
    with TestClient(app_missing) as client:
        tok = _login(client, "admin_anita")
        headers = {"Authorization": f"Bearer {tok}"}
        assert client.get("/analytics/tickets/model/evaluation", headers=headers).status_code == 503
        assert (
            client.post(
                "/analytics/tickets/predict",
                headers=headers,
                json={"text": "My loan application is pending."},
            ).status_code
            == 503
        )


def test_admin_only_retrain_from_database(tmp_path: Path) -> None:
    svc = TicketAnalyticsService(
        model_path=tmp_path / "retrained.joblib",
        metrics_path=tmp_path / "retrained_metrics.json",
    )
    app = _setup_isolated_app(tmp_path, ticket_service=svc)
    with TestClient(app) as client:
        sup_tok = _login(client, "support_ravi")
        adm_tok = _login(client, "admin_anita")

        denied = client.post(
            "/analytics/tickets/model/retrain",
            headers={"Authorization": f"Bearer {sup_tok}"},
            json={"source": "database"},
        )
        assert denied.status_code == 403

        retrained = client.post(
            "/analytics/tickets/model/retrain",
            headers={"Authorization": f"Bearer {adm_tok}"},
            json={"source": "database", "backend": "sqlite"},
        )
        assert retrained.status_code == 200
        payload = retrained.json()
        assert payload["status"] == "retrained"
        assert payload["evaluation"]["rows"] == 3000
        assert payload["evaluation"]["held_out_rows"] == 600
        assert payload["evaluation"]["accuracy"] > 0.95
        assert (tmp_path / "retrained.joblib").exists()
        assert (tmp_path / "retrained_metrics.json").exists()

        pred = client.post(
            "/analytics/tickets/predict",
            headers={"Authorization": f"Bearer {sup_tok}"},
            json={"text": "My loan application is still pending."},
        )
        assert pred.status_code == 200
        assert pred.json()["suggested_category"] == "Loan Query"


def test_ticket_trends_filters_and_resolution_stats(tmp_path: Path) -> None:
    app = _setup_isolated_app(tmp_path)
    with TestClient(app) as client:
        tok = _login(client, "analyst_kavya")
        headers = {"Authorization": f"Bearer {tok}"}

        resp = client.get("/analytics/tickets/trends", headers=headers)
        assert resp.status_code == 200
        trends = resp.json()
        assert trends["total_tickets"] == 3000
        assert trends["open_or_in_progress_count"] == 181
        assert trends["closed_or_resolved_count"] == 2819
        assert trends["distinct_categories"] == 17
        assert trends["resolution_time_hours"]["parsed_count"] == 2819
        assert abs(trends["resolution_time_hours"]["median_hours"] - 113.30) < 0.1
        assert abs(trends["resolution_time_hours"]["p90_hours"] - 214.91) < 0.5
        assert len(trends["time_series"]) == 12
        assert trends["by_category"][0]["name"] == "UPI - Failed Transaction"
        assert trends["by_category"][0]["count"] == 327

        filtered = client.get(
            "/analytics/tickets/trends?channel=Email&bucket=week&start_date=2026-01-01&end_date=2026-03-31",
            headers=headers,
        )
        assert filtered.status_code == 200
        f_data = filtered.json()
        assert 0 < f_data["total_tickets"] < 936
        assert all("-W" in item["period"] for item in f_data["time_series"])

        bad_date = client.get("/analytics/tickets/trends?start_date=not-a-date", headers=headers)
        assert bad_date.status_code == 400


def test_recent_triage_rbac_masking_and_report_exports_preserve_db(tmp_path: Path) -> None:
    connector = DatabaseConnector("sqlite")
    before_snap = compute_database_snapshot(connector)
    connector.close()

    app = _setup_isolated_app(tmp_path)
    with TestClient(app) as client:
        sup_tok = _login(client, "support_ravi")
        ana_tok = _login(client, "analyst_kavya")
        adm_tok = _login(client, "admin_anita")

        r_sup = client.get(
            "/analytics/tickets/recent?limit=5&status=OPEN",
            headers={"Authorization": f"Bearer {sup_tok}"},
        )
        assert r_sup.status_code == 200
        sup_rows = r_sup.json()["tickets"]
        assert len(sup_rows) == 5
        assert sup_rows[0]["ticket_id"].startswith("X")
        assert sup_rows[0]["customer_id"].startswith("X")
        assert sup_rows[0]["predicted_category"]
        assert sup_rows[0]["sentiment"] in {"Urgent / Negative", "Negative", "Neutral", "Positive"}

        r_ana = client.get(
            "/analytics/tickets/recent?limit=5&status=OPEN",
            headers={"Authorization": f"Bearer {ana_tok}"},
        )
        assert r_ana.status_code == 200
        assert r_ana.json()["tickets"][0]["ticket_id"].startswith("tok_")

        r_adm = client.get(
            "/analytics/tickets/recent?limit=5&status=OPEN",
            headers={"Authorization": f"Bearer {adm_tok}"},
        )
        assert r_adm.status_code == 200
        assert r_adm.json()["tickets"][0]["ticket_id"].startswith("TKT-")
        assert r_adm.json()["tickets"][0]["customer_id"].startswith("CIF-")

        rep_json = client.get(
            "/analytics/tickets/report?sample_limit=5",
            headers={"Authorization": f"Bearer {adm_tok}"},
        )
        assert rep_json.status_code == 200
        rep = rep_json.json()
        assert rep["executive_summary"]["total_tickets"] == 3000
        assert rep["executive_summary"]["model_accuracy"] == 1.0
        assert len(rep["sample_triage"]["tickets"]) == 5

        rep_md = client.get(
            "/analytics/tickets/report?format=markdown",
            headers={"Authorization": f"Bearer {adm_tok}"},
        )
        assert rep_md.status_code == 200
        assert "text/markdown" in rep_md.headers["content-type"]
        assert "# Support Ticket Analytics Report" in rep_md.text

        rep_csv = client.get(
            "/analytics/tickets/report?format=csv",
            headers={"Authorization": f"Bearer {adm_tok}"},
        )
        assert rep_csv.status_code == 200
        assert "text/csv" in rep_csv.headers["content-type"]
        assert "section,name,total,share_pct" in rep_csv.text

    connector = DatabaseConnector("sqlite")
    after_snap = compute_database_snapshot(connector)
    connector.close()
    unchanged, diffs = verify_snapshot_match(before_snap, after_snap)
    assert unchanged, f"Bank database mutated: {diffs}"
