"""Streamlit UI verification tests using st.testing.v1.AppTest under strict JWT authentication."""

from __future__ import annotations

import sys
from pathlib import Path

from streamlit.testing.v1 import AppTest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import settings


def _login_app(at: AppTest, username: str = "admin_anita", password: str = settings.demo_user_password) -> AppTest:
    at.text_input(key="login_username").set_value(username)
    at.text_input(key="login_password").set_value(password)
    at.text_input(key="login_purpose").set_value("Automated UI verification")
    at.button(key="FormSubmitter:site_login_form-Sign in with JWT").click().run()
    return at


def test_streamlit_enforces_strict_login_gate_and_runs_query() -> None:
    at = AppTest.from_file(str(PROJECT_ROOT / "streamlit_app.py"), default_timeout=15).run()
    assert not at.exception
    assert not at.error
    # Unauthenticated landing page must show login form and NOT expose query execution button.
    assert len(at.text_input) >= 2
    assert not any(b.key == "run_query_btn" for b in at.button)

    # Light/Dark appearance selector works on login gate as well.
    theme_ctrl = next(bg for bg in at.get("button_group") if bg.key == "ui_theme_mode")
    theme_ctrl.set_value("Dark").run()
    assert not at.exception

    _login_app(at, "admin_anita")
    assert not at.exception
    assert not at.error

    # Landing page after login is Home; verify Home renders metrics & moving-light roadmap.
    assert len(at.metric) >= 4
    assert len(at.html) >= 2

    # Switch to Query console & search and execute default preset query.
    at.switch_page(str(PROJECT_ROOT / "ui" / "app_pages" / "query_console.py")).run()
    assert not at.exception
    at.button(key="run_query_btn").click().run()
    assert not at.exception
    assert not at.error
    assert len(at.dataframe) >= 1


def test_streamlit_postgres_fallback_shows_dialect_preview_after_login() -> None:
    at = AppTest.from_file(str(PROJECT_ROOT / "streamlit_app.py"), default_timeout=15).run()
    _login_app(at, "support_ravi")
    assert not at.exception
    assert not at.error

    backend_ctrl = next(bg for bg in at.get("button_group") if bg.key == "backend_selector")
    backend_ctrl.set_value("postgres").run()
    assert not at.exception
    assert not at.error

    at.switch_page(str(PROJECT_ROOT / "ui" / "app_pages" / "query_console.py")).run()
    assert not at.exception
    at.button(key="run_query_btn").click().run()
    assert not at.exception
    assert not at.error
    assert len(at.dataframe) >= 1


def test_streamlit_required_api_fails_closed_when_gateway_unavailable(monkeypatch) -> None:
    monkeypatch.setenv("REQUIRE_API", "true")
    monkeypatch.setenv("API_BASE_URL", "http://127.0.0.1:1")
    at = AppTest.from_file(str(PROJECT_ROOT / "streamlit_app.py"), default_timeout=15).run()
    assert not at.exception
    assert any("authenticated API is required" in item.value for item in at.error)


def test_streamlit_admin_multipage_views_render_without_error() -> None:
    at = AppTest.from_file(str(PROJECT_ROOT / "streamlit_app.py"), default_timeout=20).run()
    _login_app(at, "admin_anita")
    assert not at.exception
    assert not at.error

    for page_file in (
        "home.py",
        "roadmap.py",
        "about.py",
        "query_console.py",
        "ticket_analytics.py",
        "support_pii.py",
        "analyst_privacy.py",
        "company_dbs.py",
        "admin_stats.py",
        "admin_iam.py",
    ):
        at.switch_page(str(PROJECT_ROOT / "ui" / "app_pages" / page_file)).run()
        assert not at.exception, f"Exception on {page_file}: {at.exception}"
        assert not at.error, f"Error on {page_file}: {[e.value for e in at.error]}"


def test_streamlit_ticket_analytics_and_roadmap_interactions() -> None:
    at = AppTest.from_file(str(PROJECT_ROOT / "streamlit_app.py"), default_timeout=20).run()
    _login_app(at, "analyst_kavya")
    assert not at.exception

    # Roadmap page: switch stage & track
    at.switch_page(str(PROJECT_ROOT / "ui" / "app_pages" / "roadmap.py")).run()
    assert not at.exception
    track_ctrl = next(bg for bg in at.get("button_group") if bg.key == "roadmap_track_choice")
    track_ctrl.set_value("Support ticket ML & reporting").run()
    assert not at.exception

    # Ticket analytics page: predict a category, inspect trends & evaluation
    at.switch_page(str(PROJECT_ROOT / "ui" / "app_pages" / "ticket_analytics.py")).run()
    assert not at.exception
    at.text_area(key="tkt_input_msg").set_value("My loan application is still pending.")
    at.button(key="FormSubmitter:tkt_predict_form-Predict category").click().run()
    assert not at.exception
    assert any("Loan Query" in s.value for s in at.success)

    tab_ctrl = next(bg for bg in at.get("button_group") if bg.key == "tkt_section_tab")
    tab_ctrl.set_value("Trends & reporting").run()
    assert not at.exception
    assert len(at.echarts_chart) >= 2

    tab_ctrl = next(bg for bg in at.get("button_group") if bg.key == "tkt_section_tab")
    tab_ctrl.set_value("Model evaluation").run()
    assert not at.exception
    assert len(at.echarts_chart) >= 1
