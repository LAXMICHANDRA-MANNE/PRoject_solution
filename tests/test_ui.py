"""Streamlit UI verification tests using st.testing.v1.AppTest."""

from __future__ import annotations

import sys
from pathlib import Path

from streamlit.testing.v1 import AppTest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def test_streamlit_app_renders_and_runs_query_across_roles() -> None:
    at = AppTest.from_file(str(PROJECT_ROOT / "streamlit_app.py"), default_timeout=15).run()
    assert not at.exception
    assert not at.error

    # Execute default preset query as Admin.
    at.button(key="run_query_btn").click().run()
    assert not at.exception
    assert not at.error
    assert len(at.dataframe) >= 1

    # Switch to Support role and run 3-role comparison.
    support_opt = next(o for o in at.selectbox(key="active_user_select").options if "[Support]" in o)
    at.selectbox(key="active_user_select").select(support_opt).run()
    at.button(key="run_compare_btn").click().run()
    assert not at.exception
    assert not at.error


def test_streamlit_app_postgres_fallback_shows_dialect_preview_without_crash() -> None:
    at = AppTest.from_file(str(PROJECT_ROOT / "streamlit_app.py"), default_timeout=15).run()
    at.get("button_group")[0].set_value("postgres").run()
    assert not at.exception
    assert not at.error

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
