"""
Multipage Streamlit entry controller for BFSI-01 Smart Data Masking Platform.

Enforces strict JWT + PBKDF2 authentication everywhere, supports Light/Dark themes,
routes role-scoped navigation, and mounts the right-bottom AI Bot dock.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Dict, List

import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import settings
from ui.components.ai_bot_dock import render_ai_bot_dock
from ui.components.theme_ui import apply_theme_override_if_selected
from ui.shared import (
    api_available,
    api_request,
    authenticate_session,
    clear_auth_session,
    get_current_authenticated_user,
    get_embedded_stores,
    init_backend_services,
    resolve_secret_db_url,
)

PAGES_DIR = Path(__file__).resolve().parent / "app_pages"


def _render_login_gate(use_api: bool, api_url: str) -> None:
    st.space("medium")
    _, center, _ = st.columns([1, 1.15, 1])
    with center:
        st.header("Saffron Bank · BFSI-01")
        st.caption("Dynamic SQL data masking, PII discovery, and support ticket intelligence.")
        with st.container(border=True):
            with st.form("site_login_form", border=False):
                username = st.text_input("Username", placeholder="admin_anita", key="login_username")
                password = st.text_input("Password", type="password", key="login_password")
                purpose = st.text_input(
                    "Session purpose",
                    placeholder="Daily KYC audit / Portfolio review",
                    key="login_purpose",
                )
                submitted = st.form_submit_button("Sign in with JWT", type="primary", width="stretch")

            if submitted:
                try:
                    auth_data = authenticate_session(
                        use_api=use_api,
                        api_url=api_url,
                        username=username,
                        password=password,
                        purpose=purpose,
                    )
                    st.session_state["auth_token"] = auth_data["access_token"]
                    st.session_state["refresh_token"] = auth_data.get("refresh_token", "")
                    st.session_state["auth_user"] = auth_data["user"]
                    st.session_state.pop("login_password", None)
                    st.rerun()
                except Exception as exc:
                    st.error(f"Sign-in failed: {exc}", title="Authentication rejected")

        mode_txt = "FastAPI + JWT Gateway" if use_api else "Embedded Encrypted Auth + JWT"
        st.caption(f"{mode_txt} · PBKDF2-HMAC-SHA256 + HS256")


def render_dashboard() -> None:
    st.set_page_config(layout="wide")

    api_url = os.getenv("API_BASE_URL", settings.api_base_url).strip().rstrip("/")
    use_api = api_available(api_url)
    st.session_state["api_url"] = api_url
    st.session_state["use_api"] = use_api

    require_api = os.getenv("REQUIRE_API", "false").strip().lower() in {"1", "true", "yes"}
    if require_api and not use_api:
        st.error(
            "The authenticated API is required but unavailable. Local demo execution is disabled.",
            title="Secure gateway unavailable",
        )
        return

    with st.sidebar:
        backend = st.segmented_control(
            "Database",
            options=["sqlite", "postgres", "mysql"],
            default="sqlite",
            required=True,
            key="backend_selector",
        )
        st.session_state["selected_backend"] = backend

        st.segmented_control(
            "Theme",
            options=["Auto", "Light", "Dark"],
            default="Auto",
            required=True,
            key="ui_theme_mode",
        )

    apply_theme_override_if_selected()

    user = get_current_authenticated_user()
    if user is None:
        _render_login_gate(use_api=use_api, api_url=api_url)
        return

    fallback_notice = None
    is_live_target = True
    if not use_api:
        services, fallback_notice, is_live_target = init_backend_services(
            backend, resolve_secret_db_url(backend)
        )
        if services is None:
            st.error(f"Database initialization failed: {fallback_notice}", title="Database unavailable")
            return

    with st.sidebar:
        st.markdown(f"**{user.display_name}** · `{user.role}`")
        mode_label = (
            "Gateway"
            if use_api
            else f"Embedded ({backend})"
            if is_live_target
            else f"Preview ({backend})"
        )
        st.caption(f"{user.username} · {user.department} · {mode_label}")
        if st.button("Sign out", icon=":material/logout:", key="sign_out_btn", width="stretch"):
            if use_api and st.session_state.get("auth_token"):
                try:
                    api_request(api_url, st.session_state["auth_token"], "POST", "/auth/logout")
                except Exception:
                    pass
            else:
                try:
                    from src.api.auth import decode_token_claims

                    stores = get_embedded_stores()
                    _, claims = decode_token_claims(
                        st.session_state["auth_token"],
                        expected_type="access",
                        user_store=stores["user_store"],
                    )
                    stores["user_store"].revoke_token(str(claims.get("jti", "")), user.username, "logout")
                except Exception:
                    pass
            clear_auth_session()
            st.rerun()

    home_page = st.Page(
        str(PAGES_DIR / "home.py"),
        title="Home",
        icon=":material/home:",
        default=True,
        help="Platform overview, key metrics, system pipeline, and workspaces.",
    )
    roadmap_page = st.Page(
        str(PAGES_DIR / "roadmap.py"),
        title="Roadmap",
        icon=":material/route:",
        help="Interactive pipeline tracker and live scenario simulator.",
    )
    about_page = st.Page(
        str(PAGES_DIR / "about.py"),
        title="About",
        icon=":material/info:",
        help="Problem statement BFSI-01, RBAC policy matrix, and measured benchmarks.",
    )
    query_page = st.Page(
        str(PAGES_DIR / "query_console.py"),
        title="Query console",
        icon=":material/terminal:",
        help="Search tables and PII tags, then execute read-only SQL through the masking proxy.",
    )
    ticket_page = st.Page(
        str(PAGES_DIR / "ticket_analytics.py"),
        title="Ticket analytics",
        icon=":material/confirmation_number:",
        help="Predict ticket categories, inspect trends, triage masked tickets, and export reports.",
    )

    nav_pages: Dict[str, st.Page] = {
        "home": home_page,
        "roadmap": roadmap_page,
        "about": about_page,
        "query_console": query_page,
        "ticket_analytics": ticket_page,
    }

    workspace_pages: List[st.Page] = [query_page, ticket_page]

    if user.role in ("Support", "Admin"):
        support_page = st.Page(
            str(PAGES_DIR / "support_pii.py"),
            title="Support & PII",
            icon=":material/support_agent:",
            help="Inspect masked accounts, loans, cards, and ticket sentiment.",
        )
        nav_pages["support_pii"] = support_page
        workspace_pages.append(support_page)

    if user.role in ("Analyst", "Admin"):
        analyst_page = st.Page(
            str(PAGES_DIR / "analyst_privacy.py"),
            title="Analyst & privacy",
            icon=":material/analytics:",
            help="Cohort analytics, contextual NER discovery, k-anonymity, and l-diversity.",
        )
        nav_pages["analyst_privacy"] = analyst_page
        workspace_pages.append(analyst_page)

    nav_sections: Dict[str, List[st.Page]] = {
        "Overview": [home_page, roadmap_page, about_page],
        "Workspace": workspace_pages,
    }

    if user.role in ("Admin", "Analyst"):
        company_page = st.Page(
            str(PAGES_DIR / "company_dbs.py"),
            title="Company DBs",
            icon=":material/database:",
            help="Connect encrypted external company databases and run equivalence jobs.",
        )
        nav_pages["company_dbs"] = company_page
        nav_sections["Integrations"] = [company_page]

    if user.role == "Admin":
        admin_stats_page = st.Page(
            str(PAGES_DIR / "admin_stats.py"),
            title="Live statistics",
            icon=":material/monitoring:",
            help="Platform telemetry, SLA compliance, and Who/Why/What/When audit explorer.",
        )
        admin_iam_page = st.Page(
            str(PAGES_DIR / "admin_iam.py"),
            title="Users & RBAC",
            icon=":material/admin_panel_settings:",
            help="Manage employees, reporting hierarchy, token revocation, and RBAC rules.",
        )
        nav_pages["admin_stats"] = admin_stats_page
        nav_pages["admin_iam"] = admin_iam_page
        nav_sections["Governance"] = [admin_stats_page, admin_iam_page]

    st.session_state["nav_pages"] = nav_pages
    page = st.navigation(nav_sections, position="sidebar")

    if fallback_notice:
        st.info(fallback_notice, title=f"Using {backend} dialect preview with SQLite execution")

    st.title(page.title, icon=page.icon)
    page.run()

    render_ai_bot_dock(role=user.role)


if __name__ == "__main__":
    render_dashboard()
