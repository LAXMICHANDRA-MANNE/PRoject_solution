"""
Multipage Streamlit entry controller for BFSI-01 Smart Data Masking Platform.

Enforces strict JWT + PBKDF2 authentication everywhere (zero unauthenticated query fallback),
provides Light/Dark theme support, Overview/About/Moving-Light Roadmap/Ticket Analytics pages,
role-scoped navigation, and mounts the right-bottom guardrailed AI Bot dock.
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
from ui.components.roadmap import (
    SQL_PIPELINE_STAGES,
    render_hero_banner,
    render_moving_light_roadmap,
)
from ui.components.theme_ui import apply_theme_override_if_selected, resolve_active_theme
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
    render_hero_banner(
        eyebrow="Saffron Bank · BFSI-01 Platform",
        headline="Smart Data Masking & Support Ticket Intelligence",
        subheadline=(
            "Role-based dynamic SQL masking, automated PII discovery (F1 1.00), "
            "inference-attack blocking, and ML ticket triage under 50 ms."
        ),
        badges=[
            "Zero Source DB Mutation",
            "SQLite · PostgreSQL · MySQL",
            "PBKDF2 + HS256 JWT",
            "Light & Dark Mode",
        ],
    )

    col_form, col_info = st.columns([1.2, 1], vertical_alignment="top")
    with col_form:
        with st.container(border=True, height="stretch"):
            st.subheader("Employee sign in", icon=":material/shield_lock:")
            st.caption(
                "Sign in with credentials provisioned by your Security Admin. "
                "Every SQL query, ticket prediction, and AI prompt is bound to your JWT role."
            )
            with st.form("site_login_form"):
                username = st.text_input("Username", placeholder="e.g. admin_anita", key="login_username")
                password = st.text_input("Password", type="password", key="login_password")
                purpose = st.text_input(
                    "Session purpose (Why)",
                    placeholder="e.g. Daily KYC audit / Portfolio risk review",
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
            st.caption(f"Auth provider: **{mode_txt}** · PBKDF2-HMAC-SHA256 + HS256 JWT")

    with col_info:
        with st.container(border=True, height="stretch"):
            st.subheader("What this platform resolves", icon=":material/verified_user:")
            st.markdown(":red-badge[P1] **Role-based column isolation** across Admin, Support, and Analyst")
            st.markdown(":orange-badge[P2] **Hidden & free-text PII** (`col_7`, `pita_nm`, `ticket_text`, `kyc_meta`)")
            st.markdown(":blue-badge[P3] **Multi-DB parity** across SQLite, PostgreSQL, and MySQL via AST rewriting")
            st.markdown(":green-badge[ML] **Support ticket classifier** across 17 BFSI categories with PII scrubbing")
            st.space("stretch")
            st.caption(
                "Use the sidebar Appearance control for Light / Dark mode, or open Settings -> Theme."
            )

    st.subheader("Application pipeline roadmap", icon=":material/route:")
    render_moving_light_roadmap(
        stages=SQL_PIPELINE_STAGES,
        key_prefix="login_roadmap",
        compact=True,
    )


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
            "Target database backend",
            options=["sqlite", "postgres", "mysql"],
            default="sqlite",
            required=True,
            key="backend_selector",
        )
        st.session_state["selected_backend"] = backend

        st.segmented_control(
            "Appearance mode",
            options=["Auto (Settings)", "Light", "Dark"],
            default="Auto (Settings)",
            required=True,
            key="ui_theme_mode",
            help="Follows Streamlit Settings -> Appearance in Auto mode, or switches Light/Dark directly.",
        )

    active_theme = apply_theme_override_if_selected()

    user = get_current_authenticated_user()
    if user is None:
        with st.sidebar:
            theme_icon = ":material/dark_mode:" if active_theme == "dark" else ":material/light_mode:"
            st.caption(f"{theme_icon} Active theme: **{active_theme.title()}**")
        _render_login_gate(use_api=use_api, api_url=api_url)
        return

    # Initialize backend preview notice if in embedded mode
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
        st.success(f"**{user.display_name}** · {user.role}")
        st.caption(
            f"User: `{user.username}` | Dept: {user.department} | "
            f"Manager: `{user.manager_username or 'ROOT'}` | Clearance: L{user.clearance_level}"
        )
        mode_label = (
            "FastAPI + JWT Gateway"
            if use_api
            else f"Embedded JWT ({backend} live)"
            if is_live_target
            else f"Embedded JWT ({backend} dialect preview + SQLite)"
        )
        theme_icon = ":material/dark_mode:" if active_theme == "dark" else ":material/light_mode:"
        st.caption(f"Runtime: **{mode_label}** · {theme_icon} {active_theme.title()}")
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

    # Build role-scoped multipage navigation
    home_page = st.Page(
        str(PAGES_DIR / "home.py"),
        title="Home",
        icon=":material/home:",
        default=True,
        help="Executive overview with live KPIs, moving-light pipeline roadmap, and quick workspace links.",
    )
    roadmap_page = st.Page(
        str(PAGES_DIR / "roadmap.py"),
        title="Live roadmap & flow",
        icon=":material/route:",
        help="Interactive moving-light application roadmap and live problem-resolution simulator.",
    )
    about_page = st.Page(
        str(PAGES_DIR / "about.py"),
        title="About & architecture",
        icon=":material/info:",
        help="Problem statement BFSI-01, RBAC masking policy matrix, and measured benchmark snapshot.",
    )
    query_page = st.Page(
        str(PAGES_DIR / "query_console.py"),
        title="Query console & search",
        icon=":material/terminal:",
        help="Search tables and PII tags, then execute read-only SQL through the <50ms masking proxy.",
    )
    ticket_page = st.Page(
        str(PAGES_DIR / "ticket_analytics.py"),
        title="Ticket analytics & ML",
        icon=":material/confirmation_number:",
        help="Predict ticket categories with PII scrubbing, explore trends, and download reports.",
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
            title="Support & PII detections",
            icon=":material/support_agent:",
            help="Inspect masked accounts, loans, cards, and PII-scrubbed NLP ticket sentiment.",
        )
        nav_pages["support_pii"] = support_page
        workspace_pages.append(support_page)

    if user.role in ("Analyst", "Admin"):
        analyst_page = st.Page(
            str(PAGES_DIR / "analyst_privacy.py"),
            title="Analyst insights & privacy lab",
            icon=":material/analytics:",
            help="Cohort analytics, contextual NER discovery, k-anonymity, and l-diversity risk lab.",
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
            title="Company DBs & equivalence jobs",
            icon=":material/database:",
            help="Connect encrypted external company databases and run equivalence partitioning jobs.",
        )
        nav_pages["company_dbs"] = company_page
        nav_sections["Integrations & Jobs"] = [company_page]

    if user.role == "Admin":
        admin_stats_page = st.Page(
            str(PAGES_DIR / "admin_stats.py"),
            title="Live statistics & Who/Why/What/When",
            icon=":material/monitoring:",
            help="Full-page live platform statistics, SLA telemetry, and hierarchical audit explorer.",
        )
        admin_iam_page = st.Page(
            str(PAGES_DIR / "admin_iam.py"),
            title="Users, hierarchy & RBAC rules",
            icon=":material/admin_panel_settings:",
            help="Create employees, manage reporting hierarchy, revoke access, and edit RBAC rules.",
        )
        nav_pages["admin_stats"] = admin_stats_page
        nav_pages["admin_iam"] = admin_iam_page
        nav_sections["Admin Governance"] = [admin_stats_page, admin_iam_page]

    st.session_state["nav_pages"] = nav_pages
    page = st.navigation(nav_sections, position="sidebar")

    if fallback_notice:
        st.info(fallback_notice, title=f"Using {backend} dialect preview with SQLite execution")

    st.title(page.title, icon=page.icon)
    page.run()

    # Right-bottom floating AI Summarizer & Automator dock
    render_ai_bot_dock(role=user.role)


if __name__ == "__main__":
    render_dashboard()
