"""
Multipage Streamlit entry controller for BFSI-01 Smart Data Masking Platform.

Enforces strict JWT + PBKDF2 authentication everywhere (zero unauthenticated demo fallback),
scopes navigation by RBAC role, and mounts the right-bottom guardrailed AI Bot dock.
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
    st.title("Saffron Bank · BFSI-01 Secure Data Masking Gateway", icon=":material/shield_lock:")
    st.caption(
        "Sub-50ms AST SQL Masking Proxy · Hierarchical JWT Authentication · "
        "Zero unauthenticated access"
    )

    col_left, col_center, col_right = st.columns([1, 1.4, 1])
    with col_center:
        with st.container(border=True):
            st.subheader("Employee sign in")
            st.caption(
                "Sign in with credentials provisioned by your Security Admin. "
                "Every SQL query and AI prompt is bound to your JWT role."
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

    user = get_current_authenticated_user()
    if user is None:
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
        st.caption(f"Runtime: **{mode_label}**")
        if st.button("Sign out", icon=":material/logout:", key="sign_out_btn", width="stretch"):
            if use_api and st.session_state.get("auth_token"):
                try:
                    api_request(api_url, st.session_state["auth_token"], "POST", "/auth/logout")
                except Exception:
                    pass
            else:
                # Revoke local JWT jti if present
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
    workspace_pages: List[st.Page] = [
        st.Page(
            str(PAGES_DIR / "query_console.py"),
            title="Query console & search",
            icon=":material/terminal:",
            help="Search tables and PII tags, then execute read-only SQL through the <50ms masking proxy.",
        )
    ]

    if user.role in ("Support", "Admin"):
        workspace_pages.append(
            st.Page(
                str(PAGES_DIR / "support_pii.py"),
                title="Support & PII detections",
                icon=":material/support_agent:",
                help="Inspect masked accounts, loans, cards, and PII-scrubbed NLP ticket sentiment.",
            )
        )

    if user.role in ("Analyst", "Admin"):
        workspace_pages.append(
            st.Page(
                str(PAGES_DIR / "analyst_privacy.py"),
                title="Analyst insights & privacy lab",
                icon=":material/analytics:",
                help="Cohort analytics, contextual NER discovery, k-anonymity, and l-diversity risk lab.",
            )
        )

    nav_sections: Dict[str, List[st.Page]] = {"Workspace": workspace_pages}

    if user.role in ("Admin", "Analyst"):
        nav_sections["Integrations & Jobs"] = [
            st.Page(
                str(PAGES_DIR / "company_dbs.py"),
                title="Company DBs & equivalence jobs",
                icon=":material/database:",
                help="Connect encrypted external company databases and run equivalence partitioning jobs.",
            )
        ]

    if user.role == "Admin":
        nav_sections["Admin Governance"] = [
            st.Page(
                str(PAGES_DIR / "admin_stats.py"),
                title="Live statistics & Who/Why/What/When",
                icon=":material/monitoring:",
                help="Full-page live platform statistics, SLA telemetry, and hierarchical audit explorer.",
            ),
            st.Page(
                str(PAGES_DIR / "admin_iam.py"),
                title="Users, hierarchy & RBAC rules",
                icon=":material/admin_panel_settings:",
                help="Create employees, manage reporting hierarchy, revoke access, and edit RBAC rules.",
            ),
        ]

    page = st.navigation(nav_sections, position="sidebar")

    if fallback_notice:
        st.info(fallback_notice, title=f"Using {backend} dialect preview with SQLite execution")

    st.title(page.title, icon=page.icon)
    page.run()

    # Right-bottom floating AI Summarizer & Automator dock
    render_ai_bot_dock(role=user.role)


if __name__ == "__main__":
    render_dashboard()
