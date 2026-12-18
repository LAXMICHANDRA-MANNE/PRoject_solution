"""Minimalist theme resolution (Light / Dark) matching shadcn-dual tokens."""

from __future__ import annotations

from typing import Literal

import streamlit as st

ThemeMode = Literal["light", "dark"]


def resolve_active_theme() -> ThemeMode:
    """Resolve active UI theme from explicit sidebar override or Streamlit context."""
    override = st.session_state.get("ui_theme_mode", "Auto")
    if override == "Dark":
        return "dark"
    if override == "Light":
        return "light"

    ctx_theme = getattr(getattr(st.context, "theme", None), "type", None)
    if ctx_theme in ("light", "dark"):
        return ctx_theme
    return "light"


def apply_theme_override_if_selected() -> ThemeMode:
    """
    Leave native .streamlit/config.toml theming untouched in Auto mode; when the user
    picks an explicit Light or Dark switch in the sidebar, apply minimalist surface tokens.
    """
    mode = resolve_active_theme()
    override = st.session_state.get("ui_theme_mode", "Auto")
    if override not in ("Light", "Dark"):
        return mode

    if mode == "dark":
        bg = "#09090B"
        sec = "#18181B"
        sidebar_bg = "#09090B"
        text = "#FAFAFA"
        muted = "#A1A1AA"
        border = "#27272A"
        primary = "#3F3F46"
        scheme = "dark"
    else:
        bg = "#FFFFFF"
        sec = "#FAFAFA"
        sidebar_bg = "#FAFAFA"
        text = "#09090B"
        muted = "#71717A"
        border = "#E4E4E7"
        primary = "#18181B"
        scheme = "light"

    st.html(
        f"""
        <style>
        :root {{
            color-scheme: {scheme};
        }}
        .stApp, [data-testid="stAppViewContainer"] {{
            background-color: {bg};
            color: {text};
        }}
        [data-testid="stSidebar"] {{
            background-color: {sidebar_bg};
            color: {text};
            border-right: 1px solid {border};
        }}
        [data-testid="stHeader"] {{
            background-color: {bg};
        }}
        [data-testid="stMetric"], div[data-testid="stVerticalBlockBorderWrapper"] {{
            border-color: {border};
        }}
        [data-testid="stCaptionContainer"] {{
            color: {muted};
        }}
        .stButton > button[kind="primary"] {{
            background-color: {primary};
            border-color: {primary};
            color: #FFFFFF;
        }}
        [data-testid="stCodeBlock"], pre, code {{
            background-color: {sec};
        }}
        </style>
        """
    )
    return mode
