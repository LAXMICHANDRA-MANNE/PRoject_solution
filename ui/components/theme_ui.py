"""Theme resolution (Light / Dark) and polished UI surface helpers for Streamlit."""

from __future__ import annotations

from typing import Literal

import streamlit as st

ThemeMode = Literal["light", "dark"]


def resolve_active_theme() -> ThemeMode:
    """Resolve active UI theme from explicit sidebar override or Streamlit context."""
    override = st.session_state.get("ui_theme_mode", "Auto (Settings)")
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
    Keep native .streamlit/config.toml theming untouched in Auto mode; when the user
    picks an explicit Light or Dark quick-switch in the sidebar, sync surface tokens.
    """
    mode = resolve_active_theme()
    override = st.session_state.get("ui_theme_mode", "Auto (Settings)")
    if override not in ("Light", "Dark"):
        return mode

    if mode == "dark":
        bg = "#0B0C11"
        sec = "#16171F"
        sidebar_bg = "#0F1016"
        text = "#E9E9F1"
        muted = "#A4A5B8"
        border = "#262833"
        primary = "#5E5CE6"
        scheme = "dark"
    else:
        bg = "#FFFFFF"
        sec = "#F4F4F8"
        sidebar_bg = "#FAFAFC"
        text = "#14151C"
        muted = "#5A5B6B"
        border = "#E4E4EC"
        primary = "#5B5BD6"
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
