"""Root entrypoint for Streamlit Community Cloud and `streamlit run streamlit_app.py`."""

from __future__ import annotations

import os


def _sync_streamlit_secrets_to_env() -> None:
    try:
        import streamlit as st

        for key, val in st.secrets.items():
            if isinstance(val, (str, int, float, bool)) and key not in os.environ:
                os.environ[key] = str(val)
    except Exception:
        pass


_sync_streamlit_secrets_to_env()

from ui.app import render_dashboard

render_dashboard()
