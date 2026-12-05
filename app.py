"""SATAE Streamlit application.

Run locally with:
    streamlit run app.py
"""

from __future__ import annotations

import json

import streamlit as st

from satae import __version__
from satae.config import SETTINGS
from satae.storage import AnalysisStore
from satae.ui import behavior, dashboard, file_analysis, history, method, models
from satae.ui.common import inject_css

PAGES = [
    "Overview",
    "File triage",
    "Behavior check",
    "History",
    "Model performance",
    "Method",
]


def _sidebar_model_versions() -> tuple[str, str]:
    from satae.config import MODEL_DIR

    versions = []
    for name in ("pe_model_meta.json", "mouse_model_meta.json"):
        path = MODEL_DIR / name
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            versions.append(str(payload.get("version", "unknown")))
        except (OSError, ValueError):
            versions.append("not built")
    return versions[0], versions[1]


def main() -> None:
    st.set_page_config(
        page_title="SATAE · threat triage",
        page_icon="S",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    inject_css()

    if "nav" not in st.session_state:
        st.session_state["nav"] = "Overview"

    try:
        store = AnalysisStore()
    except Exception as exc:  # noqa: BLE001 - show a usable message instead of a traceback
        st.error(f"Could not open the local analysis database: {type(exc).__name__}: {exc}")
        st.stop()

    with st.sidebar:
        st.markdown("## SATAE")
        st.caption("Static and behavioral threat triage")
        st.markdown("")
        page = st.radio(
            "Navigate",
            options=PAGES,
            key="nav",
            label_visibility="collapsed",
        )
        st.markdown("---")
        st.markdown("**Runtime**")
        st.caption(
            ("VirusTotal: configured" if SETTINGS.virustotal_configured else "VirusTotal: offline")
            + "  \n"
            + ("AI narrative: configured" if SETTINGS.ai_configured else "AI narrative: offline")
        )
        pe_version, mouse_version = _sidebar_model_versions()
        st.caption(f"PE model: {pe_version}  \nBehavior model: {mouse_version}")
        st.markdown("---")
        st.caption(f"Files are never executed. Reports are stored locally. Version {__version__}.")

    if page == "Overview":
        dashboard.render(store)
    elif page == "File triage":
        file_analysis.render(store)
    elif page == "Behavior check":
        behavior.render(store)
    elif page == "History":
        history.render(store)
    elif page == "Model performance":
        models.render(store)
    elif page == "Method":
        method.render(store)


if __name__ == "__main__":
    main()
