"""File triage page."""

from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path

import streamlit as st

from satae.analysis import analyze_file
from satae.config import ALLOWED_FILE_EXTENSIONS, SETTINGS
from satae.domain import AnalysisResult
from satae.storage import AnalysisStore
from satae.ui.common import empty_state, page_header, render_result


def _cache() -> dict[str, AnalysisResult]:
    if "file_analysis_cache" not in st.session_state:
        st.session_state["file_analysis_cache"] = {}
    return st.session_state["file_analysis_cache"]


def _saved_ids() -> set[str]:
    if "saved_analysis_ids" not in st.session_state:
        st.session_state["saved_analysis_ids"] = set()
    return st.session_state["saved_analysis_ids"]


def _safe_suffix(name: str) -> str:
    suffix = Path(name).suffix.lower()
    return suffix if suffix in ALLOWED_FILE_EXTENSIONS else ".bin"


def render(store: AnalysisStore) -> None:
    page_header(
        "File triage",
        "Upload a suspicious file for a static assessment. The file is hashed and inspected; it is never executed.",
    )

    with st.container():
        left, right = st.columns([2, 1])
        with left:
            uploaded = st.file_uploader(
                "Choose a file",
                type=sorted(extension.lstrip(".") for extension in ALLOWED_FILE_EXTENSIONS),
                help=f"Maximum size: {SETTINGS.max_upload_mb} MB. Executables, documents, archives, and scripts are supported.",
            )
        with right:
            context = st.radio(
                "Who is reading the report?",
                options=["home", "it", "analyst"],
                format_func=lambda value: {
                    "home": "Home user",
                    "it": "IT / security team",
                    "analyst": "Malware analyst",
                }[value],
                help="Recommendations change with the audience. The evidence does not.",
            )
            use_intel = st.checkbox(
                "Check VirusTotal reputation",
                value=SETTINGS.virustotal_configured,
                disabled=not SETTINGS.virustotal_configured,
                help=(
                    "Enabled because VIRUSTOTAL_API_KEY is configured."
                    if SETTINGS.virustotal_configured
                    else "Set VIRUSTOTAL_API_KEY in .env to enable hash reputation."
                ),
            )
            use_ai = st.checkbox(
                "Add an AI-written narrative",
                value=False,
                disabled=not SETTINGS.ai_configured,
                help=(
                    "The deterministic report is always produced. The model is only allowed to "
                    "rephrase the structured findings."
                    if SETTINGS.ai_configured
                    else "Set OPENAI_API_KEY in .env to enable the optional narrative."
                ),
            )
        analyze_clicked = st.button(
            "Analyze file",
            type="primary",
            disabled=uploaded is None,
            use_container_width=False,
        )

    if uploaded is None:
        empty_state(
            "Nothing uploaded yet",
            "Choose a file above. Static analysis reads headers, sections, imports, strings, "
            "and document structures. It does not detonate the file.",
        )
        st.caption(
            "The model is trained on the public ClaMP PE-header dataset. It is a supporting signal, "
            "not a malware verdict. See the Model performance page for the evaluation and limitations."
        )
        return

    data = uploaded.getvalue()
    size = len(data)
    if size > SETTINGS.max_upload_bytes:
        st.error(
            f"This file is {size / (1024 * 1024):.1f} MB. The configured limit is "
            f"{SETTINGS.max_upload_mb} MB."
        )
        return

    digest = hashlib.sha256(data).hexdigest()
    suffix = _safe_suffix(uploaded.name)
    cache_key = f"{digest}:{context}:{use_intel}:{use_ai}"
    cache = _cache()

    if analyze_clicked:
        temporary_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as handle:
                handle.write(data)
                temporary_path = handle.name
            with st.spinner("Inspecting the file and scoring the evidence..."):
                result = analyze_file(
                    temporary_path,
                    file_name=uploaded.name,
                    context=context,
                    use_intel=use_intel,
                    use_ai=use_ai,
                )
            cache[cache_key] = result
            if result.id not in _saved_ids():
                store.save(result)
                _saved_ids().add(result.id)
        except Exception as exc:  # noqa: BLE001 - surface a safe message to the user
            st.error(f"Analysis failed: {type(exc).__name__}: {exc}")
            return
        finally:
            if temporary_path:
                try:
                    os.unlink(temporary_path)
                except OSError:
                    pass

    result = cache.get(cache_key)
    if result is None:
        st.info("The file is ready. Press **Analyze file** to run the static inspection.")
        st.caption(f"SHA-256: `{digest}`")
        return

    st.divider()
    render_result(result, key_prefix=f"file-{digest[:10]}")
