"""Saved analysis history."""

from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from satae.storage import AnalysisStore
from satae.ui.common import empty_state, page_header, render_result


def render(store: AnalysisStore) -> None:
    page_header(
        "History",
        "Every analysis is stored locally in SQLite. Nothing is uploaded to a third party unless "
        "you explicitly enable VirusTotal or the optional AI narrative.",
    )

    stats = store.stats()
    if stats["total"] == 0:
        empty_state(
            "No saved analyses",
            "Run a file triage or a behavior check first. Results will appear here with filters, "
            "reports, and deletion controls.",
        )
        return

    columns = st.columns(4)
    for column, (label, value) in zip(
        columns,
        [
            ("Saved", str(stats["total"])),
            ("Files", str(stats["files"])),
            ("Behavior", str(stats["behaviors"])),
            ("High / critical", str(stats["high"] + stats["critical"])),
        ],
        strict=False,
    ):
        with column:
            st.metric(label, value)

    with st.expander("Filters", expanded=True):
        left, middle, right = st.columns(3)
        with left:
            kind = st.selectbox("Type", ["all", "file", "behavior"], key="history-kind")
        with middle:
            verdict = st.selectbox(
                "Verdict",
                [
                    "all",
                    "Malicious",
                    "Suspicious",
                    "Likely benign",
                    "Benign",
                    "Bot-like",
                    "Human-like",
                    "Unknown",
                ],
                key="history-verdict",
            )
        with right:
            severity = st.selectbox(
                "Severity",
                ["all", "critical", "high", "medium", "low", "info"],
                key="history-severity",
            )
        search = st.text_input("Search title or payload", key="history-search")

    results = store.list(
        limit=200, kind=kind, verdict=verdict, severity=severity, search=search or None
    )
    if not results:
        st.info("No analyses match these filters.")
        return

    frame = pd.DataFrame(
        [
            {
                "Created": result.created_at[:19].replace("T", " "),
                "Type": result.kind,
                "Title": result.title,
                "Verdict": result.verdict,
                "Severity": result.severity.value.title(),
                "Risk": round(result.risk_score, 1),
                "Confidence": result.decision_confidence,
                "Flags": ", ".join(result.critical_flags),
            }
            for result in results
        ]
    )
    st.dataframe(frame, use_container_width=True, hide_index=True)

    options = {
        f"{result.created_at[:19].replace('T', ' ')} · {result.title[:42]} · {result.verdict}": result
        for result in results
    }
    choice = st.selectbox("Open an analysis", options=list(options), key="history-selection")
    selected = options.get(choice)
    if selected is None:
        return

    buttons = st.columns([1, 1, 5])
    with buttons[0]:
        if st.button("Delete", type="secondary"):
            store.delete(selected.id)
            st.rerun()
    with buttons[1]:
        st.download_button(
            "Export JSON",
            json.dumps(selected.to_dict(), indent=2),
            file_name=f"satae_{selected.id[:12]}.json",
            mime="application/json",
            key=f"history-json-{selected.id}",
        )

    st.divider()
    render_result(selected, key_prefix=f"history-{selected.id[:10]}")
