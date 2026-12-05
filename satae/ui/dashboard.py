"""Overview dashboard."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from satae.ml.registry import load_metrics
from satae.storage import AnalysisStore
from satae.ui.common import page_header


def _navigate(page: str) -> None:
    st.session_state["nav"] = page
    st.rerun()


def _card(label: str, value: str, note: str) -> str:
    return (
        '<div class="satae-metric">'
        f'<div class="label">{label}</div><div class="value">{value}</div>'
        f'<div class="note">{note}</div></div>'
    )


def render(store: AnalysisStore) -> None:
    page_header(
        "Overview",
        "Static file triage and behavioral bot detection in one local workspace. "
        "Every result is transparent, reproducible, and saved to SQLite.",
    )

    stats = store.stats()
    columns = st.columns(5)
    cards = [
        ("Analyses", str(stats["total"]), "saved locally"),
        ("Critical", str(stats["critical"]), "highest severity"),
        ("High", str(stats["high"]), "needs review"),
        ("Average risk", f"{stats['average_risk']:.0f}", "0 to 100 scale"),
        ("Bot-like", str(stats["bot_like"]), "behavior sessions"),
    ]
    for column, card in zip(columns, cards, strict=False):
        with column:
            st.markdown(_card(*card), unsafe_allow_html=True)

    st.write("")
    left, right = st.columns([1.55, 1])
    with left:
        st.subheader("Recent risk scores")
        if stats["risk_trend"]:
            frame = pd.DataFrame(stats["risk_trend"])
            frame["created_at"] = pd.to_datetime(frame["created_at"], utc=True, errors="coerce")
            st.line_chart(frame.set_index("created_at")["risk_score"], height=260)
        else:
            st.info("No analyses yet. Start with a file or a behavior recording.")

        st.subheader("Most frequent signals")
        if stats["top_rules"]:
            frame = pd.DataFrame(stats["top_rules"]).set_index("rule")
            st.bar_chart(frame["count"], height=260)
        else:
            st.caption("Signal frequency appears after the first saved analysis.")

    with right:
        st.subheader("Start here")
        if st.button("Triage a file", type="primary", use_container_width=True):
            _navigate("File triage")
        if st.button("Run a behavior check", use_container_width=True):
            _navigate("Behavior check")
        if st.button("Review history", use_container_width=True):
            _navigate("History")
        if st.button("Read the method", use_container_width=True):
            _navigate("Method")

        st.subheader("Latest high-risk results")
        if stats["recent_critical"]:
            for item in stats["recent_critical"][:5]:
                st.markdown(
                    f"**{item['title']}**  \n"
                    f"{item['verdict']} · {item['severity'].title()} · risk {item['risk_score']:.0f}  \n"
                    f"<span class='satae-muted'>{item['created_at'][:19].replace('T', ' ')}</span>",
                    unsafe_allow_html=True,
                )
                if item["critical_flags"]:
                    st.caption("Flags: " + ", ".join(item["critical_flags"]))
        else:
            st.caption("No high or critical results stored yet.")

    st.divider()
    st.subheader("Model snapshot")
    try:
        metrics = load_metrics()
    except Exception as exc:  # noqa: BLE001 - artifacts may be missing
        st.warning(
            "Model artifacts are not available. Run `python scripts/train_models.py` to rebuild them."
        )
        st.caption(f"Details: {type(exc).__name__}")
        return

    columns = st.columns(2)
    for column, key, label in zip(
        columns, ("pe", "mouse"), ("PE triage model", "Behavior model"), strict=False
    ):
        payload = metrics[key]
        test = payload["test"]
        with column:
            st.markdown(f"**{label}**")
            st.write(
                f"ROC-AUC **{test['roc_auc']:.3f}** · F1 **{test['f1']:.3f}** · MCC **{test['mcc']:.3f}**"
            )
            st.caption(
                f"{payload['data']['rows']:,} samples · version {payload['version']} · "
                f"threshold {payload['thresholds']['f1_optimal']:.2f}"
            )
    st.caption(
        "Random-split scores are high because both public datasets are highly separable. "
        "The Model performance page shows cross-validation, calibration, and a grouped stress test."
    )
