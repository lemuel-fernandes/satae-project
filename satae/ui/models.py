"""Model evaluation and dataset documentation page."""

from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from satae.config import PLOT_DIR
from satae.ml.registry import load_metrics
from satae.ui.common import page_header


def _percent(value: float) -> str:
    return f"{value * 100:.1f}%"


def _test_table(payload: dict) -> pd.DataFrame:
    test = payload["test"]
    confusion = test["confusion_matrix"]
    rows = [
        ("ROC-AUC", f"{test['roc_auc']:.4f}", "Ranking quality across all thresholds"),
        (
            "Average precision",
            f"{test['average_precision']:.4f}",
            "Area under the precision-recall curve",
        ),
        ("Accuracy", _percent(test["accuracy"]), "Correct decisions at the selected threshold"),
        (
            "Balanced accuracy",
            _percent(test["balanced_accuracy"]),
            "Mean of sensitivity and specificity",
        ),
        ("Precision", _percent(test["precision"]), "Share of flagged items that are positive"),
        ("Recall", _percent(test["recall"]), "Share of positives that were found"),
        ("Specificity", _percent(test["specificity"]), "Share of negatives correctly cleared"),
        ("F1", f"{test['f1']:.4f}", "Harmonic mean of precision and recall"),
        ("MCC", f"{test['mcc']:.4f}", "Single balanced correlation score"),
        ("Brier score", f"{test['brier']:.4f}", "Probability calibration error (lower is better)"),
        ("Log loss", f"{test['log_loss']:.4f}", "Probability quality (lower is better)"),
        (
            "Confusion matrix",
            f"TN {confusion['true_negative']} · FP {confusion['false_positive']} · "
            f"FN {confusion['false_negative']} · TP {confusion['true_positive']}",
            f"n = {test['n']}, positive rate {_percent(test['positive_rate'])}",
        ),
    ]
    return pd.DataFrame(rows, columns=["Metric", "Value", "Meaning"])


def _cv_table(payload: dict) -> pd.DataFrame:
    rows = []
    for metric, values in payload["cross_validation"].items():
        rows.append(
            {
                "Metric": metric.replace("_", " ").title(),
                "Mean": round(float(values["mean"]), 4),
                "Std": round(float(values["std"]), 4),
                "Folds": ", ".join(f"{value:.3f}" for value in values["folds"]),
            }
        )
    return pd.DataFrame(rows)


def _render_model(payload: dict, prefix: str) -> None:
    data = payload["data"]
    columns = st.columns(4)
    cards = [
        ("Samples", f"{data['rows']:,}", "after preprocessing"),
        ("Features", str(data["features"]), "shared with inference"),
        ("Test ROC-AUC", f"{payload['test']['roc_auc']:.3f}", "random split"),
        ("F1 threshold", f"{payload['thresholds']['f1_optimal']:.3f}", "selected on validation"),
    ]
    for column, (label, value, note) in zip(columns, cards, strict=False):
        with column:
            st.markdown(
                '<div class="satae-metric">'
                f'<div class="label">{label}</div><div class="value">{value}</div>'
                f'<div class="note">{note}</div></div>',
                unsafe_allow_html=True,
            )

    st.caption(
        f"Algorithm: {payload['algorithm']} · Target: {payload['target']} · "
        f"Model {payload['version']} · Dataset {payload['dataset_version']}"
    )

    left, right = st.columns([1.4, 1])
    with left:
        st.subheader("Test-set metrics")
        st.dataframe(_test_table(payload), use_container_width=True, hide_index=True)
        st.caption(
            f"Validation metrics were used to select the threshold. "
            f"Test size: {data['split']['test']:,} samples."
        )
    with right:
        st.subheader("Cross-validation")
        st.dataframe(_cv_table(payload), use_container_width=True, hide_index=True)
        if "grouped_stress_test" in payload:
            stress = payload["grouped_stress_test"]
            st.subheader("Grouped stress test")
            st.write(
                f"Split by packer family, {stress['folds_used']} folds: "
                f"ROC-AUC **{stress['roc_auc_mean']:.4f}** "
                f"(min {stress['roc_auc_min']:.4f}), "
                f"AP **{stress['average_precision_mean']:.4f}**, "
                f"F1 **{stress['f1_mean']:.4f}**."
            )
            st.caption(
                "This is the more realistic estimate: the model is evaluated on packer families it "
                "did not see during training. It is still not a production guarantee."
            )
        if "ablation_geometry_only" in payload:
            ablation = payload["ablation_geometry_only"]
            st.subheader("Timing ablation")
            st.write(
                f"Geometry-only features ({ablation['feature_count']}) reach "
                f"F1 {ablation['f1']:.4f} and ROC-AUC {ablation['roc_auc']:.4f}. "
                "Geometry alone is at least as strong as the full feature set, so event timing is "
                "not what makes this benchmark easy. That is a warning about the dataset, not a "
                "reason to trust the score."
            )

    st.subheader("Feature importance")
    importance = pd.DataFrame(payload["feature_importance"][:18]).set_index("feature")
    st.bar_chart(importance["gain"], height=320)
    st.caption(
        "Gain is relative and model-specific. It shows how the model splits, not causal importance."
    )

    plots = [
        ("ROC curve", "roc_curve.png"),
        ("Precision-recall", "precision_recall.png"),
        ("Calibration", "calibration.png"),
        ("Confusion matrix", "confusion_matrix.png"),
    ]
    available = [(label, PLOT_DIR / f"{prefix}_{name}") for label, name in plots]
    available = [(label, path) for label, path in available if path.exists()]
    for row_start in range(0, len(available), 2):
        columns = st.columns(2)
        for column, (label, path) in zip(
            columns, available[row_start : row_start + 2], strict=False
        ):
            with column:
                st.markdown(f"**{label}**")
                st.image(str(path), use_column_width=True)

    st.subheader("Limitations")
    for item in payload.get("limitations", []):
        st.markdown(f"- {item}")

    with st.expander("Raw metrics JSON", expanded=False):
        st.download_button(
            "Download metrics",
            json.dumps(payload, indent=2),
            file_name=f"satae_{prefix}_metrics.json",
            mime="application/json",
            key=f"metrics-{prefix}",
        )
        st.json(payload, expanded=False)


def render(store) -> None:  # noqa: ARG001 - page signature is uniform
    page_header(
        "Model performance",
        "Evaluation evidence for both models, including the checks that make the headline "
        "numbers less impressive but more honest.",
    )

    try:
        metrics = load_metrics()
    except Exception as exc:  # noqa: BLE001 - artifacts may be missing
        st.error(
            "Model artifacts are missing. Run `python scripts/train_models.py` after "
            "`python scripts/download_data.py`."
        )
        st.caption(f"Details: {type(exc).__name__}")
        return

    st.info(
        "Both datasets are small, historical, and highly separable. A near-perfect random-split "
        "score is expected and should not be read as production accuracy. The grouped packer "
        "stress test and the timing ablation are the important sanity checks."
    )

    tabs = st.tabs(["PE triage model", "Behavior model", "Datasets and method"])
    with tabs[0]:
        _render_model(metrics["pe"], "pe")
    with tabs[1]:
        _render_model(metrics["mouse"], "mouse")
    with tabs[2]:
        st.subheader("ClaMP PE dataset")
        st.markdown(
            """
- **Source:** `urwithajit9/ClaMP`, `dataset/ClaMP_Integrated-5184.csv`.
- **Contents:** 5,210 PE samples (2,488 benign, 2,722 malicious), 69 header and derived features.
- **Label:** `class = 1` means malicious.
- **License:** CC BY 4.0 as stated by the source repository.
- **Use here:** header-only triage. The model never sees file bytes, imports, or behavior.
- **Known bias:** historical corpus, near-linear separability, and possible duplicate or family leakage.
  The grouped packer split is included to expose this.
            """
        )
        st.subheader("Human/bot mouse trajectories")
        st.markdown(
            """
- **Source:** `buy22/Human-Bot-Classifier-based-on-mouse-movement`, dataset 1.
- **Contents:** 2,998 usable trajectories (2,598 human, 400 automated), each with `x, y, t`.
- **Label:** `1 = human`, `0 = automated`.
- **Use here:** 34 kinematic and timing features, shared between training and live inference.
- **Known bias:** the automated trajectories were synthesised by the dataset authors. Real bots and
  accessibility tools may look different.
- **Not biometrics:** the output is a session-level automation risk signal, not identity.
            """
        )
        st.subheader("Reproduce the artifacts")
        st.code(
            "python -m pip install -r requirements.txt\n"
            "python scripts/download_data.py\n"
            "python scripts/train_models.py",
            language="powershell",
        )
        st.markdown(
            "The download script records SHA-256 hashes in `data/raw/manifest.json`. "
            "The training script writes models to `artifacts/models`, metrics to "
            "`artifacts/metrics`, and plots to `artifacts/plots`."
        )
