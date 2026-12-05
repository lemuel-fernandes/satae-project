"""Method, architecture, and security notes."""

from __future__ import annotations

import streamlit as st

from satae.config import SETTINGS
from satae.ui.common import page_header


def render(store) -> None:  # noqa: ARG001 - page signature is uniform
    page_header(
        "Method",
        "What SATAE measures, how the score is assembled, and where the evidence stops.",
    )

    st.subheader("Problem")
    st.markdown(
        """
A normal user receives a file they did not expect. A security team receives a queue of files
with too little context. Both need a fast, honest answer: *what does this file look like, how
strong is the evidence, and what should I do next?*

SATAE answers that question without running the file. It combines transparent static rules,
a gradient-boosted model trained on the public ClaMP PE-header dataset, and optional VirusTotal
reputation. A separate model checks whether pointer movement looks human or automated.
The output is a triage aid, not a malware conviction.
        """
    )

    st.subheader("Pipeline")
    st.markdown(
        """
```text
upload / path
    │
    ├── SHA-256, SHA-1, MD5, type identification
    ├── PE parser ── sections, imports, entropy, overlay, signature metadata, strings
    ├── document / archive / script rules
    ├── optional VirusTotal hash lookup
    ├── PE model ── 69 ClaMP-compatible header features
    │
    ├── weighted rules ── critical flags, MITRE mapping, plain-language evidence
    ├── risk blend ── rules 55% + model 35% + reputation 10% (renormalised when missing)
    ├── decision confidence ── evidence coverage + model/rule agreement
    └── context-aware recommendations + Markdown / HTML / PDF report
```

The file is opened read-only. It is never executed, imported, or rendered.
        """
    )

    st.subheader("Score decomposition")
    st.markdown(
        """
| Signal | Range | How it is produced |
|---|---|---|
| Rule score | 0-100 | Sum of finding weights, capped at 100. Each finding states its evidence. |
| Model probability | 0-1 | XGBoost probability from header or behavior features; threshold selected on validation data. |
| Model signal | 0-100 | Probability mapped around its own threshold, so 0.24 and 0.80 can both mean "at the decision boundary". |
| Intel score | 0-100 | VirusTotal detections divided by engines that returned a verdict. |
| Risk score | 0-100 | Weighted blend of rules, model signal, and optional reputation. Critical findings set a floor. |
| Evidence coverage | 0-100% | Share of applicable checks that returned usable evidence. |
| Decision confidence | Low / Medium / High | Coverage plus model/rule agreement, not certainty of correctness. |

A high-confidence benign result is still benign. A low-confidence malicious result still needs
review. Confidence and risk answer different questions.
        """
    )

    st.subheader("Critical flags")
    st.markdown(
        """
Critical flags are reserved for combinations that are difficult to explain innocently:
a process-injection API chain, credential or browser-secret access, ransomware-style encryption
plus file traversal, keylogging hooks, security-control tampering, or a document that launches
an external program. A single critical flag raises severity, but the report still shows the
underlying evidence and the possibility of a false positive.
        """
    )

    st.subheader("Evaluation honesty")
    st.markdown(
        """
Both public datasets are small and highly separable. The random-split ROC-AUC is around 0.999,
which is a property of the benchmark, not a promise. The project therefore also reports:

- grouped packer-family cross-validation for the PE model,
- calibration and Brier score,
- a geometry-only ablation for the behavior model,
- threshold selection on validation data, and
- explicit limitations in every report.

See **Model performance** for the tables and plots.
        """
    )

    st.subheader("Privacy and deployment")
    st.markdown(
        f"""
- Analyses and reports are stored in a local SQLite database (`{SETTINGS.database_path}`).
- VirusTotal is queried only for the SHA-256 hash and only when enabled.
- The optional AI narrative receives structured findings, never the file bytes.
- Both integrations are disabled automatically when their API keys are absent.
- The FastAPI service can require an API key via `SATAE_API_KEY`.
- The Streamlit app is intended for a trusted local or internal network. Put authentication and
  TLS in front of it before exposing it publicly.
        """
    )

    st.subheader("Threat model and non-goals")
    st.markdown(
        """
SATAE does not detect every malicious file, does not replace an endpoint protection platform,
does not perform dynamic analysis, and does not attribute activity to a person or group.
It is designed to make the first ten minutes of triage faster and more legible. If a device may
already be infected, isolate it and contact a qualified professional.
        """
    )

    st.subheader("Repository map")
    st.code(
        """satae/
  analysis.py          orchestration used by the UI, CLI, and API
  scoring.py           risk blend, severity, verdict, confidence
  storage.py           SQLite persistence and statistics
  static/              PE parser, strings, entropy, rules
  behavior/            mouse feature extraction and heuristics
  ml/                  dataset loaders, training, evaluation, registry
  intel/               VirusTotal and optional OpenAI-compatible narrative
  reporting/           actions, deterministic summary, MD/HTML/PDF
  ui/                  Streamlit pages and mouse component
app.py                 Streamlit entry point
api.py                 FastAPI entry point
scripts/               download, train, CLI helpers
tests/                 regression coverage
docs/                  architecture, data card, model card, usage
""",
        language="text",
    )

    st.subheader("Reproduce")
    st.code(
        "python -m pip install -r requirements.txt\n"
        "python scripts/download_data.py\n"
        "python scripts/train_models.py\n"
        "pytest\n"
        "streamlit run app.py",
        language="powershell",
    )
    st.caption(
        "The models and evaluation plots are committed so the app runs immediately after clone. "
        "The download and training steps are for reproducibility, not a first-run requirement."
    )
