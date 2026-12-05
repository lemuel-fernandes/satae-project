"""Shared presentation helpers for the Streamlit application."""

from __future__ import annotations

import html
import json
from typing import Any

import pandas as pd
import streamlit as st

from satae.analysis import narrative
from satae.domain import AnalysisResult, Severity
from satae.reporting.render import render_html, render_markdown, render_pdf, report_filename
from satae.scoring import risk_level

SEVERITY_LABELS = {
    Severity.CRITICAL: "Critical",
    Severity.HIGH: "High",
    Severity.MEDIUM: "Medium",
    Severity.LOW: "Low",
    Severity.INFO: "Info",
}

VERDICT_CLASS = {
    "Malicious": "verdict-bad",
    "Suspicious": "verdict-warn",
    "Likely benign": "verdict-ok",
    "Benign": "verdict-ok",
    "Bot-like": "verdict-warn",
    "Human-like": "verdict-ok",
    "Unknown": "verdict-neutral",
}

APP_CSS = """
<style>
  :root {
    --ink: #16202a;
    --muted: #5b6b7a;
    --line: #dde3e9;
    --surface: #ffffff;
    --canvas: #f5f7f9;
    --accent: #1f4e79;
    --critical: #8b1a1a;
    --high: #9c3d00;
    --medium: #7a5b00;
    --low: #2f5d3a;
  }
  .block-container {padding-top: 2.2rem; padding-bottom: 3rem; max-width: 1180px;}
  #MainMenu, footer {visibility: hidden;}
  h1, h2, h3 {color: var(--ink); letter-spacing: -0.01em;}
  h1 {font-size: 1.9rem; margin-bottom: .2rem;}
  h2 {font-size: 1.3rem; margin-top: 1.4rem;}
  h3 {font-size: 1.05rem;}
  p, li {color: var(--ink);}
  .satae-lede {color: var(--muted); font-size: 1rem; margin-top: -.2rem; margin-bottom: 1rem;}
  .satae-card {
    border: 1px solid var(--line); border-radius: 8px; background: var(--surface);
    padding: 16px 18px; margin-bottom: 12px;
  }
  .satae-banner {
    border: 1px solid var(--line); border-left: 6px solid var(--accent);
    border-radius: 8px; background: var(--surface); padding: 18px 20px; margin: 8px 0 16px;
  }
  .satae-banner h2 {margin: 0 0 4px; font-size: 1.45rem;}
  .satae-banner p {margin: 0; color: var(--muted);}
  .verdict-bad {border-left-color: var(--critical);}
  .verdict-warn {border-left-color: var(--high);}
  .verdict-ok {border-left-color: var(--low);}
  .verdict-neutral {border-left-color: var(--muted);}
  .satae-badge {
    display: inline-block; border-radius: 4px; padding: 2px 7px;
    font-size: .72rem; font-weight: 700; letter-spacing: .04em; text-transform: uppercase;
  }
  .badge-critical {background: #fbe9e7; color: var(--critical);}
  .badge-high {background: #fff0e0; color: var(--high);}
  .badge-medium {background: #fff8db; color: var(--medium);}
  .badge-low {background: #eaf5ec; color: var(--low);}
  .badge-info {background: #edf2f7; color: #334e68;}
  .satae-metric {
    border: 1px solid var(--line); border-radius: 8px; background: var(--surface);
    padding: 12px 14px; min-height: 82px;
  }
  .satae-metric .label {color: var(--muted); font-size: .72rem; text-transform: uppercase; letter-spacing: .06em;}
  .satae-metric .value {color: var(--ink); font-size: 1.35rem; font-weight: 700; margin-top: 2px;}
  .satae-metric .note {color: var(--muted); font-size: .75rem;}
  .satae-flag {
    border: 1px solid #e8c4c4; border-left: 4px solid var(--critical);
    background: #fdf4f3; border-radius: 6px; padding: 10px 14px; margin-bottom: 6px;
  }
  .satae-flag strong {color: var(--critical);}
  .satae-muted {color: var(--muted); font-size: .85rem;}
  .satae-code {font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: .8rem;}
  div[data-testid="stSidebar"] {background: #fbfcfd; border-right: 1px solid var(--line);}
  div[data-testid="stSidebar"] .block-container {padding-top: 1.4rem;}
  .stButton > button, .stDownloadButton > button {border-radius: 6px;}
  .stTabs [data-baseweb="tab-list"] {gap: 6px;}
  .stTabs [data-baseweb="tab"] {padding: 6px 14px;}
  @media (max-width: 700px) {.block-container {padding-left: 1rem; padding-right: 1rem;}}
</style>
"""


def inject_css() -> None:
    st.markdown(APP_CSS, unsafe_allow_html=True)


def page_header(title: str, lede: str) -> None:
    st.markdown(f"# {html.escape(title)}", unsafe_allow_html=True)
    st.markdown(f'<p class="satae-lede">{html.escape(lede)}</p>', unsafe_allow_html=True)


def badge(severity: Severity | str) -> str:
    value = severity.value if isinstance(severity, Severity) else str(severity).lower()
    label = value.title()
    return f'<span class="satae-badge badge-{html.escape(value)}">{html.escape(label)}</span>'


def metric_cards(result: AnalysisResult) -> None:
    model_text = (
        f"{result.model_probability * 100:.1f}%" if result.model_probability is not None else "n/a"
    )
    model_note = (
        "gradient-boosted model" if result.model_probability is not None else "not applicable"
    )
    columns = st.columns(5)
    cards = [
        ("Risk score", f"{result.risk_score:.0f} / 100", risk_level(result.risk_score)),
        ("Verdict", result.verdict, f"{result.severity.value.title()} severity"),
        ("Model probability", model_text, model_note),
        ("Rule signal", f"{result.rule_score:.0f} / 100", "weighted findings"),
        (
            "Evidence coverage",
            f"{result.evidence_coverage * 100:.0f}%",
            f"{result.decision_confidence} decision confidence",
        ),
    ]
    for column, (label, value, note) in zip(columns, cards, strict=False):
        with column:
            st.markdown(
                '<div class="satae-metric">'
                f'<div class="label">{html.escape(label)}</div>'
                f'<div class="value">{html.escape(value)}</div>'
                f'<div class="note">{html.escape(note)}</div>'
                "</div>",
                unsafe_allow_html=True,
            )


def verdict_banner(result: AnalysisResult) -> None:
    css = VERDICT_CLASS.get(result.verdict, "verdict-neutral")
    confidence = html.escape(result.decision_confidence)
    reason = html.escape(result.confidence_reason)
    st.markdown(
        f'<div class="satae-banner {css}">'
        f"<h2>{html.escape(result.verdict)} <span class='satae-badge badge-{result.severity.value}'>{result.severity.value.title()}</span></h2>"
        f"<p><strong>Risk {result.risk_score:.1f}/100</strong> &middot; "
        f"{confidence} confidence &middot; {reason}</p>"
        "</div>",
        unsafe_allow_html=True,
    )
    if result.critical_flags:
        for flag in result.critical_flags:
            st.markdown(
                f'<div class="satae-flag"><strong>Critical flag:</strong> {html.escape(flag)}</div>',
                unsafe_allow_html=True,
            )


def findings_table(result: AnalysisResult) -> None:
    rows = []
    for finding in result.findings:
        rows.append(
            {
                "Severity": finding.severity.value.title(),
                "Finding": finding.title,
                "Category": finding.category,
                "Evidence": finding.evidence,
                "MITRE": ", ".join(finding.mitre) if finding.mitre else "",
                "Weight": finding.weight,
            }
        )
    if not rows:
        st.info("No rule-based findings were triggered.")
        return
    frame = pd.DataFrame(rows)
    st.dataframe(
        frame,
        use_container_width=True,
        hide_index=True,
        column_config={
            "Severity": st.column_config.TextColumn(width="small"),
            "Finding": st.column_config.TextColumn(width="medium"),
            "Evidence": st.column_config.TextColumn(width="large"),
            "MITRE": st.column_config.TextColumn(width="small"),
            "Weight": st.column_config.NumberColumn(width="small"),
        },
    )


def recommendations(result: AnalysisResult) -> None:
    if not result.recommendations:
        st.write("No specific actions were generated.")
        return
    for index, item in enumerate(result.recommendations, 1):
        with st.expander(f"{index}. {item.title}  -  {item.priority}", expanded=index <= 2):
            for step_index, step in enumerate(item.steps, 1):
                st.markdown(f"{step_index}. {step}")


def technical_details(result: AnalysisResult) -> None:
    pe = result.details.get("pe")
    file_info = result.details.get("file") or {}
    behavior = result.details.get("behavior") or {}
    tabs = st.tabs(
        ["File", "PE structure" if pe else "Features", "Embedded indicators", "Raw JSON"]
    )

    with tabs[0]:
        if file_info:
            rows = [
                ("File name", file_info.get("name", result.title)),
                ("Size", f"{file_info.get('size', 0):,} bytes"),
                ("Detected type", file_info.get("detected_type", "")),
                ("Extension", file_info.get("extension", "")),
                ("SHA-256", file_info.get("sha256", "")),
                ("SHA-1", file_info.get("sha1", "")),
                ("MD5", file_info.get("md5", "")),
            ]
        else:
            rows = [("Session", behavior.get("source", result.title))]
        st.table(pd.DataFrame(rows, columns=["Property", "Value"]))

    with tabs[1]:
        if pe:
            sections = pe.get("sections") or []
            if sections:
                frame = pd.DataFrame(
                    [
                        {
                            "Section": section.get("name", ""),
                            "Entropy": round(float(section.get("entropy", 0)), 2),
                            "Virtual size": section.get("virtual_size", 0),
                            "Raw size": section.get("raw_size", 0),
                            "Flags": "".join(
                                letter
                                for letter, active in (
                                    ("R", section.get("readable")),
                                    ("W", section.get("writable")),
                                    ("X", section.get("executable")),
                                )
                                if active
                            ),
                        }
                        for section in sections
                    ]
                )
                st.dataframe(frame, use_container_width=True, hide_index=True)
            st.json(
                {
                    "machine": pe.get("machine"),
                    "file_type": pe.get("file_type"),
                    "subsystem": pe.get("subsystem"),
                    "timestamp": pe.get("timestamp"),
                    "entry_point": pe.get("entry_point"),
                    "packer": pe.get("packer_name"),
                    "imphash": pe.get("imphash"),
                    "overlay_size": pe.get("overlay_size"),
                    "file_entropy": pe.get("file_entropy"),
                    "signature_subject": pe.get("signature_subject"),
                    "signature_issuer": pe.get("signature_issuer"),
                }
            )
        else:
            frame = pd.DataFrame(sorted(result.features.items()), columns=["Feature", "Value"])
            st.dataframe(frame, use_container_width=True, hide_index=True)

    with tabs[2]:
        strings = (pe or {}).get("strings") or {}
        found = False
        for label, key in (
            ("URLs", "urls"),
            ("IP addresses", "ips"),
            ("Domains", "domains"),
            ("Registry keys", "registry_keys"),
            ("Commands", "commands"),
            ("Base64-like blobs", "base64_blobs"),
        ):
            values = strings.get(key) or []
            if values:
                found = True
                st.markdown(f"**{label}**")
                if isinstance(values, int):
                    st.write(values)
                else:
                    st.code("\n".join(str(value) for value in values[:25]), language=None)
        if not found:
            st.caption("No network, registry, or command indicators were extracted.")

    with tabs[3]:
        st.json(result.to_dict(), expanded=False)


def report_downloads(result: AnalysisResult, key_prefix: str) -> None:
    markdown_text = render_markdown(result)
    html_text = render_html(result)
    try:
        pdf_bytes = render_pdf(result)
    except Exception as exc:  # pragma: no cover - reportlab runtime failure
        pdf_bytes = b""
        st.caption(f"PDF rendering is unavailable: {type(exc).__name__}")

    columns = st.columns(3)
    with columns[0]:
        st.download_button(
            "Download Markdown",
            markdown_text,
            file_name=report_filename(result, "md"),
            mime="text/markdown",
            use_container_width=True,
            key=f"{key_prefix}-md-{result.id}",
        )
    with columns[1]:
        st.download_button(
            "Download HTML",
            html_text,
            file_name=report_filename(result, "html"),
            mime="text/html",
            use_container_width=True,
            key=f"{key_prefix}-html-{result.id}",
        )
    with columns[2]:
        if pdf_bytes:
            st.download_button(
                "Download PDF",
                pdf_bytes,
                file_name=report_filename(result, "pdf"),
                mime="application/pdf",
                use_container_width=True,
                key=f"{key_prefix}-pdf-{result.id}",
            )


def render_result(result: AnalysisResult, key_prefix: str) -> None:
    verdict_banner(result)
    metric_cards(result)

    summary, conclusion = narrative(result)["summary"], narrative(result)["conclusion"]
    st.markdown("### What this means")
    st.write(summary)
    st.write(conclusion)

    if result.analyst_note:
        note = result.analyst_note
        st.markdown("### AI-assisted narrative")
        st.info(note.summary)
        if note.key_risks:
            st.markdown("**Key risks**")
            for item in note.key_risks:
                st.markdown(f"- {item}")
        if note.next_steps:
            st.markdown("**Suggested focus**")
            for item in note.next_steps:
                st.markdown(f"- {item}")
        if note.caveats:
            st.caption(note.caveats)
        st.caption(
            f"Generated by {note.provider} ({note.model}). Deterministic sections remain authoritative."
        )

    st.markdown("### What we found")
    findings_table(result)

    st.markdown("### What to do next")
    recommendations(result)

    with st.expander("Technical details", expanded=False):
        technical_details(result)

    with st.expander("Limitations and method", expanded=False):
        for item in result.limitations:
            st.markdown(f"- {item}")
        st.caption(
            "Risk blends weighted static rules, the model probability, and optional reputation. "
            "Decision confidence describes evidence coverage and model/rule agreement, not the "
            "probability that the verdict is correct."
        )

    st.markdown("### Reports")
    report_downloads(result, key_prefix)


def empty_state(title: str, body: str) -> None:
    st.markdown(
        '<div class="satae-card">'
        f"<h3>{html.escape(title)}</h3><p class='satae-muted'>{html.escape(body)}</p>"
        "</div>",
        unsafe_allow_html=True,
    )


def pretty_json(data: Any) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False)
