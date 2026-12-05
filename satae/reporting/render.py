"""Markdown, HTML, and PDF report renderers.

All three formats use the same `AnalysisResult`, so the plain-language advice
and technical evidence cannot drift between downloads.
"""

from __future__ import annotations

import html
import io
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

from satae import __version__
from satae.analysis import narrative
from satae.domain import AnalysisResult, Severity
from satae.scoring import risk_level

SEVERITY_ORDER = {
    Severity.CRITICAL: "Critical",
    Severity.HIGH: "High",
    Severity.MEDIUM: "Medium",
    Severity.LOW: "Low",
    Severity.INFO: "Info",
}

SEVERITY_COLORS = {
    "Critical": ("#8b1a1a", "#fbe9e7"),
    "High": ("#9c3d00", "#fff0e0"),
    "Medium": ("#7a5b00", "#fff8db"),
    "Low": ("#2f5d3a", "#eaf5ec"),
    "Info": ("#334e68", "#edf2f7"),
    "Malicious": ("#8b1a1a", "#fbe9e7"),
    "Suspicious": ("#9c3d00", "#fff0e0"),
    "Likely benign": ("#2f5d3a", "#eaf5ec"),
    "Benign": ("#2f5d3a", "#eaf5ec"),
    "Bot-like": ("#7a3e00", "#fff0e0"),
    "Human-like": ("#2f5d3a", "#eaf5ec"),
    "Unknown": ("#334e68", "#edf2f7"),
}


def _safe(value) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def _md_table(headers: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(_safe(cell) for cell in row) + " |")
    return "\n".join(lines)


def _metrics_rows(result: AnalysisResult) -> list[list[str]]:
    file_info = result.details.get("file", {})
    analysis = result.details.get("analysis", {})
    rows = [
        ["Verdict", result.verdict],
        ["Severity", result.severity.value.title()],
        ["Risk score", f"{result.risk_score:.1f} / 100 ({risk_level(result.risk_score)})"],
        ["Decision confidence", f"{result.decision_confidence} - {result.confidence_reason}"],
        ["Evidence coverage", f"{result.evidence_coverage * 100:.0f}%"],
        ["Rule signal", f"{result.rule_score:.1f} / 100"],
    ]
    if result.model_probability is not None:
        rows.append(
            [
                "Model probability",
                f"{result.model_probability * 100:.1f}% (threshold {analysis.get('model_threshold', 0.5):.2f})",
            ]
        )
    else:
        rows.append(["Model probability", "Not applied to this file type"])
    if result.intel and result.intel.status == "ok":
        rows.append(
            [
                "VirusTotal",
                f"{result.intel.detections}/{result.intel.total_engines} engines flagged",
            ]
        )
    else:
        rows.append(["VirusTotal", result.intel.note if result.intel else "Not requested"])
    if file_info:
        rows.extend(
            [
                ["File name", file_info.get("name", result.title)],
                ["File size", f"{file_info.get('size', 0):,} bytes"],
                ["Detected type", file_info.get("detected_type", "unknown")],
                ["SHA-256", file_info.get("sha256", "")],
                ["SHA-1", file_info.get("sha1", "")],
                ["MD5", file_info.get("md5", "")],
            ]
        )
    rows.append(["Analysis time", f"{result.elapsed_ms} ms"])
    return rows


def _finding_rows(result: AnalysisResult) -> list[list[str]]:
    rows = []
    for finding in result.findings:
        if finding.weight <= 0 and finding.severity != Severity.INFO:
            continue
        rows.append(
            [
                finding.severity.value.title(),
                finding.title,
                finding.evidence,
                ", ".join(finding.mitre) if finding.mitre else "-",
            ]
        )
    return rows


def render_markdown(result: AnalysisResult) -> str:
    text = narrative(result)
    lines: list[str] = [
        "# SATAE Static Analysis Report",
        "",
        f"**File / session:** {_safe(result.title)}  ",
        f"**Generated:** {result.created_at}  ",
        f"**Report ID:** `{result.id}`  ",
        f"**Engine version:** {__version__}  ",
        "",
        f"## Verdict: {result.verdict}",
        "",
        f"**Severity:** {result.severity.value.title()} | **Risk score:** {result.risk_score:.1f}/100 "
        f"| **Decision confidence:** {result.decision_confidence}",
        "",
        text["summary"],
        "",
    ]
    if result.critical_flags:
        lines.append("## Critical flags")
        lines.extend(f"- **{_safe(flag)}**" for flag in result.critical_flags)
        lines.append("")

    if result.analyst_note:
        note = result.analyst_note
        lines.extend(
            [
                "## AI-assisted narrative",
                "",
                f"> {_safe(note.summary)}",
                "",
            ]
        )
        if note.key_risks:
            lines.append("**Key risks**")
            lines.extend(f"- {_safe(item)}" for item in note.key_risks)
            lines.append("")
        if note.next_steps:
            lines.append("**Suggested focus**")
            lines.extend(f"- {_safe(item)}" for item in note.next_steps)
            lines.append("")
        if note.caveats:
            lines.append(f"*{_safe(note.caveats)}*")
            lines.append("")
        lines.append(
            f"*Generated by {note.provider} ({note.model}). The deterministic sections are authoritative.*"
        )
        lines.append("")

    lines.extend(
        [
            "## At a glance",
            "",
            _md_table(["Metric", "Value"], _metrics_rows(result)),
            "",
            "## What we found",
            "",
        ]
    )
    finding_rows = _finding_rows(result)
    if finding_rows:
        lines.append(_md_table(["Severity", "Finding", "Evidence", "MITRE"], finding_rows))
    else:
        lines.append("No rule-based findings were triggered.")
    lines.append("")

    if result.kind == "behavior":
        lines.extend(
            [
                "## Behavior details",
                "",
                _md_table(
                    ["Feature", "Value"],
                    [
                        [name, f"{value:.4f}"]
                        for name, value in sorted(result.features.items())[:20]
                    ],
                ),
                "",
            ]
        )

    lines.extend(["## What this means", "", text["conclusion"], "", "## What to do next", ""])
    for index, recommendation in enumerate(result.recommendations, 1):
        lines.append(f"### {index}. {_safe(recommendation.title)} ({recommendation.priority})")
        lines.extend(
            f"{step_index}. {_safe(step)}"
            for step_index, step in enumerate(recommendation.steps, 1)
        )
        lines.append("")

    if result.findings:
        technical = [
            ["Category", finding.category] for finding in result.findings if finding.category
        ]
        if technical:
            lines.extend(
                [
                    "## Signal categories",
                    "",
                    _md_table(["Category", "Count"], _count_rows(technical)),
                    "",
                ]
            )

    details = result.details.get("pe")
    if details:
        lines.extend(
            [
                "## Technical details",
                "",
                _md_table(
                    ["Property", "Value"],
                    [
                        ["Machine", details.get("machine", "")],
                        ["File type", details.get("file_type", "")],
                        ["Subsystem", details.get("subsystem", "")],
                        ["Compile timestamp", details.get("timestamp", "")],
                        ["Entry point", f"0x{details.get('entry_point', 0):X}"],
                        ["Packers", details.get("packer_name", "")],
                        ["Sections", details.get("num_sections", 0)],
                        ["Imports", details.get("num_imports", 0)],
                        ["Signed", "yes" if details.get("has_signature") else "no"],
                        ["Signature subject", details.get("signature_subject", "") or "-"],
                        ["Import hash", details.get("imphash", "") or "-"],
                        ["Overlay", f"{details.get('overlay_size', 0):,} bytes"],
                        ["File entropy", f"{details.get('file_entropy', 0):.2f} bits/byte"],
                    ],
                ),
                "",
            ]
        )
        sections = details.get("sections") or []
        if sections:
            lines.extend(
                [
                    "### Sections",
                    "",
                    _md_table(
                        ["Section", "Entropy", "Virtual size", "Raw size", "Flags"],
                        [
                            [
                                section.get("name", ""),
                                f"{section.get('entropy', 0):.2f}",
                                f"{section.get('virtual_size', 0):,}",
                                f"{section.get('raw_size', 0):,}",
                                ", ".join(
                                    flag
                                    for flag, active in (
                                        ("R", section.get("readable")),
                                        ("W", section.get("writable")),
                                        ("X", section.get("executable")),
                                    )
                                    if active
                                ),
                            ]
                            for section in sections
                        ],
                    ),
                    "",
                ]
            )
        strings = details.get("strings") or {}
        indicator_lines = []
        for label, key in (
            ("URLs", "urls"),
            ("IP addresses", "ips"),
            ("Domains", "domains"),
            ("Registry keys", "registry_keys"),
            ("Commands", "commands"),
        ):
            values = strings.get(key) or []
            if values:
                indicator_lines.append(
                    f"- **{label}:** {', '.join(_safe(value) for value in values[:10])}"
                )
        if indicator_lines:
            lines.extend(["### Embedded indicators", "", *indicator_lines, ""])

    lines.extend(
        [
            "## Limitations",
            "",
            *[f"- {_safe(item)}" for item in result.limitations],
            "",
            "## Method",
            "",
            "SATAE combines transparent static rules, a gradient-boosted model trained on the public "
            "ClaMP PE-header dataset, and optional VirusTotal reputation. The file is never executed. "
            "Risk is a weighted blend of rule evidence, model probability, and reputation; critical "
            "findings set a floor. Decision confidence separately describes evidence coverage and "
            "agreement, not the probability that the verdict is correct.",
            "",
            "---",
            "",
            f"*SATAE {__version__} - static triage only. This report is not a legal or forensic "
            "certification. If a device may be infected, contact a qualified security professional.*",
        ]
    )
    return "\n".join(lines).strip() + "\n"


def _count_rows(rows: list[list[str]]) -> list[list[str]]:
    counts: dict[str, int] = {}
    for row in rows:
        counts[row[0]] = counts.get(row[0], 0) + 1
    return [
        [category, str(count)]
        for category, count in sorted(counts.items(), key=lambda item: -item[1])
    ]


def render_html(result: AnalysisResult) -> str:
    text = narrative(result)
    accent, tint = SEVERITY_COLORS.get(result.verdict, ("#334e68", "#edf2f7"))
    metric_rows = "".join(
        f"<tr><th>{html.escape(row[0])}</th><td>{html.escape(row[1])}</td></tr>"
        for row in _metrics_rows(result)
    )
    finding_rows = "".join(
        "<tr>"
        f"<td><span class='sev sev-{html.escape(row[0].lower())}'>{html.escape(row[0])}</span></td>"
        f"<td>{html.escape(row[1])}</td>"
        f"<td>{html.escape(row[2])}</td>"
        f"<td>{html.escape(row[3])}</td>"
        "</tr>"
        for row in _finding_rows(result)
    )
    recommendations = "".join(
        f"<section class='rec'><h3>{index}. {html.escape(item.title)} "
        f"<span class='priority'>{html.escape(item.priority)}</span></h3><ol>"
        + "".join(f"<li>{html.escape(step)}</li>" for step in item.steps)
        + "</ol></section>"
        for index, item in enumerate(result.recommendations, 1)
    )
    flags = (
        "<div class='flags'><strong>Critical flags</strong><ul>"
        + "".join(f"<li>{html.escape(flag)}</li>" for flag in result.critical_flags)
        + "</ul></div>"
        if result.critical_flags
        else ""
    )
    ai_note = ""
    if result.analyst_note:
        note = result.analyst_note
        ai_note = (
            "<section class='ai'><h2>AI-assisted narrative</h2>"
            f"<p>{html.escape(note.summary)}</p>"
            + (
                "<h3>Key risks</h3><ul>"
                + "".join(f"<li>{html.escape(item)}</li>" for item in note.key_risks)
                + "</ul>"
                if note.key_risks
                else ""
            )
            + (
                "<h3>Suggested focus</h3><ul>"
                + "".join(f"<li>{html.escape(item)}</li>" for item in note.next_steps)
                + "</ul>"
                if note.next_steps
                else ""
            )
            + (f"<p class='muted'>{html.escape(note.caveats)}</p>" if note.caveats else "")
            + f"<p class='muted'>Generated by {html.escape(note.provider)} ({html.escape(note.model)}). "
            "Deterministic sections are authoritative.</p></section>"
        )
    technical = ""
    pe = result.details.get("pe")
    if pe:
        technical = (
            "<details><summary>Technical PE details</summary>"
            "<table class='kv'>"
            f"<tr><th>Machine</th><td>{html.escape(str(pe.get('machine', '')))}</td></tr>"
            f"<tr><th>File type</th><td>{html.escape(str(pe.get('file_type', '')))}</td></tr>"
            f"<tr><th>Subsystem</th><td>{html.escape(str(pe.get('subsystem', '')))}</td></tr>"
            f"<tr><th>Compile timestamp</th><td>{html.escape(str(pe.get('timestamp', '')))}</td></tr>"
            f"<tr><th>Packers</th><td>{html.escape(str(pe.get('packer_name', '')))}</td></tr>"
            f"<tr><th>Sections</th><td>{html.escape(str(pe.get('num_sections', 0)))}</td></tr>"
            f"<tr><th>Imports</th><td>{html.escape(str(pe.get('num_imports', 0)))}</td></tr>"
            f"<tr><th>Signed</th><td>{'yes' if pe.get('has_signature') else 'no'}</td></tr>"
            f"<tr><th>Signature subject</th><td>{html.escape(str(pe.get('signature_subject', '') or '-'))}</td></tr>"
            f"<tr><th>Import hash</th><td>{html.escape(str(pe.get('imphash', '') or '-'))}</td></tr>"
            f"<tr><th>File entropy</th><td>{pe.get('file_entropy', 0):.2f} bits/byte</td></tr>"
            "</table></details>"
        )
    behavior = ""
    if result.kind == "behavior":
        behavior = (
            "<details open><summary>Behavior features</summary><table class='kv'>"
            + "".join(
                f"<tr><th>{html.escape(name)}</th><td>{value:.4f}</td></tr>"
                for name, value in sorted(result.features.items())
            )
            + "</table></details>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SATAE report - {html.escape(result.title)}</title>
<style>
  :root {{ --accent: {accent}; --tint: {tint}; --ink: #17212b; --muted: #5c6b7a; --line: #d9e0e7; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; background: #f4f6f8; color: var(--ink); font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif; }}
  main {{ max-width: 980px; margin: 24px auto; background: #fff; border: 1px solid var(--line); }}
  header {{ padding: 28px 36px; background: var(--tint); border-bottom: 4px solid var(--accent); }}
  header h1 {{ margin: 0 0 4px; font-size: 24px; }}
  header p {{ margin: 0; color: var(--muted); }}
  .verdict {{ display: inline-block; margin-top: 14px; padding: 6px 12px; border-radius: 4px; background: var(--accent); color: #fff; font-weight: 700; letter-spacing: .02em; }}
  section {{ padding: 22px 36px; border-bottom: 1px solid var(--line); }}
  h2 {{ margin: 0 0 12px; font-size: 18px; }}
  h3 {{ margin: 18px 0 8px; font-size: 15px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
  th, td {{ text-align: left; vertical-align: top; padding: 8px 10px; border-bottom: 1px solid var(--line); }}
  th {{ background: #f7f9fb; font-weight: 600; }}
  table.kv th {{ width: 190px; }}
  tr:hover td {{ background: #fbfcfd; }}
  .sev {{ display: inline-block; padding: 2px 6px; border-radius: 3px; font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: .03em; }}
  .sev-critical {{ color: #8b1a1a; background: #fbe9e7; }}
  .sev-high {{ color: #9c3d00; background: #fff0e0; }}
  .sev-medium {{ color: #7a5b00; background: #fff8db; }}
  .sev-low {{ color: #2f5d3a; background: #eaf5ec; }}
  .sev-info {{ color: #334e68; background: #edf2f7; }}
  .flags {{ margin-top: 14px; padding: 12px 14px; border-left: 4px solid var(--accent); background: var(--tint); }}
  .flags ul {{ margin: 6px 0 0; padding-left: 18px; }}
  .rec {{ margin: 14px 0; padding: 12px 14px; border: 1px solid var(--line); border-left: 4px solid var(--accent); background: #fff; }}
  .rec h3 {{ margin: 0 0 6px; }}
  .priority {{ color: var(--muted); font-size: 12px; font-weight: 600; text-transform: uppercase; }}
  .rec ol {{ margin: 0; padding-left: 20px; }}
  .muted {{ color: var(--muted); font-size: 13px; }}
  details {{ margin-top: 8px; }}
  summary {{ cursor: pointer; font-weight: 600; }}
  .ai {{ background: #f8fafc; }}
  footer {{ padding: 18px 36px; color: var(--muted); font-size: 12px; }}
  @media print {{ body {{ background: #fff; }} main {{ border: 0; margin: 0; max-width: none; }} section {{ page-break-inside: avoid; }} }}
</style>
</head>
<body>
<main>
<header>
  <h1>SATAE Static Analysis Report</h1>
  <p>{html.escape(result.title)} &middot; {html.escape(result.created_at)} &middot; Report {html.escape(result.id[:12])}</p>
  <div class="verdict">{html.escape(result.verdict)} &middot; {html.escape(result.severity.value.title())} &middot; Risk {result.risk_score:.1f}/100</div>
</header>
<section>
  <h2>Summary</h2>
  <p>{html.escape(text["summary"])}</p>
  {flags}
</section>
<section>
  <h2>At a glance</h2>
  <table class="kv">{metric_rows}</table>
</section>
<section>
  <h2>What we found</h2>
  <table>
    <thead><tr><th>Severity</th><th>Finding</th><th>Evidence</th><th>MITRE ATT&amp;CK</th></tr></thead>
    <tbody>{finding_rows or '<tr><td colspan="4">No rule-based findings were triggered.</td></tr>'}</tbody>
  </table>
</section>
{ai_note}
{technical}
{behavior}
<section>
  <h2>What this means</h2>
  <p>{html.escape(text["conclusion"])}</p>
</section>
<section>
  <h2>What to do next</h2>
  {recommendations}
</section>
<section>
  <h2>Limitations and method</h2>
  <ul>{"".join(f"<li>{html.escape(item)}</li>" for item in result.limitations)}</ul>
  <p class="muted">SATAE combines transparent static rules, a gradient-boosted model trained on the public ClaMP PE-header dataset, and optional VirusTotal reputation. The file is never executed. Risk blends rule evidence, model probability, and reputation; critical findings set a floor. Decision confidence describes evidence coverage and model/rule agreement, not the probability that the verdict is correct.</p>
</section>
<footer>SATAE {__version__} &middot; Static triage only &middot; This report is not a legal or forensic certification.</footer>
</main>
</body>
</html>
"""


def render_pdf(result: AnalysisResult) -> bytes:
    """Render a print-friendly PDF with reportlab, imported lazily."""
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import (
        KeepTogether,
        LongTable,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    text = narrative(result)
    accent_hex, tint_hex = SEVERITY_COLORS.get(result.verdict, ("#334e68", "#edf2f7"))
    accent = colors.HexColor(accent_hex)
    tint = colors.HexColor(tint_hex)

    buffer = io.BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.65 * inch,
        title=f"SATAE report - {result.title}",
        author="SATAE",
        subject="Static file triage report",
    )
    styles = getSampleStyleSheet()
    styles.add(
        ParagraphStyle(
            name="ReportTitle",
            parent=styles["Title"],
            fontSize=20,
            leading=24,
            spaceAfter=6,
            textColor=colors.HexColor("#17212b"),
        )
    )
    styles.add(
        ParagraphStyle(
            name="Meta",
            parent=styles["Normal"],
            fontSize=8.5,
            textColor=colors.HexColor("#5c6b7a"),
            leading=11,
        )
    )
    styles.add(
        ParagraphStyle(
            name="H2x",
            parent=styles["Heading2"],
            fontSize=12.5,
            leading=15,
            spaceBefore=12,
            spaceAfter=6,
            textColor=colors.HexColor("#17212b"),
        )
    )
    styles.add(
        ParagraphStyle(
            name="Bodyx", parent=styles["BodyText"], fontSize=9.2, leading=12.5, alignment=TA_LEFT
        )
    )
    styles.add(
        ParagraphStyle(
            name="Smallx",
            parent=styles["BodyText"],
            fontSize=8,
            leading=10.5,
            textColor=colors.HexColor("#5c6b7a"),
        )
    )
    styles.add(ParagraphStyle(name="Cell", parent=styles["BodyText"], fontSize=8, leading=10))
    styles.add(
        ParagraphStyle(
            name="CellBold",
            parent=styles["BodyText"],
            fontSize=8,
            leading=10,
            fontName="Helvetica-Bold",
        )
    )
    styles.add(
        ParagraphStyle(
            name="Banner",
            parent=styles["BodyText"],
            fontSize=12,
            leading=15,
            textColor=colors.white,
            fontName="Helvetica-Bold",
        )
    )

    story = []
    story.append(Paragraph("SATAE Static Analysis Report", styles["ReportTitle"]))
    story.append(
        Paragraph(
            f"{escape(result.title)} &middot; {escape(result.created_at)} &middot; Report {escape(result.id[:12])}",
            styles["Meta"],
        )
    )
    story.append(Spacer(1, 8))

    banner = Table(
        [
            [
                Paragraph(
                    f"{escape(result.verdict)} &nbsp;|&nbsp; {escape(result.severity.value.title())} &nbsp;|&nbsp; Risk {result.risk_score:.1f}/100",
                    styles["Banner"],
                )
            ]
        ],
        colWidths=[document.width],
    )
    banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), accent),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(banner)
    story.append(Spacer(1, 8))
    story.append(Paragraph(escape(text["summary"]), styles["Bodyx"]))

    if result.critical_flags:
        flag_text = "<br/>".join(f"&bull; <b>{escape(flag)}</b>" for flag in result.critical_flags)
        flag_table = Table([[Paragraph(flag_text, styles["Bodyx"])]], colWidths=[document.width])
        flag_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), tint),
                    ("BOX", (0, 0), (-1, -1), 0.5, accent),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 6),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        story.append(Spacer(1, 6))
        story.append(flag_table)

    story.append(Paragraph("At a glance", styles["H2x"]))
    metrics = [
        [Paragraph(escape(row[0]), styles["CellBold"]), Paragraph(escape(row[1]), styles["Cell"])]
        for row in _metrics_rows(result)
    ]
    metric_table = LongTable(metrics, colWidths=[1.45 * inch, document.width - 1.45 * inch])
    metric_table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#d9e0e7")),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f7f9fb")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(metric_table)

    story.append(Paragraph("What we found", styles["H2x"]))
    finding_data = [
        [
            Paragraph("Severity", styles["CellBold"]),
            Paragraph("Finding", styles["CellBold"]),
            Paragraph("Evidence", styles["CellBold"]),
            Paragraph("MITRE", styles["CellBold"]),
        ]
    ]
    for finding in result.findings:
        finding_data.append(
            [
                Paragraph(escape(finding.severity.value.title()), styles["Cell"]),
                Paragraph(escape(finding.title), styles["Cell"]),
                Paragraph(escape(finding.evidence), styles["Cell"]),
                Paragraph(escape(", ".join(finding.mitre) or "-"), styles["Cell"]),
            ]
        )
    if len(finding_data) == 1:
        finding_data.append(
            [
                Paragraph("None", styles["Cell"]),
                Paragraph("No rule-based findings were triggered.", styles["Cell"]),
                "",
                "",
            ]
        )
    finding_table = LongTable(
        finding_data, colWidths=[0.65 * inch, 1.55 * inch, 3.0 * inch, 1.4 * inch], repeatRows=1
    )
    finding_table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#d9e0e7")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f7f9fb")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(finding_table)

    if result.analyst_note:
        note = result.analyst_note
        story.append(Paragraph("AI-assisted narrative", styles["H2x"]))
        story.append(Paragraph(escape(note.summary), styles["Bodyx"]))
        if note.key_risks:
            story.append(Paragraph("Key risks", styles["Bodyx"]))
            for item in note.key_risks:
                story.append(Paragraph(f"&bull; {escape(item)}", styles["Bodyx"]))
        if note.caveats:
            story.append(Paragraph(escape(note.caveats), styles["Smallx"]))
        story.append(
            Paragraph(
                f"Generated by {escape(note.provider)} ({escape(note.model)}). Deterministic sections are authoritative.",
                styles["Smallx"],
            )
        )

    story.append(Paragraph("What this means", styles["H2x"]))
    story.append(Paragraph(escape(text["conclusion"]), styles["Bodyx"]))

    story.append(Paragraph("What to do next", styles["H2x"]))
    for index, item in enumerate(result.recommendations, 1):
        block = [
            Paragraph(
                f"{index}. {escape(item.title)} <font color='#5c6b7a'>({escape(item.priority)})</font>",
                styles["CellBold"],
            )
        ]
        block.extend(
            Paragraph(f"{step_index}. {escape(step)}", styles["Bodyx"])
            for step_index, step in enumerate(item.steps, 1)
        )
        story.append(KeepTogether(block + [Spacer(1, 5)]))

    if result.kind == "behavior":
        story.append(Paragraph("Behavior features", styles["H2x"]))
        behavior_rows = [
            [Paragraph("Feature", styles["CellBold"]), Paragraph("Value", styles["CellBold"])]
        ]
        behavior_rows += [
            [Paragraph(escape(name), styles["Cell"]), Paragraph(f"{value:.4f}", styles["Cell"])]
            for name, value in sorted(result.features.items())
        ]
        behavior_table = LongTable(behavior_rows, colWidths=[2.5 * inch, 2.5 * inch])
        behavior_table.setStyle(
            TableStyle(
                [
                    ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#d9e0e7")),
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f7f9fb")),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ]
            )
        )
        story.append(behavior_table)

    story.append(Paragraph("Limitations and method", styles["H2x"]))
    for item in result.limitations:
        story.append(Paragraph(f"&bull; {escape(item)}", styles["Smallx"]))
    story.append(Spacer(1, 4))
    story.append(
        Paragraph(
            "SATAE combines transparent static rules, a gradient-boosted model trained on the public ClaMP PE-header dataset, and optional VirusTotal reputation. The file is never executed. Decision confidence describes evidence coverage and model/rule agreement, not the probability that the verdict is correct. This report is not a legal or forensic certification.",
            styles["Smallx"],
        )
    )

    def _footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#5c6b7a"))
        canvas.drawString(doc.leftMargin, 0.4 * inch, f"SATAE {__version__} | static triage only")
        canvas.drawRightString(letter[0] - doc.rightMargin, 0.4 * inch, f"Page {doc.page}")
        canvas.restoreState()

    document.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buffer.getvalue()


def report_filename(result: AnalysisResult, extension: str) -> str:
    stem = Path(result.title).stem[:40] or "analysis"
    safe_stem = "".join(
        character if character.isalnum() or character in "-_" else "_" for character in stem
    )
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"SATAE_{safe_stem}_{timestamp}.{extension}"
