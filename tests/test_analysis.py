from __future__ import annotations

from pathlib import Path

from satae.analysis import analyze_file
from satae.reporting.render import render_html, render_markdown, render_pdf
from satae.storage import AnalysisStore


def _suspicious_pdf(tmp_path: Path) -> Path:
    path = tmp_path / "invoice.pdf"
    path.write_bytes(
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /OpenAction << /S /JavaScript /JS "
        b"(app.alert('demo')) >> >> endobj\n"
        b"/EmbeddedFile /Launch\n%%EOF\n"
    )
    return path


def test_pdf_analysis_produces_evidence_and_actions(tmp_path: Path) -> None:
    result = analyze_file(_suspicious_pdf(tmp_path), context="home", use_intel=False)
    assert result.kind == "file"
    assert result.verdict in {"Suspicious", "Malicious"}
    assert result.risk_score > 40
    assert result.details["file"]["sha256"]
    assert any(item.rule_id == "PDF001" for item in result.findings)
    assert result.recommendations
    assert result.limitations
    assert result.elapsed_ms >= 0


def test_reports_share_the_same_facts(tmp_path: Path) -> None:
    result = analyze_file(_suspicious_pdf(tmp_path), context="it", use_intel=False)
    markdown = render_markdown(result)
    html = render_html(result)
    pdf = render_pdf(result)
    assert "## Verdict" in markdown
    assert "What to do next" in markdown
    assert "<!DOCTYPE html>" in html
    assert "What to do next" in html
    assert pdf.startswith(b"%PDF")


def test_storage_roundtrip_and_stats(tmp_path: Path) -> None:
    store = AnalysisStore(tmp_path / "history.db")
    result = analyze_file(_suspicious_pdf(tmp_path), context="analyst", use_intel=False)
    store.save(result)
    loaded = store.get(result.id)
    assert loaded is not None
    assert loaded.id == result.id
    assert loaded.verdict == result.verdict
    assert store.list(limit=10)[0].id == result.id
    stats = store.stats()
    assert stats["total"] == 1
    assert stats["files"] == 1
    assert store.delete(result.id)
    assert store.get(result.id) is None
