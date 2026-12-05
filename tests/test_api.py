from __future__ import annotations

import io

from fastapi.testclient import TestClient

from satae.api import app

client = TestClient(app)


def _pdf_bytes() -> bytes:
    return (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /OpenAction << /S /JavaScript /JS (demo) >> >> endobj\n"
        b"%%EOF\n"
    )


def test_health_and_root() -> None:
    root = client.get("/")
    assert root.status_code == 200
    assert root.json()["static_only"] is True
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["models"]["pe"] != "unavailable"


def test_upload_analyze_and_report() -> None:
    response = client.post(
        "/v1/files/analyze",
        files={"file": ("invoice.pdf", io.BytesIO(_pdf_bytes()), "application/pdf")},
        data={"context": "home", "use_intel": "false", "use_ai": "false"},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["kind"] == "file"
    assert payload["verdict"] in {"Suspicious", "Malicious"}
    analysis_id = payload["id"]

    report = client.get(f"/v1/analyses/{analysis_id}/report", params={"format": "md"})
    assert report.status_code == 200
    assert b"## Verdict" in report.content

    fetched = client.get(f"/v1/analyses/{analysis_id}")
    assert fetched.status_code == 200
    assert fetched.json()["id"] == analysis_id


def test_behavior_endpoint() -> None:
    points = [[index * 4.0, 40.0 + index * 2.0, index * 16.0] for index in range(120)]
    response = client.post(
        "/v1/behavior/analyze",
        json={"points": points, "context": "website", "use_ai": False},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["kind"] == "behavior"
    assert payload["verdict"] in {"Bot-like", "Unknown", "Human-like"}

    stats = client.get("/v1/stats")
    assert stats.status_code == 200
    assert stats.json()["total"] >= 1
