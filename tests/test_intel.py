from __future__ import annotations

import pytest

from satae.intel import virustotal


class _Response:
    def __init__(self, status_code: int, payload: dict | None = None) -> None:
        self.status_code = status_code
        self._payload = payload or {}

    def json(self) -> dict:
        return self._payload


def test_lookup_without_key_is_offline() -> None:
    result = virustotal.lookup("a" * 64)
    assert result.status == "unavailable"
    assert "not configured" in result.note


def test_lookup_hash_parses_engine_stats(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "harmless": 60,
                    "undetected": 5,
                    "suspicious": 2,
                    "malicious": 8,
                    "timeout": 0,
                },
                "reputation": -12,
                "popular_threat_classification": {"suggested_threat_label": "trojan.demo"},
                "last_analysis_results": {
                    "engine-a": {"category": "malicious", "result": "Trojan.Demo"},
                    "engine-b": {"category": "harmless", "result": None},
                },
                "tags": ["pe", "exe"],
                "type_description": "Win32 EXE",
                "meaningful_name": "demo.exe",
            }
        }
    }
    monkeypatch.setattr(virustotal.requests, "get", lambda *args, **kwargs: _Response(200, payload))
    result = virustotal.lookup_hash("b" * 64, "test-key")
    assert result.status == "ok"
    assert result.detections == 10
    assert result.total_engines == 75
    assert result.reputation == -12
    assert "trojan.demo" in result.threat_names
    assert "Trojan.Demo" in result.threat_names
    assert result.permalink.endswith("b" * 64)


def test_lookup_hash_handles_not_found(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(virustotal.requests, "get", lambda *args, **kwargs: _Response(404))
    result = virustotal.lookup_hash("c" * 64, "test-key")
    assert result.status == "not_found"
    assert result.detections == 0


def test_lookup_hash_handles_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(virustotal.requests, "get", lambda *args, **kwargs: _Response(429))
    result = virustotal.lookup_hash("d" * 64, "test-key")
    assert result.status == "error"
    assert "rate limit" in result.note
