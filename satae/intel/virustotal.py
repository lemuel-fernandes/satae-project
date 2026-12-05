"""External reputation lookups (VirusTotal)."""

from __future__ import annotations

from functools import lru_cache

import requests

from satae.config import SETTINGS
from satae.domain import IntelResult

VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/files/{sha256}"


@lru_cache(maxsize=512)
def lookup_hash(sha256: str, api_key: str) -> IntelResult:
    if not api_key:
        return IntelResult(
            status="unavailable",
            note="VIRUSTOTAL_API_KEY is not configured; reputation was skipped.",
        )
    headers = {"x-apikey": api_key, "accept": "application/json"}
    try:
        response = requests.get(
            VIRUSTOTAL_URL.format(sha256=sha256),
            headers=headers,
            timeout=SETTINGS.virustotal_timeout_seconds,
        )
    except requests.RequestException as exc:
        return IntelResult(status="error", note=f"VirusTotal request failed: {type(exc).__name__}")

    if response.status_code == 404:
        return IntelResult(
            status="not_found",
            note="Hash is not present in the VirusTotal corpus.",
            permalink=f"https://www.virustotal.com/gui/file/{sha256}",
        )
    if response.status_code in {401, 403}:
        return IntelResult(status="error", note="VirusTotal rejected the API key.")
    if response.status_code == 429:
        return IntelResult(status="error", note="VirusTotal rate limit reached; try again later.")
    if response.status_code >= 400:
        return IntelResult(
            status="error",
            note=f"VirusTotal returned HTTP {response.status_code}.",
        )

    try:
        attributes = response.json()["data"]["attributes"]
    except (KeyError, ValueError, TypeError):
        return IntelResult(status="error", note="VirusTotal returned an unexpected payload.")

    stats = attributes.get("last_analysis_stats", {}) or {}
    detections = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
    total_engines = int(sum(int(value) for value in stats.values() if isinstance(value, int)))
    threat_names: list[str] = []
    popular = attributes.get("popular_threat_classification", {}) or {}
    suggested = popular.get("suggested_threat_label")
    if suggested:
        threat_names.append(str(suggested))
    for engine_result in (attributes.get("last_analysis_results", {}) or {}).values():
        if engine_result.get("category") in {"malicious", "suspicious"}:
            label = engine_result.get("result")
            if label and label not in threat_names:
                threat_names.append(str(label))
    threat_names = threat_names[:10]
    tags = [str(tag) for tag in (attributes.get("tags") or [])][:10]

    return IntelResult(
        status="ok",
        detections=detections,
        total_engines=total_engines,
        reputation=attributes.get("reputation"),
        threat_names=threat_names,
        tags=tags,
        permalink=f"https://www.virustotal.com/gui/file/{sha256}",
        note="",
        raw={
            "type_description": attributes.get("type_description"),
            "meaningful_name": attributes.get("meaningful_name"),
            "first_submission_date": attributes.get("first_submission_date"),
            "last_analysis_stats": stats,
        },
    )


def lookup(sha256: str) -> IntelResult:
    if not SETTINGS.virustotal_configured:
        return IntelResult(
            status="unavailable",
            note="VIRUSTOTAL_API_KEY is not configured; reputation was skipped.",
        )
    return lookup_hash(sha256, SETTINGS.virustotal_api_key)
