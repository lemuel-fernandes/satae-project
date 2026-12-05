"""Optional plain-language analyst note through an OpenAI-compatible API.

The deterministic report is always generated. The model is only allowed to
rephrase facts that are already in the analysis payload.
"""

from __future__ import annotations

import json
import logging

import requests

from satae.config import SETTINGS
from satae.domain import AnalysisResult, AnalystNote

LOGGER = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are a malware triage analyst writing for a non-technical audience.
Use ONLY the facts in the JSON payload. Never invent file behavior, threat actor names, CVEs,
detection ratios, or remediation commands. Do not contradict the provided recommendations.
Return strict JSON with these keys:
- summary: at most 80 words, plain English, state what was observed and what it means.
- key_risks: array of at most 4 short strings, grounded in the findings.
- next_steps: array of at most 5 short strings that match the provided recommendations.
- caveats: at most 30 words about static-analysis limits.
If the evidence is weak, say so explicitly. Do not use marketing language."""


def _payload(result: AnalysisResult) -> dict:
    return {
        "file": result.details.get("file", {}),
        "kind": result.kind,
        "verdict": result.verdict,
        "severity": result.severity.value,
        "risk_score": result.risk_score,
        "model_probability": result.model_probability,
        "rule_score": result.rule_score,
        "intel_score": result.intel_score,
        "evidence_coverage": result.evidence_coverage,
        "decision_confidence": result.decision_confidence,
        "critical_flags": result.critical_flags,
        "findings": [
            {
                "title": finding.title,
                "severity": finding.severity.value,
                "category": finding.category,
                "evidence": finding.evidence,
            }
            for finding in result.findings[:20]
        ],
        "intel": result.intel.to_dict() if result.intel else None,
        "recommendations": [
            {"priority": item.priority, "title": item.title, "steps": item.steps}
            for item in result.recommendations
        ],
    }


def _post(messages: list[dict], use_json_mode: bool) -> dict:
    body = {
        "model": SETTINGS.openai_model,
        "messages": messages,
        "temperature": 0.2,
        "max_tokens": 600,
    }
    if use_json_mode:
        body["response_format"] = {"type": "json_object"}
    response = requests.post(
        f"{SETTINGS.openai_base_url}/chat/completions",
        headers={
            "Authorization": f"Bearer {SETTINGS.openai_api_key}",
            "Content-Type": "application/json",
        },
        json=body,
        timeout=SETTINGS.ai_timeout_seconds,
    )
    if response.status_code == 400 and use_json_mode:
        return _post(messages, use_json_mode=False)
    response.raise_for_status()
    return response.json()


def _clean_list(value, limit: int) -> list[str]:
    if not isinstance(value, list):
        return []
    cleaned = []
    for item in value:
        text = str(item).strip()
        if text:
            cleaned.append(text[:300])
        if len(cleaned) >= limit:
            break
    return cleaned


def generate_note(result: AnalysisResult) -> AnalystNote | None:
    if not SETTINGS.ai_configured:
        return None
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": json.dumps(_payload(result), ensure_ascii=False, indent=2),
        },
    ]
    try:
        response = _post(messages, use_json_mode=True)
        content = response["choices"][0]["message"]["content"]
        data = json.loads(content)
    except (
        requests.RequestException,
        KeyError,
        ValueError,
        TypeError,
        json.JSONDecodeError,
    ) as exc:
        LOGGER.warning("AI analyst note was not generated: %s", type(exc).__name__)
        return None

    summary = str(data.get("summary", "")).strip()
    if not summary:
        return None
    return AnalystNote(
        summary=summary[:1200],
        key_risks=_clean_list(data.get("key_risks"), 4),
        next_steps=_clean_list(data.get("next_steps"), 5),
        caveats=str(data.get("caveats", "")).strip()[:400],
        provider="OpenAI-compatible",
        model=SETTINGS.openai_model,
    )
