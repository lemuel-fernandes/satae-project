"""High-level analysis orchestration.

This module is the single entry point used by the Streamlit UI, the CLI, and
the FastAPI service. It never executes the uploaded file.
"""

from __future__ import annotations

import hashlib
import time
import uuid
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path

from satae.behavior.features import (
    FEATURE_COLUMNS,
    behavior_heuristics,
    clean_points,
    extract_behavior_features,
)
from satae.config import (
    ARCHIVE_EXTENSIONS,
    EXECUTABLE_EXTENSIONS,
    OFFICE_EXTENSIONS,
    SCRIPT_EXTENSIONS,
    SETTINGS,
)
from satae.domain import AnalysisResult, Finding, IntelResult, Severity, Verdict
from satae.intel.ai import generate_note
from satae.intel.virustotal import lookup as lookup_reputation
from satae.ml.registry import predict_mouse, predict_pe
from satae.reporting.actions import (
    build_behavior_recommendations,
    build_file_recommendations,
)
from satae.reporting.summary import conclusion, limitations, plain_summary
from satae.scoring import (
    combine_risk,
    coverage_from_checks,
    critical_flags,
    decision_confidence,
    model_signal,
    rule_score,
    severity_for,
    verdict_for,
)
from satae.static.pe import extract_pe_info
from satae.static.rules import (
    evaluate_file_type_mismatch,
    evaluate_filename,
    evaluate_non_pe,
    evaluate_pe,
)


def hash_file(path: Path) -> dict[str, str]:
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    md5 = hashlib.md5()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            sha256.update(chunk)
            sha1.update(chunk)
            md5.update(chunk)
    return {"sha256": sha256.hexdigest(), "sha1": sha1.hexdigest(), "md5": md5.hexdigest()}


def detect_file_type(head: bytes, extension: str) -> str:
    if head.startswith(b"MZ"):
        return "Windows PE executable"
    if head.startswith(b"%PDF"):
        return "PDF document"
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return "ZIP/JAR archive" if extension in ARCHIVE_EXTENSIONS else "ZIP archive"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "Legacy Office/OLE document"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7-Zip archive"
    if head.startswith(b"Rar!"):
        return "RAR archive"
    if head.startswith(b"\x7fELF"):
        return "ELF executable"
    if head.startswith(b"#!"):
        return "Script"
    if head.startswith(b"\xca\xfe\xba\xbe"):
        return "Java class or Mach-O binary"
    return "Binary or unknown format"


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str]] = set()
    result: list[Finding] = []
    for finding in findings:
        key = (finding.rule_id, finding.evidence[:120])
        if key in seen:
            continue
        seen.add(key)
        result.append(finding)
    result.sort(key=lambda finding: (finding.severity.rank, finding.weight), reverse=True)
    return result


def _trim_pe_details(pe_dict: dict) -> dict:
    """Keep the stored payload useful without copying an entire binary's strings."""
    details = dict(pe_dict)
    strings = details.get("strings", {}) or {}
    details["strings"] = {
        key: (value[:120] if isinstance(value, list) else value) for key, value in strings.items()
    }
    imports = details.get("imports", {}) or {}
    details["imports"] = {dll: functions[:120] for dll, functions in list(imports.items())[:40]}
    details["sections"] = details.get("sections", [])[:40]
    return details


def _add_intel_finding(findings: list[Finding], intel) -> None:
    if intel is None:
        return
    if intel.status == "ok" and intel.detections > 0:
        severity = (
            Severity.CRITICAL
            if intel.detections >= 5
            else (Severity.HIGH if intel.detections >= 3 else Severity.MEDIUM)
        )
        findings.append(
            Finding(
                rule_id="INTEL001",
                title="VirusTotal reputation detections",
                severity=severity,
                category="External reputation",
                description=(
                    "Independent security engines on VirusTotal flag this hash. Reputation is "
                    "strong corroborating evidence, but engine labels can also be heuristic."
                ),
                evidence=(
                    f"{intel.detections}/{intel.total_engines} engines flagged this hash"
                    + (
                        f"; labels: {', '.join(intel.threat_names[:4])}"
                        if intel.threat_names
                        else ""
                    )
                ),
                weight=min(40, 12 + intel.detections * 2),
                critical=intel.detections >= 5,
                mitre=[],
            )
        )
        if intel.detections >= 5:
            findings.append(
                Finding(
                    rule_id="INTEL002",
                    title="Known malware hash (VirusTotal)",
                    severity=Severity.CRITICAL,
                    category="External reputation",
                    description="Multiple engines identify this exact hash as malicious.",
                    evidence=f"{intel.detections} detections",
                    weight=30,
                    critical=True,
                )
            )
    elif intel.status == "ok" and intel.detections == 0:
        findings.append(
            Finding(
                rule_id="INTEL003",
                title="No VirusTotal detections",
                severity=Severity.INFO,
                category="External reputation",
                description=(
                    "VirusTotal has seen this hash and no engine currently flags it. This is "
                    "reassuring but not proof of safety, especially for a new or targeted file."
                ),
                evidence=f"0/{intel.total_engines} engines",
                weight=0,
            )
        )
    elif intel.status == "not_found":
        findings.append(
            Finding(
                rule_id="INTEL004",
                title="Hash not previously seen on VirusTotal",
                severity=Severity.INFO,
                category="External reputation",
                description=(
                    "The hash is not in VirusTotal's corpus. New benign files and new malware both "
                    "look like this, so no conclusion should be drawn from absence alone."
                ),
                evidence="404 from VirusTotal file endpoint",
                weight=0,
            )
        )


def analyze_file(
    path: str | Path,
    file_name: str | None = None,
    *,
    context: str = "home",
    use_intel: bool = True,
    use_ai: bool = False,
) -> AnalysisResult:
    started = time.perf_counter()
    file_path = Path(path)
    display_name = file_name or file_path.name
    extension = Path(display_name).suffix.lower()
    file_size = file_path.stat().st_size
    with file_path.open("rb") as handle:
        head = handle.read(16)
    hashes = hash_file(file_path)
    detected_type = detect_file_type(head, extension)
    pe_info = None

    findings: list[Finding] = []
    if head.startswith(b"MZ") or extension in EXECUTABLE_EXTENSIONS:
        pe_info = extract_pe_info(file_path)
        findings.extend(evaluate_pe(pe_info, display_name))
    if pe_info is None or not pe_info.is_pe:
        findings.extend(evaluate_non_pe(file_path, extension))
    findings.extend(evaluate_filename(display_name))
    findings.extend(evaluate_file_type_mismatch(display_name, head))

    model_probability = None
    model_version = ""
    dataset_version = ""
    model_threshold = 0.5
    if pe_info is not None and pe_info.is_pe and pe_info.feature_vector:
        try:
            model_probability, bundle = predict_pe(pe_info.feature_vector)
            model_version = bundle.version
            dataset_version = bundle.dataset_version
            model_threshold = bundle.threshold
        except Exception:
            model_probability = None

    intel = None
    if use_intel:
        if SETTINGS.virustotal_configured:
            intel = lookup_reputation(hashes["sha256"])
            _add_intel_finding(findings, intel)
        else:
            intel = IntelResult(
                status="unavailable",
                note="VIRUSTOTAL_API_KEY is not configured; reputation was skipped.",
            )

    findings = _dedupe(findings)
    rules = rule_score(findings)
    reputation_score = None
    if intel is not None and intel.status == "ok" and intel.total_engines:
        reputation_score = min(100.0, (intel.detections / intel.total_engines) * 100.0)
    risk = combine_risk(rules, model_probability, reputation_score, model_threshold)
    severity = severity_for(risk, findings)
    verdict = verdict_for(risk, severity, model_probability, model_threshold)

    checks: dict[str, bool] = {
        "file_read": True,
        "hashes": True,
        "format_identification": detected_type != "Binary or unknown format" or extension != "",
    }
    if pe_info is not None:
        checks["pe_header"] = pe_info.is_pe and not pe_info.parse_error
        if pe_info.is_pe:
            checks["imports"] = bool(pe_info.imports)
            checks["signature_check"] = True
            checks["strings"] = pe_info.strings.sampled_bytes > 0
            checks["model"] = model_probability is not None
        else:
            checks["format_specific_rules"] = extension in (
                EXECUTABLE_EXTENSIONS | ARCHIVE_EXTENSIONS | OFFICE_EXTENSIONS | SCRIPT_EXTENSIONS
            ) or detected_type in {"PDF document", "ZIP archive", "Legacy Office/OLE document"}
            checks["strings"] = pe_info.strings.sampled_bytes > 0
    else:
        checks["format_specific_rules"] = extension in (
            EXECUTABLE_EXTENSIONS | ARCHIVE_EXTENSIONS | OFFICE_EXTENSIONS | SCRIPT_EXTENSIONS
        ) or detected_type in {"PDF document", "ZIP archive", "Legacy Office/OLE document"}
        checks["strings"] = True
    if use_intel and SETTINGS.virustotal_configured:
        checks["reputation"] = intel is not None and intel.status in {"ok", "not_found"}
    coverage = coverage_from_checks(checks)

    confidence_label, confidence_reason, _confidence_value = decision_confidence(
        model_probability, model_threshold, rules, coverage
    )
    flags = critical_flags(findings)
    result = AnalysisResult(
        id=uuid.uuid4().hex,
        kind="file",
        created_at=datetime.now(timezone.utc).isoformat(),
        title=display_name,
        verdict=verdict.value,
        severity=severity,
        risk_score=risk,
        model_probability=model_probability,
        rule_score=rules,
        intel_score=reputation_score,
        evidence_coverage=coverage,
        decision_confidence=confidence_label,
        confidence_reason=confidence_reason,
        critical_flags=flags,
        findings=findings,
        recommendations=[],
        limitations=[],
        features=pe_info.feature_vector
        if pe_info and pe_info.is_pe
        else {
            "file_size": file_size,
            "file_entropy": pe_info.file_entropy if pe_info else 0.0,
            "extension": extension,
        },
        details={
            "file": {
                "name": display_name,
                "size": file_size,
                "extension": extension,
                "detected_type": detected_type,
                **hashes,
            },
            "pe": _trim_pe_details(pe_info.to_dict()) if pe_info else None,
            "analysis": {
                "checks": checks,
                "model_threshold": model_threshold,
                "model_version": model_version,
                "dataset_version": dataset_version,
                "context": context,
            },
        },
        intel=intel,
        analyst_note=None,
        elapsed_ms=int((time.perf_counter() - started) * 1000),
        model_version=model_version,
        dataset_version=dataset_version,
    )
    result.recommendations = build_file_recommendations(result, context)
    result.limitations = limitations(result)
    if intel is not None and intel.status in {"error", "unavailable"}:
        result.limitations.append(intel.note)
    if use_ai:
        result.analyst_note = generate_note(result)
        if result.analyst_note is None:
            result.limitations.append(
                "AI analyst narration was requested but not available; the deterministic report is shown."
            )
    result.elapsed_ms = int((time.perf_counter() - started) * 1000)
    return result


def analyze_behavior(
    points: Iterable[Iterable[float]],
    *,
    source: str = "manual recording",
    context: str = "website",
    use_ai: bool = False,
) -> AnalysisResult:
    started = time.perf_counter()
    cleaned = clean_points(points)
    features = extract_behavior_features(cleaned)
    findings = _dedupe(behavior_heuristics(features))
    rules = rule_score(findings)
    insufficient = features.get("n_points", 0) < 10 or features.get("duration", 0) < 0.3

    model_probability = None
    model_version = ""
    dataset_version = ""
    model_threshold = 0.5
    if not insufficient:
        try:
            model_probability, bundle = predict_mouse(features)
            model_version = bundle.version
            dataset_version = bundle.dataset_version
            model_threshold = bundle.threshold
        except Exception:
            model_probability = None

    if insufficient:
        risk = 0.0
        verdict = Verdict.UNKNOWN
        severity = Severity.INFO
    else:
        risk = combine_risk(rules, model_probability, None, model_threshold)
        signal = model_signal(model_probability, model_threshold)
        if (
            signal is not None
            and model_probability is not None
            and model_probability >= model_threshold
        ):
            # The behavior model is the primary signal here and its threshold is
            # selected for class imbalance. A model-only result is still capped
            # below "high" unless heuristics agree.
            risk = max(risk, min(signal, 65.0 if rules < 14 else 100.0))
        if model_probability is not None and model_probability >= model_threshold and rules >= 18:
            risk = max(risk, 62.0)
        if model_probability is not None and model_probability >= 0.90 and rules >= 30:
            risk = max(risk, 78.0)
        if rules >= 60:
            risk = max(risk, 66.0)
        risk = round(min(100.0, risk), 1)

        if risk >= 50:
            verdict = Verdict.BOT_LIKE
        elif risk < 35:
            verdict = Verdict.HUMAN
        else:
            verdict = Verdict.UNKNOWN
        severity = (
            Severity.HIGH
            if risk >= 65
            else Severity.MEDIUM
            if risk >= 40
            else Severity.LOW
            if risk >= 15
            else Severity.INFO
        )

    checks = {
        "sample_size": features.get("n_points", 0) >= 10,
        "timing": features.get("duration", 0) >= 0.3,
        "feature_extraction": True,
        "heuristic_rules": True,
        "model": model_probability is not None,
    }
    coverage = coverage_from_checks(checks)
    confidence_label, confidence_reason, _confidence_value = decision_confidence(
        model_probability, model_threshold, rules, coverage
    )

    result = AnalysisResult(
        id=uuid.uuid4().hex,
        kind="behavior",
        created_at=datetime.now(timezone.utc).isoformat(),
        title=source,
        verdict=verdict.value,
        severity=severity,
        risk_score=risk,
        model_probability=model_probability,
        rule_score=rules,
        intel_score=None,
        evidence_coverage=coverage,
        decision_confidence=confidence_label,
        confidence_reason=confidence_reason,
        critical_flags=[],
        findings=findings,
        recommendations=[],
        limitations=[],
        features={name: features.get(name, 0.0) for name in FEATURE_COLUMNS},
        details={
            "behavior": {
                "source": source,
                "points": int(features.get("n_points", 0)),
                "duration_seconds": round(float(features.get("duration", 0.0)), 3),
                "context": context,
            },
            "analysis": {
                "checks": checks,
                "model_threshold": model_threshold,
                "model_version": model_version,
                "dataset_version": dataset_version,
            },
        },
        intel=None,
        analyst_note=None,
        elapsed_ms=int((time.perf_counter() - started) * 1000),
        model_version=model_version,
        dataset_version=dataset_version,
    )
    result.recommendations = build_behavior_recommendations(result, context)
    result.limitations = limitations(result)
    if use_ai:
        result.analyst_note = generate_note(result)
    result.elapsed_ms = int((time.perf_counter() - started) * 1000)
    return result


def narrative(result: AnalysisResult) -> dict[str, str]:
    """Return deterministic narrative sections used by every report format."""
    return {
        "summary": plain_summary(result),
        "conclusion": conclusion(result),
    }
