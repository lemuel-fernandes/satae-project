"""Risk scoring and decision-confidence logic.

The score is deliberately decomposed so a reader can see how much came from
rules, the statistical model, and external reputation. Confidence is not a
synonym for risk: a high-confidence benign file is still benign.
"""

from __future__ import annotations

import math

from satae.domain import Confidence, Finding, Severity, Verdict


def rule_score(findings: list[Finding]) -> float:
    """Sum of evidence weights, capped at 100.

    Weights are assigned per rule in ``satae.static.rules``. A single critical
    finding can reach the high range on its own; several medium findings stack.
    """
    total = sum(max(0, finding.weight) for finding in findings)
    return round(min(100.0, float(total)), 1)


def intel_score(detections: int, total_engines: int) -> float:
    if total_engines <= 0:
        return 0.0
    return round(min(100.0, (detections / total_engines) * 100.0), 1)


def model_signal(probability: float | None, threshold: float) -> float | None:
    """Map a model probability onto a 0-100 signal around its decision threshold.

    Raw probabilities are not comparable across models. A balanced threshold of
    0.5 and an imbalanced-data threshold of 0.24 mean different things. Mapping
    the threshold to 50 makes the contribution to risk reflect the model's own
    operating point instead of reading a low absolute probability as harmless.
    """
    if probability is None:
        return None
    value = max(0.0, min(1.0, float(probability)))
    cut = max(0.0, min(1.0, float(threshold)))
    if cut <= 0.0 or cut >= 1.0:
        return round(value * 100.0, 1)
    if value >= cut:
        return round(50.0 + 50.0 * (value - cut) / (1.0 - cut), 1)
    return round(50.0 * value / cut, 1)


def combine_risk(
    rules: float,
    model_probability: float | None,
    reputation: float | None,
    threshold: float = 0.5,
) -> float:
    """Blend independent signals into a 0-100 risk score.

    Weights are renormalized when VirusTotal is unavailable so a missing API key
    does not silently lower every score. The model is mapped onto a signal around
    its threshold with :func:`model_signal` before it is blended.
    """
    model_score = model_signal(model_probability, threshold)
    components: list[tuple[float, float]] = [(rules, 0.60 if model_score is None else 0.55)]
    if model_score is not None:
        components.append((model_score, 0.40 if reputation is None else 0.35))
    if reputation is not None:
        components.append((reputation, 0.10))
    total_weight = sum(weight for _, weight in components)
    if total_weight <= 0:
        return 0.0
    score = sum(value * weight for value, weight in components) / total_weight

    # A confident model with no rule evidence is still only suspicious. The
    # model is a signal, not an oracle; this cap prevents a single number from
    # producing a "malicious" verdict on its own.
    if model_score is not None and model_probability is not None:
        if model_probability >= 0.99 and rules >= 20:
            score = max(score, 72.0)
        elif model_probability >= 0.90:
            score = max(score, 46.0)
        elif model_probability >= 0.75 and rules >= 15:
            score = max(score, 55.0)
    if rules >= 60:
        score = max(score, 66.0)
    return round(min(100.0, max(0.0, score)), 1)


def severity_for(risk: float, findings: list[Finding]) -> Severity:
    if any(finding.critical for finding in findings):
        return Severity.CRITICAL
    if risk >= 85:
        return Severity.CRITICAL
    if risk >= 65:
        return Severity.HIGH
    if risk >= 40:
        return Severity.MEDIUM
    if risk >= 15:
        return Severity.LOW
    return Severity.INFO


def verdict_for(
    risk: float,
    severity: Severity,
    model_probability: float | None,
    threshold: float,
) -> Verdict:
    if severity == Severity.CRITICAL or risk >= 75:
        return Verdict.MALICIOUS
    if risk >= 40 or (model_probability is not None and model_probability >= threshold):
        return Verdict.SUSPICIOUS
    if risk < 18:
        return Verdict.BENIGN
    return Verdict.LIKELY_BENIGN


def critical_flags(findings: list[Finding]) -> list[str]:
    flags: list[str] = []
    for finding in findings:
        if finding.critical and finding.title not in flags:
            flags.append(finding.title)
    return flags


def decision_confidence(
    model_probability: float | None,
    threshold: float,
    rules: float,
    coverage: float,
) -> tuple[str, str, float]:
    """Return (label, plain-language reason, numeric confidence 0-100).

    The numeric value is a communication aid, not a calibrated probability of
    being correct. It combines evidence coverage and model/rule agreement.
    """
    if model_probability is None:
        base = 30.0 + 45.0 * coverage
        label = Confidence.LOW if coverage < 0.55 else Confidence.MEDIUM
        return (
            label.value,
            "No statistical model was applied; confidence reflects rule coverage only.",
            round(min(base, 80.0), 1),
        )

    model_says_risky = model_probability >= threshold
    rules_say_risky = rules >= 40
    agreement = model_says_risky == rules_say_risky
    margin = abs(model_probability - threshold)
    score = 40.0 + (24.0 if agreement else 0.0) + (20.0 * coverage) + min(16.0, margin * 80.0)
    score = round(min(98.0, max(5.0, score)), 1)

    if score >= 78 and agreement:
        label = Confidence.HIGH
    elif score >= 55:
        label = Confidence.MEDIUM
    else:
        label = Confidence.LOW

    if agreement:
        reason = (
            "Rules and model point in the same direction; "
            f"analysis coverage is {coverage * 100:.0f}%."
        )
    else:
        reason = (
            "Rules and model disagree, so the result should be reviewed manually; "
            f"analysis coverage is {coverage * 100:.0f}%."
        )
    if coverage < 0.5:
        reason += " Several checks could not run on this file type."
    return label.value, reason, score


def coverage_from_checks(checks: dict[str, bool]) -> float:
    """Fraction of applicable checks that produced usable evidence."""
    if not checks:
        return 0.0
    passed = sum(1 for value in checks.values() if value)
    return round(passed / len(checks), 3)


def risk_level(risk: float) -> str:
    if risk >= 85:
        return "Critical"
    if risk >= 65:
        return "High"
    if risk >= 40:
        return "Medium"
    if risk >= 15:
        return "Low"
    return "Informational"


def entropy_anomaly(value: float) -> bool:
    """Small helper used by tests and narrative generation."""
    return value >= 7.2 and not math.isnan(value)
