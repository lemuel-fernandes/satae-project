from __future__ import annotations

from satae.domain import Finding, Severity
from satae.scoring import (
    combine_risk,
    coverage_from_checks,
    critical_flags,
    decision_confidence,
    intel_score,
    model_signal,
    rule_score,
    severity_for,
    verdict_for,
)


def finding(weight: int, critical: bool = False, title: str = "signal") -> Finding:
    return Finding(
        rule_id="T1",
        title=title,
        severity=Severity.HIGH,
        category="test",
        description="test",
        evidence="test",
        weight=weight,
        critical=critical,
    )


def test_rule_score_is_capped() -> None:
    assert rule_score([finding(60), finding(60)]) == 100.0
    assert rule_score([finding(10), finding(5)]) == 15.0


def test_intel_score_handles_empty_engine_count() -> None:
    assert intel_score(0, 0) == 0.0
    assert intel_score(5, 70) == 7.1


def test_model_signal_is_relative_to_the_threshold() -> None:
    assert model_signal(None, 0.5) is None
    assert model_signal(0.25, 0.25) == 50.0
    assert model_signal(0.125, 0.25) == 25.0
    assert model_signal(0.5, 0.25) == 66.7
    assert model_signal(1.0, 0.25) == 100.0
    assert model_signal(0.6, 0.5) == 60.0


def test_risk_renormalises_when_reputation_is_missing() -> None:
    without_intel = combine_risk(80, 0.9, None)
    with_intel = combine_risk(80, 0.9, 0.0)
    assert 0 <= without_intel <= 100
    assert without_intel >= with_intel
    assert combine_risk(80, 0.9, 100) > without_intel


def test_critical_finding_sets_severity_and_verdict() -> None:
    findings = [finding(45, critical=True, title="Process injection")]
    risk = combine_risk(rule_score(findings), 0.1, None)
    severity = severity_for(risk, findings)
    assert severity == Severity.CRITICAL
    assert verdict_for(risk, severity, 0.1, 0.8) == "Malicious"
    assert critical_flags(findings) == ["Process injection"]


def test_benign_result_stays_benign_at_high_confidence() -> None:
    risk = combine_risk(5, 0.02, None)
    severity = severity_for(risk, [])
    verdict = verdict_for(risk, severity, 0.02, 0.8)
    assert verdict in {"Benign", "Likely benign"}
    label, reason, score = decision_confidence(0.02, 0.8, 5, 1.0)
    assert label in {"High", "Medium"}
    assert "coverage" in reason.lower()
    assert 0 <= score <= 100


def test_confidence_penalises_disagreement() -> None:
    agreed, _, agreed_score = decision_confidence(0.95, 0.8, 80, 1.0)
    disagreed, _, disagreed_score = decision_confidence(0.95, 0.8, 0, 1.0)
    assert agreed_score > disagreed_score
    assert disagreed in {"Low", "Medium"}


def test_coverage() -> None:
    assert coverage_from_checks({}) == 0.0
    assert coverage_from_checks({"a": True, "b": False}) == 0.5
