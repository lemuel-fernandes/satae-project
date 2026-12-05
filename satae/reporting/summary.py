"""Deterministic narrative text used when no AI API is configured."""

from __future__ import annotations

from satae.domain import AnalysisResult, Severity, Verdict


def _top_titles(result: AnalysisResult, count: int = 3) -> list[str]:
    findings = [finding for finding in result.findings if finding.weight > 0]
    findings.sort(key=lambda finding: (finding.severity.rank, finding.weight), reverse=True)
    return [finding.title for finding in findings[:count]]


def plain_summary(result: AnalysisResult) -> str:
    titles = _top_titles(result)
    evidence = ", ".join(titles) if titles else "no strong rule-based signals"
    if result.kind == "behavior":
        if result.verdict == Verdict.BOT_LIKE:
            return (
                "The pointer movement looks automated rather than hand-driven. "
                f"The strongest signals were {evidence}. This is a pattern judgment, not proof "
                "that a specific person or bot made the session."
            )
        if result.verdict == Verdict.HUMAN:
            return (
                "The pointer movement looks human-like in this recording. "
                "Pauses, speed changes, and small corrections were present. This is not a "
                "biometric identity check."
            )
        return (
            "The recording is too short or too mixed for a confident human-versus-automation "
            "decision. Collect a longer session before acting on the result."
        )

    if result.verdict == Verdict.MALICIOUS:
        return (
            "This file shows behavior that is strongly associated with malware. "
            f"The main evidence was {evidence}. Do not open or run it. If it has already been "
            "opened, treat the device as potentially infected and follow the steps below."
        )
    if result.verdict == Verdict.SUSPICIOUS:
        return (
            "This file has some risky characteristics, but the evidence is not strong enough for a "
            f"confirmed malware verdict. The main concerns were {evidence}. Do not run it until you "
            "have verified where it came from."
        )
    if result.verdict == Verdict.BENIGN:
        return (
            "No high-risk static indicators were found. That is reassuring, but a static scan cannot "
            "see how a program behaves after it runs. Keep normal security precautions."
        )
    return (
        "The file looks more likely benign than malicious, but some checks were inconclusive. "
        "Verify the source before opening it and use the steps below if you are unsure."
    )


def conclusion(result: AnalysisResult) -> str:
    if result.kind == "behavior":
        return (
            "Use this as one risk signal, not a standalone block decision. "
            "Combine it with account, device, and request-rate evidence."
        )
    if result.severity == Severity.CRITICAL:
        return (
            "This is a critical finding. Isolate the file and the device, then follow the "
            "immediate steps above."
        )
    if result.severity == Severity.HIGH:
        return "Treat this file as high risk until an analyst or a sandbox confirms otherwise."
    if result.severity == Severity.MEDIUM:
        return "Do not run the file casually. Verify the source and get a second opinion."
    return "No emergency action is required, but keep the file out of trusted locations until you are satisfied."


def limitations(result: AnalysisResult) -> list[str]:
    common = [
        "This is a static analysis. The file was not executed, so runtime-only behavior cannot be observed.",
        "A clean result is not a guarantee of safety; malware can download a payload later.",
        "The model is a supporting signal trained on public data, not a substitute for analyst review.",
        "VirusTotal reputation is optional and may be unavailable, rate-limited, or incomplete.",
    ]
    if result.kind == "behavior":
        return [
            "Mouse-movement detection is probabilistic and can be fooled by a careful automation script.",
            "Accessibility tools, remote desktops, browser settings, and device sampling can change the features.",
            "This is not user identification, authentication, or a biometric system.",
            "A single short recording is weaker evidence than repeated sessions with account context.",
        ]
    return common
