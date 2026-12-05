"""Plain-language, context-aware next steps.

A home user should not receive the same instructions as a SOC analyst. The
recommendation builder therefore varies by audience while keeping the same
evidence-backed facts.
"""

from __future__ import annotations

from satae.domain import AnalysisResult, Recommendation, Severity, Verdict


def _rec(priority: str, title: str, steps: list[str]) -> Recommendation:
    return Recommendation(priority=priority, title=title, steps=steps)


def _critical_file_actions(result: AnalysisResult, context: str) -> list[Recommendation]:
    flags = " ".join(result.critical_flags).lower()
    actions: list[Recommendation] = []

    if context == "it":
        actions.append(
            _rec(
                "Immediate",
                "Isolate the endpoint",
                [
                    "Disconnect the host from the network or isolate it through your EDR console.",
                    "Do not power it off if you need volatile evidence; capture memory first if policy allows.",
                    "Block the SHA-256 hash at the email gateway, proxy, and endpoint control points.",
                ],
            )
        )
        actions.append(
            _rec(
                "Immediate",
                "Preserve evidence before cleanup",
                [
                    "Keep the original file and record where it came from (email, download URL, USB).",
                    "Export relevant endpoint, proxy, DNS, and authentication logs for the affected host.",
                    "Open a ticket with the hash, filename, and this report attached.",
                ],
            )
        )
        actions.append(
            _rec(
                "High",
                "Hunt for persistence and lateral movement",
                [
                    "Review Run/RunOnce keys, services, scheduled tasks, WMI subscriptions, and startup folders.",
                    "Check for new local accounts, remote logons, and unusual outbound connections.",
                    "Scan other hosts that received the same file or hash.",
                ],
            )
        )
        actions.append(
            _rec(
                "High",
                "Reset exposed credentials",
                [
                    "Reset passwords for accounts used on the host from a clean device.",
                    "Revoke active sessions and refresh tokens for email, VPN, and SSO.",
                    "Enable or verify multi-factor authentication.",
                ],
            )
        )
        if "ransom" in flags or "encrypt" in flags:
            actions.append(
                _rec(
                    "Immediate",
                    "Activate the ransomware response plan",
                    [
                        "Protect and verify offline/immutable backups before restoring anything.",
                        "Do not pay the ransom; contact your incident-response lead and legal team.",
                        "Preserve encrypted samples and ransom notes for investigation.",
                    ],
                )
            )
        return actions

    if context == "analyst":
        actions.append(
            _rec(
                "Immediate",
                "Continue in an isolated analysis environment",
                [
                    "Do not execute on a production host; use a disposable VM with no shared folders or network.",
                    "Capture process, file, registry, and network telemetry.",
                    "Extract IOCs and map observed behavior to MITRE ATT&CK techniques.",
                ],
            )
        )
        actions.append(
            _rec(
                "High",
                "Build and validate detections",
                [
                    "Create hash, import-hash, and string-based detections for the observed TTPs.",
                    "Test detections against benign software that uses the same APIs.",
                    "Share the hash and IOCs with your threat-intelligence platform.",
                ],
            )
        )
        return actions

    # Home user: short, concrete, and safe.
    actions.append(
        _rec(
            "Immediate",
            "Do not open or run this file",
            [
                "Do not double-click the file, and do not rename it to bypass a warning.",
                "Keep it where it is for now so it can be inspected or submitted.",
                "If you already opened it, assume the device may be infected and continue with the steps below.",
            ],
        )
    )
    actions.append(
        _rec(
            "Immediate",
            "Disconnect the device from the internet",
            [
                "Turn off Wi-Fi or unplug the network cable.",
                "Use a different, clean device for banking, email, and password changes.",
                "Keep the device disconnected until it has been scanned.",
            ],
        )
    )
    actions.append(
        _rec(
            "Immediate",
            "Run a full antivirus scan",
            [
                "Update Microsoft Defender or your antivirus definitions first.",
                "Run a full scan; if available, run the Microsoft Defender Offline scan.",
                "Consider a second-opinion scanner such as Malwarebytes Free.",
            ],
        )
    )
    actions.append(
        _rec(
            "High",
            "Change important passwords from a clean device",
            [
                "Change email, banking, social media, and work passwords.",
                "Turn on two-factor authentication where it is available.",
                "Sign out of active sessions on services that support it.",
            ],
        )
    )
    actions.append(
        _rec(
            "High",
            "Get help if this is a work or shared device",
            [
                "Report the file to your IT or security team immediately.",
                "Do not delete the file until they ask you to; it may be useful evidence.",
                "Tell them where it came from (email sender, website, USB drive).",
            ],
        )
    )
    if "ransom" in flags or "encrypt" in flags:
        actions.append(
            _rec(
                "Immediate",
                "Protect your backups",
                [
                    "Disconnect external and network drives so they cannot be encrypted.",
                    "Do not pay a ransom; contact your IT team or a reputable recovery service.",
                    "Keep the ransom note and encrypted files for investigation.",
                ],
            )
        )
    return actions


def _suspicious_file_actions(result: AnalysisResult, context: str) -> list[Recommendation]:
    if context == "it":
        return [
            _rec(
                "High",
                "Quarantine and verify",
                [
                    "Hold the file in quarantine and block the hash pending review.",
                    "Check the sender, download URL, and signer against your allowed software list.",
                    "Submit the hash to VirusTotal and your sandbox; do not run it on a user endpoint.",
                ],
            ),
            _rec(
                "Medium",
                "Review the user's exposure",
                [
                    "Ask whether the user opened the file or entered credentials after receiving it.",
                    "Check email, proxy, and endpoint logs for related activity.",
                ],
            ),
        ]

    return [
        _rec(
            "High",
            "Do not run the file until you verify where it came from",
            [
                "Did you expect this file? If not, treat it as untrusted.",
                "Contact the sender through a separate channel (phone or known address), not by replying.",
                "Download software only from the official vendor website.",
            ],
        ),
        _rec(
            "Medium",
            "Get a second opinion",
            [
                "Submit the SHA-256 hash to VirusTotal (the report includes a link when available).",
                "Scan the file with Microsoft Defender or your antivirus.",
                "If this is a work device, send it to IT instead of opening it.",
            ],
        ),
        _rec(
            "Medium",
            "Keep it isolated",
            [
                "Leave the file in the Downloads folder or quarantine; do not move it to a shared drive.",
                "If you already opened it, run a full scan and watch for unusual logins or pop-ups.",
            ],
        ),
    ]


def _benign_file_actions(result: AnalysisResult, context: str) -> list[Recommendation]:
    if context == "it":
        return [
            _rec(
                "Low",
                "No immediate action",
                [
                    "No high-risk static indicators were found. Continue normal monitoring.",
                    "If the file came from an unexpected source, verify the sender and download path.",
                    "Use application allow-listing and endpoint protection as normal controls.",
                ],
            )
        ]
    return [
        _rec(
            "Low",
            "No immediate action",
            [
                "No high-risk indicators were found in this static scan.",
                "Keep Windows and your antivirus definitions up to date.",
                "If you did not expect the file, verify the sender before opening it anyway.",
            ],
        ),
        _rec(
            "Informational",
            "Understand the limit of this result",
            [
                "A static scan cannot see what a program does after it runs.",
                "A file can be clean today and malicious after an update or download.",
                "When in doubt, upload the hash to VirusTotal or ask IT.",
            ],
        ),
    ]


def build_file_recommendations(
    result: AnalysisResult, context: str = "home"
) -> list[Recommendation]:
    if result.severity == Severity.CRITICAL or result.verdict == Verdict.MALICIOUS:
        return _critical_file_actions(result, context)
    if result.verdict == Verdict.SUSPICIOUS or result.severity in {Severity.HIGH, Severity.MEDIUM}:
        return _suspicious_file_actions(result, context)
    return _benign_file_actions(result, context)


def build_behavior_recommendations(
    result: AnalysisResult, context: str = "website"
) -> list[Recommendation]:
    if context == "website":
        if result.verdict == Verdict.BOT_LIKE:
            return [
                _rec(
                    "High",
                    "Challenge this session, do not silently block it",
                    [
                        "Require a CAPTCHA or a second factor for the sensitive action.",
                        "Apply rate limits and velocity checks per account, IP, and device.",
                        "Log the session and review it before taking permanent action.",
                    ],
                ),
                _rec(
                    "Medium",
                    "Combine signals before deciding",
                    [
                        "Do not rely on mouse movement alone; combine it with account age, device reputation, and request rate.",
                        "Check whether the user relies on accessibility tools or automation for legitimate reasons.",
                        "Provide an appeal or support path for false positives.",
                    ],
                ),
            ]
        return [
            _rec(
                "Low",
                "No action needed",
                [
                    "The session looks human-like in this recording.",
                    "Keep existing rate limits and monitoring in place.",
                    "Re-test if the same account shows other automated behavior.",
                ],
            )
        ]

    return [
        _rec(
            "Informational",
            "What this means for you",
            [
                "This check describes pointer movement, not your identity.",
                "Accessibility tools, remote desktops, and some browsers can look automated.",
                "If this was you, no action is needed; if not, sign out of shared sessions.",
            ],
        )
    ]
