"""Evidence-based static rules.

Rules are intentionally transparent: each one states what was observed and how
much it contributes to the risk score. The rule engine complements the ML
model rather than hiding behind it.
"""

from __future__ import annotations

import re
import zipfile
from pathlib import Path

from satae.domain import Finding, Severity
from satae.static.pe import PEInfo

# Only APIs that are specific to cross-process code injection are listed here.
# Widely used primitives such as OpenProcess and MapViewOfFile are deliberately
# excluded: almost every debugger, backup tool, and browser imports them.
INJECTION_APIS = {
    "virtualallocex",
    "writeprocessmemory",
    "createremotethread",
    "ntunmapviewofsection",
    "queueuserapc",
    "setthreadcontext",
    "ntcreatethreadex",
    "rtlcreateuserthread",
    "ntmapviewofsection",
}

# Token and privilege helpers are common in management software, so they are
# not counted. These APIs are tied to credential or memory dumping.
CREDENTIAL_APIS = {
    "cryptunprotectdata",
    "credenumerate",
    "lsaenumeratelogonsessions",
    "minidumpwritedump",
    "samqueryinformationuser",
    "netsessionenum",
}

PERSISTENCE_APIS = {
    "regsetvalueex",
    "regcreatekeyex",
    "createservice",
    "openscmanager",
    "startservice",
    "schtasks",
    "setwindowshookex",
    "createtask",
}

# Generic checks such as IsDebuggerPresent and QueryPerformanceCounter are
# used by ordinary applications, so they are excluded. These APIs are more
# specific to hiding from an analyst or hooking other processes.
DEFENSE_EVASION_APIS = {
    "checkremotedebuggerpresent",
    "setwindowshookex",
    "blockinput",
    "ntsetinformationthread",
}

NETWORK_APIS = {
    "internetopen",
    "internetconnect",
    "httpsendrequest",
    "winhttpopen",
    "winhttpconnect",
    "wsastartup",
    "connect",
    "send",
    "recv",
    "urldownloadtofile",
    "socket",
    "gethostbyname",
    "inet_addr",
    "wsasocket",
}

EXECUTION_APIS = {
    "shellexecute",
    "winexec",
    "createprocess",
    "createprocessa",
    "createprocessw",
    "system",
    "popen",
}

CRYPTO_APIS = {
    "cryptencrypt",
    "cryptdecrypt",
    "cryptgenkey",
    "cryptacquirecontext",
    "bcryptencrypt",
    "bcryptdecrypt",
    "bcryptgeneratesymmetrickey",
    "ncryptencrypt",
    "ncryptdecrypt",
}

FILE_DISCOVERY_APIS = {
    "findfirstfile",
    "findnextfile",
    "createdirectory",
    "deletefile",
    "movefile",
    "copyfile",
    "shfileoperation",
    "setfileattributes",
}

KEYLOGGER_APIS = {
    "setwindowshookex",
    "getasynckeystate",
    "getkeystate",
    "getkeyboardstate",
    "mapvirtualkey",
    "getforegroundwindow",
}

ANTI_VM_STRINGS = [
    "vmware",
    "virtualbox",
    "vbox",
    "qemu",
    "sandboxie",
    "wine_get_unix_file_name",
    "sbiedll",
    "cuckoo",
    "analysis environment",
]

RANSOM_NOTE_STRINGS = [
    "your files have been encrypted",
    "your documents are encrypted",
    "all your files are encrypted",
    "recover your files",
    "decryption key",
    "pay the ransom",
    "bitcoin address",
    "readme for decrypt",
    "files have been locked",
    "your data is encrypted",
]

CREDENTIAL_TARGET_STRINGS = [
    "login data",
    "wallet.dat",
    "metamask",
    "exodus.wallet",
    "electrum",
    "coinbase wallet",
    "trust wallet",
    "cookies.sqlite",
    "local state",
    "web data",
    "passwords.txt",
    "credentials",
]

SECURITY_TAMPER_STRINGS = [
    "disablerealtimemonitoring",
    "set-mppreference",
    "preferencesset",
    "windows defender",
    "vssadmin delete shadows",
    "delete shadows",
    "wbadmin delete catalog",
    "bcdedit /set",
    "netsh advfirewall set",
    "netsh firewall set",
    "sc stop windefend",
    "sc config windefend",
    "schtasks /create",
    "reg add hklm",
    "reg add hkcu",
]

OBFUSCATION_STRINGS = [
    "frombase64string",
    "invoke-expression",
    "iex(",
    "iex ",
    "-encodedcommand",
    "-enc ",
    "downloadstring",
    "webclient",
    "assembly.load",
    "reflection.emit",
    "eval(",
    "exec(",
]

PERSISTENCE_STRINGS = [
    "currentversion\\run",
    "currentversion\\runonce",
    "schtasks",
    "create service",
    "start service",
    "winlogon\\shell",
    "userinit",
    "appdata\\roaming\\microsoft\\windows\\start menu\\programs\\startup",
]

MINER_STRINGS = [
    "stratum+tcp",
    "stratum+ssl",
    "xmrig",
    "monero",
    "minergate",
    "nicehash",
    "cryptonight",
]

SUSPICIOUS_WORDS = [
    "backdoor",
    "keylogger",
    "rootkit",
    "ransomware",
    "botnet",
    "reverse shell",
    "meterpreter",
    "mimikatz",
    "cobaltstrike",
    "shellcode",
]

DOUBLE_EXTENSIONS = [
    ".pdf.exe",
    ".doc.exe",
    ".docx.exe",
    ".jpg.exe",
    ".jpeg.exe",
    ".png.exe",
    ".txt.exe",
    ".zip.exe",
    ".rar.exe",
    ".mp3.exe",
    ".mp4.exe",
    ".xls.exe",
    ".xlsx.exe",
    ".ppt.exe",
    ".pptx.exe",
]

# Publisher names used only to temper capability-only findings. SATAE does not
# validate the certificate chain, so this never clears a file or removes a
# critical finding based on strings or document behavior.
TRUSTED_PUBLISHERS = (
    "microsoft",
    "google",
    "apple",
    "mozilla",
    "adobe",
    "intel",
    "nvidia",
    "advanced micro devices",
    "cisco",
    "vmware",
    "oracle",
    "amazon",
    "citrix",
    "jetbrains",
    "python software foundation",
    "github",
    "digicert",
    "sectigo",
)


def _trusted_signature(pe: PEInfo) -> bool:
    if not (pe.has_signature and pe.signature_parsed and not pe.signature_expired):
        return False
    subject = (pe.signature_subject or "").lower()
    return any(publisher in subject for publisher in TRUSTED_PUBLISHERS)


def _lower_set(values) -> set[str]:
    return {str(value).strip().lower() for value in values}


def _contains_any(text: str, needles: list[str]) -> list[str]:
    lowered = text.lower()
    return [needle for needle in needles if needle in lowered]


def _finding(
    rule_id: str,
    title: str,
    severity: Severity,
    category: str,
    description: str,
    evidence: str,
    weight: int,
    *,
    mitre: list[str] | None = None,
    critical: bool = False,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        category=category,
        description=description,
        evidence=evidence,
        weight=weight,
        mitre=mitre or [],
        critical=critical,
    )


def evaluate_pe(pe: PEInfo, file_name: str) -> list[Finding]:
    findings: list[Finding] = []
    imports = _lower_set(name for names in pe.imports.values() for name in names)
    strings_text = "\n".join(pe.strings.strings)

    if pe.parse_error and pe.file_size and not pe.is_pe:
        findings.append(
            _finding(
                "PE001",
                "Invalid or malformed executable header",
                Severity.HIGH,
                "File structure",
                "The file starts with an MZ marker but the PE header could not be parsed. "
                "This is common for corrupted downloads and also for some packers and loaders.",
                pe.parse_error,
                25,
            )
        )
        return findings

    if not pe.is_pe:
        return findings

    trusted = _trusted_signature(pe)

    if pe.w_x_sections:
        names = ", ".join(
            section.name for section in pe.sections if section.writable and section.executable
        )
        findings.append(
            _finding(
                "PE010",
                "Writable and executable memory section",
                Severity.HIGH,
                "Memory protection",
                "A section is both writable and executable. Legitimate compilers rarely need this, "
                "while shellcode loaders and some packers frequently do.",
                f"{pe.w_x_sections} W+X section(s): {names}",
                28,
                mitre=["T1055"],
            )
        )

    if pe.entrypoint_outside_sections:
        findings.append(
            _finding(
                "PE011",
                "Entry point outside declared sections",
                Severity.HIGH,
                "File structure",
                "The code entry point does not fall inside any declared section. This can indicate "
                "a patched, packed, or hand-crafted executable.",
                f"AddressOfEntryPoint=0x{pe.entry_point:X}",
                24,
                mitre=["T1027"],
            )
        )

    if pe.high_entropy_sections:
        findings.append(
            _finding(
                "PE012",
                "High-entropy code or data sections",
                Severity.MEDIUM,
                "Packing and obfuscation",
                "One or more sections have entropy close to the maximum. That usually means the "
                "content is compressed or encrypted, which is common in packed software and malware.",
                f"{pe.high_entropy_sections} section(s) at or above 7.2 bits/byte",
                14,
                mitre=["T1027.002"],
            )
        )

    if pe.packer:
        findings.append(
            _finding(
                "PE013",
                "Executable appears packed",
                Severity.MEDIUM,
                "Packing and obfuscation",
                "The section layout and entropy are consistent with a runtime packer. Packing is "
                "not malicious by itself, but it hides the real code from static analysis.",
                pe.packer_name,
                16,
                mitre=["T1027.002"],
            )
        )

    if pe.overlay_size:
        if pe.overlay_has_embedded_pe:
            findings.append(
                _finding(
                    "PE014",
                    "Appended overlay contains another executable",
                    Severity.HIGH,
                    "File structure",
                    "Data after the end of the PE image contains an embedded MZ/PE marker. This is a "
                    "common dropper technique and is unusual in normal installers.",
                    f"overlay={pe.overlay_size:,} bytes, entropy={pe.overlay_entropy:.2f}",
                    26,
                    mitre=["T1027", "T1055"],
                )
            )
        elif pe.overlay_size > 4096 and pe.overlay_entropy >= 7.0:
            findings.append(
                _finding(
                    "PE015",
                    "Large high-entropy overlay",
                    Severity.MEDIUM,
                    "File structure",
                    "A large encrypted-looking blob is appended to the executable. It may be a "
                    "legitimate installer payload or an embedded second-stage file.",
                    f"overlay={pe.overlay_size:,} bytes, entropy={pe.overlay_entropy:.2f}",
                    12,
                )
            )

    if pe.suspicious_sections:
        names = ", ".join(section.name for section in pe.sections if section.is_suspicious)
        findings.append(
            _finding(
                "PE016",
                "Suspicious section names or layout",
                Severity.LOW,
                "Packing and obfuscation",
                "Section names match known packers or the sections are unusually small/high-entropy. "
                "This is supporting evidence, not proof of malice.",
                names[:300],
                8,
            )
        )

    if pe.has_signature and pe.signature_parsed:
        findings.append(
            _finding(
                "PE019",
                "Authenticode signature metadata present",
                Severity.INFO,
                "Signature",
                "The file embeds a code-signing certificate. SATAE reads the certificate metadata "
                "but does not validate the full chain against the Windows trust store, so this is "
                "context rather than a guarantee of trust.",
                f"subject: {pe.signature_subject or 'unknown'}; issuer: {pe.signature_issuer or 'unknown'}",
                0,
            )
        )
    if pe.has_signature and pe.signature_expired:
        findings.append(
            _finding(
                "PE020",
                "Code-signing certificate has expired",
                Severity.LOW,
                "Signature",
                "The file carries an Authenticode signature, but the leaf certificate is outside its "
                "validity period. Expiry alone does not mean the file is malicious.",
                pe.signature_subject or "certificate subject unavailable",
                6,
            )
        )
    if pe.has_signature and not pe.signature_parsed:
        findings.append(
            _finding(
                "PE021",
                "Signature present but could not be parsed",
                Severity.MEDIUM,
                "Signature",
                "A security directory is present, but the certificate block is malformed or uses an "
                "unsupported format. This can be a sign of tampering.",
                pe.signature_error or "no parse detail",
                14,
            )
        )
    if pe.timestamp_anomaly:
        findings.append(
            _finding(
                "PE022",
                "Missing or implausible compile timestamp",
                Severity.LOW,
                "File structure",
                "The PE timestamp is zero, before 1990, or in the future. Timestamps are easy to "
                "forge, so this is only supporting evidence.",
                pe.timestamp or "timestamp is zero",
                4,
            )
        )

    if pe.num_sections > 12:
        findings.append(
            _finding(
                "PE023",
                "Unusually high section count",
                Severity.LOW,
                "File structure",
                "The file contains many sections. Some protectors and packers split code across "
                "dozens of sections.",
                f"{pe.num_sections} sections",
                5,
            )
        )

    injection_hits = sorted(imports & INJECTION_APIS)
    if len(injection_hits) >= 3:
        if trusted:
            findings.append(
                _finding(
                    "IMP001",
                    "Process injection APIs in a signed binary",
                    Severity.MEDIUM,
                    "Process injection",
                    "The import table contains a cross-process memory manipulation chain. This is "
                    "common in signed system libraries, debuggers, and security products. SATAE "
                    "reads the publisher metadata but does not validate the full trust chain, so "
                    "the capability is reported without a critical flag.",
                    ", ".join(injection_hits),
                    14,
                    mitre=["T1055"],
                )
            )
        else:
            findings.append(
                _finding(
                    "IMP001",
                    "Process injection API chain",
                    Severity.CRITICAL,
                    "Process injection",
                    "The import table combines memory allocation in another process, memory writing, "
                    "and remote thread creation. This is a classic code-injection chain.",
                    ", ".join(injection_hits),
                    45,
                    mitre=["T1055.002", "T1055.012"],
                    critical=True,
                )
            )
    elif injection_hits:
        findings.append(
            _finding(
                "IMP002",
                "Process injection related APIs",
                Severity.MEDIUM,
                "Process injection",
                "One or more APIs commonly used for cross-process memory manipulation are imported. "
                "Some debuggers and security tools also use them, so context matters.",
                ", ".join(injection_hits),
                14,
                mitre=["T1055"],
            )
        )

    credential_hits = sorted(imports & CREDENTIAL_APIS)
    if len(credential_hits) >= 2:
        if trusted:
            findings.append(
                _finding(
                    "IMP010",
                    "Credential APIs in a signed binary",
                    Severity.MEDIUM,
                    "Credential access",
                    "Credential or memory-dump APIs are imported by a binary whose signature "
                    "metadata names a well-known publisher. Backup and security products also use "
                    "these APIs, so the pattern needs review rather than an automatic verdict.",
                    ", ".join(credential_hits),
                    14,
                    mitre=["T1003", "T1555"],
                )
            )
        else:
            findings.append(
                _finding(
                    "IMP010",
                    "Credential or token access capabilities",
                    Severity.CRITICAL,
                    "Credential access",
                    "The binary imports APIs for reading browser secrets, dumping process memory, or "
                    "manipulating access tokens. These are common in infostealers and ransomware.",
                    ", ".join(credential_hits),
                    42,
                    mitre=["T1003", "T1555"],
                    critical=True,
                )
            )
    elif credential_hits:
        findings.append(
            _finding(
                "IMP011",
                "Credential-related API import",
                Severity.MEDIUM,
                "Credential access",
                "A credential or token API is imported. This may be legitimate (backup, security "
                "software, enterprise management), but it deserves review.",
                ", ".join(credential_hits),
                12,
                mitre=["T1003"],
            )
        )

    persistence_hits = sorted(imports & PERSISTENCE_APIS)
    if len(persistence_hits) >= 2:
        findings.append(
            _finding(
                "IMP020",
                "Multiple persistence primitives",
                Severity.HIGH,
                "Persistence",
                "The binary imports several APIs for creating services, registry keys, or scheduled "
                "tasks. Legitimate installers may also do this, so combine with other evidence.",
                ", ".join(persistence_hits),
                24,
                mitre=["T1543", "T1547.001", "T1053.005"],
            )
        )
    elif persistence_hits:
        findings.append(
            _finding(
                "IMP021",
                "Persistence-related API import",
                Severity.LOW,
                "Persistence",
                "A persistence-related API is imported. This is common in installers and updaters.",
                ", ".join(persistence_hits),
                6,
                mitre=["T1547"],
            )
        )

    network_hits = sorted(imports & NETWORK_APIS)
    if len(network_hits) >= 3:
        findings.append(
            _finding(
                "IMP030",
                "Multiple network communication APIs",
                Severity.MEDIUM,
                "Command and control",
                "The binary can open sockets or HTTP connections. Network capability is common in "
                "browsers and updaters, but combined with injection or credential APIs it is high risk.",
                ", ".join(network_hits),
                14,
                mitre=["T1071", "T1105"],
            )
        )

    execution_hits = sorted(imports & EXECUTION_APIS)
    if execution_hits:
        findings.append(
            _finding(
                "IMP031",
                "Can launch other programs",
                Severity.LOW,
                "Execution",
                "The binary imports process-creation APIs. This is normal for launchers, installers, "
                "and development tools, but also for droppers.",
                ", ".join(execution_hits),
                5,
                mitre=["T1106"],
            )
        )

    crypto_hits = sorted(imports & CRYPTO_APIS)
    file_hits = sorted(imports & FILE_DISCOVERY_APIS)
    ransom_note_hits = _contains_any(strings_text, RANSOM_NOTE_STRINGS)
    if crypto_hits and file_hits and (ransom_note_hits or len(file_hits) >= 3):
        if trusted and not ransom_note_hits:
            findings.append(
                _finding(
                    "IMP040",
                    "Encryption and file-walking APIs in a signed binary",
                    Severity.HIGH,
                    "Impact",
                    "The binary combines cryptographic and file-enumeration APIs. Signed backup, "
                    "compression, and security products do this legitimately, so this is high risk "
                    "without a critical flag unless ransom-note language is present.",
                    f"crypto={', '.join(crypto_hits)}; file={', '.join(file_hits)}",
                    24,
                    mitre=["T1486"],
                )
            )
        else:
            findings.append(
                _finding(
                    "IMP040",
                    "Ransomware-like encryption workflow",
                    Severity.CRITICAL,
                    "Impact",
                    "Cryptographic APIs are combined with file enumeration, deletion, or ransom-note text. "
                    "This is a high-confidence ransomware pattern.",
                    f"crypto={', '.join(crypto_hits)}; file={', '.join(file_hits)}",
                    48,
                    mitre=["T1486", "T1490"],
                    critical=True,
                )
            )
    elif crypto_hits and file_hits:
        findings.append(
            _finding(
                "IMP041",
                "Encryption and file manipulation APIs",
                Severity.MEDIUM,
                "Impact",
                "The binary can encrypt data and walk the file system. Backup, compression, and "
                "installer software also legitimately do this.",
                f"crypto={', '.join(crypto_hits)}; file={', '.join(file_hits)}",
                14,
                mitre=["T1486"],
            )
        )

    keylogger_hits = sorted(imports & KEYLOGGER_APIS)
    if len(keylogger_hits) >= 3:
        if trusted:
            findings.append(
                _finding(
                    "IMP050",
                    "Input-capture APIs in a signed binary",
                    Severity.MEDIUM,
                    "Collection",
                    "Low-level hooks and keyboard-state APIs are imported by a binary with "
                    "well-known publisher metadata. Accessibility, remote-support, and security "
                    "tools also use these APIs, so the pattern needs review.",
                    ", ".join(keylogger_hits),
                    14,
                    mitre=["T1056"],
                )
            )
        else:
            findings.append(
                _finding(
                    "IMP050",
                    "Keyboard or input capture capability",
                    Severity.CRITICAL,
                    "Collection",
                    "The import table combines low-level hooks with keyboard state APIs. This is the "
                    "signature of a keylogger or input monitor.",
                    ", ".join(keylogger_hits),
                    40,
                    mitre=["T1056.001"],
                    critical=True,
                )
            )
    elif len(keylogger_hits) == 2:
        findings.append(
            _finding(
                "IMP051",
                "Input capture related APIs",
                Severity.MEDIUM,
                "Collection",
                "Two input-capture APIs are imported. Accessibility tools and game overlays may also "
                "use these.",
                ", ".join(keylogger_hits),
                12,
                mitre=["T1056"],
            )
        )

    anti_debug_hits = sorted(imports & DEFENSE_EVASION_APIS)
    if len(anti_debug_hits) >= 2:
        findings.append(
            _finding(
                "IMP060",
                "Anti-debugging or defense evasion APIs",
                Severity.MEDIUM,
                "Defense evasion",
                "The binary imports several APIs used to detect debuggers, tamper with memory "
                "protection, or hide activity.",
                ", ".join(anti_debug_hits),
                14,
                mitre=["T1622", "T1562"],
            )
        )

    if _contains_any(strings_text, SECURITY_TAMPER_STRINGS):
        hits = _contains_any(strings_text, SECURITY_TAMPER_STRINGS)
        findings.append(
            _finding(
                "STR010",
                "Security controls or backups tampering",
                Severity.CRITICAL,
                "Defense evasion",
                "The file contains commands associated with disabling antivirus, deleting shadow "
                "copies, or changing firewall and boot settings.",
                ", ".join(hits[:6]),
                42,
                mitre=["T1562.001", "T1490", "T1112"],
                critical=True,
            )
        )

    if ransom_note_hits:
        findings.append(
            _finding(
                "STR020",
                "Ransom-note language",
                Severity.CRITICAL,
                "Impact",
                "The file contains text commonly used in ransomware notes or payment instructions.",
                ", ".join(ransom_note_hits[:5]),
                38,
                mitre=["T1486"],
                critical=True,
            )
        )

    credential_string_hits = _contains_any(strings_text, CREDENTIAL_TARGET_STRINGS)
    if credential_string_hits:
        severity = Severity.HIGH if len(credential_string_hits) >= 2 else Severity.MEDIUM
        findings.append(
            _finding(
                "STR021",
                "Browser, wallet, or credential file references",
                Severity(severity),
                "Credential access",
                "The file references local credential stores or cryptocurrency wallets. This is "
                "common in infostealers, though some backup tools also enumerate these locations.",
                ", ".join(credential_string_hits[:6]),
                28 if severity == Severity.HIGH else 14,
                mitre=["T1555"],
                critical=severity == Severity.CRITICAL,
            )
        )

    obfuscation_hits = _contains_any(strings_text, OBFUSCATION_STRINGS)
    if obfuscation_hits or pe.strings.base64_blobs >= 3:
        findings.append(
            _finding(
                "STR030",
                "Obfuscated script or encoded payload indicators",
                Severity.MEDIUM,
                "Packing and obfuscation",
                "The file contains encoded command execution, reflection, or several long base64 "
                "blobs. This is common in loaders and fileless malware.",
                ", ".join(obfuscation_hits[:5])
                or f"{pe.strings.base64_blobs} long base64-like blobs",
                16,
                mitre=["T1027", "T1059.001"],
            )
        )

    if _contains_any(strings_text, PERSISTENCE_STRINGS):
        hits = _contains_any(strings_text, PERSISTENCE_STRINGS)
        findings.append(
            _finding(
                "STR040",
                "Autostart or scheduled-task persistence strings",
                Severity.HIGH,
                "Persistence",
                "The file contains registry Run keys, startup paths, or scheduled-task commands. "
                "This is how many programs survive a reboot; installers do it too.",
                ", ".join(hits[:5]),
                20,
                mitre=["T1547.001", "T1053.005"],
            )
        )

    if _contains_any(strings_text, MINER_STRINGS):
        hits = _contains_any(strings_text, MINER_STRINGS)
        findings.append(
            _finding(
                "STR050",
                "Cryptocurrency mining indicators",
                Severity.HIGH,
                "Impact",
                "The file references mining pools or miners. This is rarely legitimate on an "
                "endpoint and often indicates resource hijacking.",
                ", ".join(hits[:5]),
                26,
                mitre=["T1496"],
            )
        )

    if _contains_any(strings_text, ANTI_VM_STRINGS):
        hits = _contains_any(strings_text, ANTI_VM_STRINGS)
        findings.append(
            _finding(
                "STR060",
                "Virtual-machine or sandbox checks",
                Severity.LOW,
                "Defense evasion",
                "The file contains strings associated with analysis environments. Legitimate "
                "software sometimes checks for VMs, but malware uses this to evade sandboxes.",
                ", ".join(hits[:5]),
                8,
                mitre=["T1497.001"],
            )
        )

    suspicious_word_hits = _contains_any(strings_text, SUSPICIOUS_WORDS)
    if suspicious_word_hits:
        findings.append(
            _finding(
                "STR070",
                "Explicit malicious tooling keywords",
                Severity.LOW,
                "Context",
                "The file contains words such as backdoor or keylogger. These can be false "
                "positives (security tools, documents, test strings), so treat them as context.",
                ", ".join(suspicious_word_hits[:6]),
                4,
            )
        )

    if pe.strings.urls or pe.strings.ips or pe.strings.domains:
        if network_hits or execution_hits:
            findings.append(
                _finding(
                    "STR080",
                    "Embedded network indicators",
                    Severity.MEDIUM,
                    "Command and control",
                    "The file contains URLs, IP addresses, or domains and can make network calls. "
                    "This is normal in browsers and updaters, but suspicious in a small utility.",
                    ", ".join((pe.strings.urls + pe.strings.ips + pe.strings.domains)[:6]),
                    10,
                    mitre=["T1071", "T1105"],
                )
            )

    if credit := _contains_any(strings_text, ["mimikatz", "meterpreter", "cobaltstrike"]):
        findings.append(
            _finding(
                "STR090",
                "Known offensive tool names",
                Severity.HIGH,
                "Context",
                "The file references well-known offensive security tooling. This can appear in "
                "training material, but it is a strong contextual signal.",
                ", ".join(credit[:5]),
                22,
                mitre=["T1588.002"],
            )
        )

    return findings


def evaluate_non_pe(path: Path, extension: str) -> list[Finding]:
    findings: list[Finding] = []
    suffix = extension.lower()
    try:
        with path.open("rb") as handle:
            head = handle.read(8 * 1024 * 1024)
    except OSError:
        return findings

    if suffix == ".pdf" or head[:4] == b"%PDF":
        if b"/JavaScript" in head or b"/JS" in head:
            findings.append(
                _finding(
                    "PDF001",
                    "PDF contains JavaScript",
                    Severity.HIGH,
                    "Malicious document",
                    "JavaScript in a PDF can execute when the document is opened. Many benign "
                    "forms use it, but unsolicited PDFs with JavaScript deserve scrutiny.",
                    "found /JavaScript or /JS",
                    32,
                    mitre=["T1204.002"],
                )
            )
        if b"/OpenAction" in head or b"/AA" in head:
            findings.append(
                _finding(
                    "PDF002",
                    "PDF has an automatic action",
                    Severity.MEDIUM,
                    "Malicious document",
                    "The PDF requests an action when opened. Legitimate forms use this, but it is "
                    "also used to launch exploits or URLs.",
                    "found /OpenAction or /AA",
                    16,
                )
            )
        if b"/Launch" in head:
            findings.append(
                _finding(
                    "PDF003",
                    "PDF can launch an external program",
                    Severity.CRITICAL,
                    "Malicious document",
                    "The PDF contains a /Launch action, which can start an external application. "
                    "This is unusual and should be treated as dangerous.",
                    "found /Launch",
                    40,
                    mitre=["T1204.002"],
                    critical=True,
                )
            )
        if b"/EmbeddedFile" in head:
            findings.append(
                _finding(
                    "PDF004",
                    "PDF contains an embedded file",
                    Severity.HIGH,
                    "Malicious document",
                    "Embedded files can hide executables or archives inside what looks like a PDF.",
                    "found /EmbeddedFile",
                    24,
                )
            )
        if b"/Encrypt" in head:
            findings.append(
                _finding(
                    "PDF005",
                    "PDF is encrypted",
                    Severity.LOW,
                    "Malicious document",
                    "Encryption can protect a legitimate document, but it also hides content from "
                    "scanners.",
                    "found /Encrypt",
                    4,
                )
            )

    if suffix in {".zip", ".jar"} or head[:2] == b"PK":
        findings.extend(_evaluate_archive(path, suffix))

    if suffix in {".docm", ".xlsm", ".pptm", ".doc", ".xls", ".ppt"}:
        findings.extend(_evaluate_office(path, suffix, head))

    if suffix in {".js", ".vbs", ".ps1", ".bat", ".cmd", ".hta"}:
        findings.extend(_evaluate_script(path, suffix))

    return findings


def _evaluate_archive(path: Path, suffix: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
    except (zipfile.BadZipFile, OSError):
        return findings

    names = [entry.filename for entry in entries]
    lowered = [name.lower() for name in names]
    executable_entries = [
        name
        for name in names
        if name.lower().endswith((".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx"))
    ]
    script_entries = [
        name
        for name in names
        if name.lower().endswith((".js", ".vbs", ".ps1", ".bat", ".cmd", ".hta", ".jar"))
    ]
    traversal = [
        name
        for name in names
        if name.startswith("/") or ".." in Path(name).parts or re.match(r"^[A-Za-z]:", name)
    ]

    if executable_entries:
        findings.append(
            _finding(
                "ZIP010",
                "Archive contains executable files",
                Severity.HIGH,
                "Archive",
                "The archive contains one or more PE executables. This is normal for software "
                "packages, but unexpected in an email attachment.",
                ", ".join(executable_entries[:8]),
                28,
                mitre=["T1204.002"],
            )
        )
    if script_entries:
        findings.append(
            _finding(
                "ZIP011",
                "Archive contains scripts or nested archives",
                Severity.MEDIUM,
                "Archive",
                "The archive contains script files or another JAR. Scripts are often used as "
                "loader stages.",
                ", ".join(script_entries[:8]),
                14,
            )
        )
    if traversal:
        findings.append(
            _finding(
                "ZIP012",
                "Archive contains unsafe paths",
                Severity.HIGH,
                "Archive",
                "One or more entries use absolute paths or parent-directory traversal. This is a "
                "zip-slip pattern and is not normal in software packages.",
                ", ".join(traversal[:8]),
                26,
                mitre=["T1204.002"],
            )
        )
    if any(name.lower().endswith(tuple(DOUBLE_EXTENSIONS)) for name in names):
        findings.append(
            _finding(
                "ZIP013",
                "Archive contains double-extension filenames",
                Severity.HIGH,
                "Archive",
                "A filename uses a decoy extension followed by an executable extension. This is a "
                "classic social-engineering trick.",
                ", ".join(
                    name for name in names if name.lower().endswith(tuple(DOUBLE_EXTENSIONS))
                )[:300],
                24,
            )
        )
    for entry in entries:
        if entry.compress_size > 0 and entry.file_size / entry.compress_size > 120:
            findings.append(
                _finding(
                    "ZIP014",
                    "Archive has a very high compression ratio",
                    Severity.MEDIUM,
                    "Archive",
                    "A single entry expands more than 120x. This can indicate a zip bomb intended "
                    "to exhaust disk space or scanner resources.",
                    f"{entry.filename}: {entry.file_size:,} -> {entry.compress_size:,} bytes",
                    16,
                )
            )
            break
    if suffix == ".jar" and any(name.endswith(".class") for name in lowered):
        findings.append(
            _finding(
                "ZIP020",
                "Java archive contains compiled classes",
                Severity.INFO,
                "Archive",
                "This is expected for a JAR. Review the manifest and signer before running it.",
                f"{sum(1 for name in lowered if name.endswith('.class'))} class files",
                0,
            )
        )
    return findings


def _evaluate_office(path: Path, suffix: str, head: bytes) -> list[Finding]:
    findings: list[Finding] = []
    lowered = head.lower()
    has_macro = b"vbaproject" in lowered or b"macros" in lowered
    if suffix in {".docm", ".xlsm", ".pptm"}:
        try:
            with zipfile.ZipFile(path) as archive:
                names = [entry.filename.lower() for entry in archive.infolist()]
            has_macro = has_macro or any(
                "vbaproject.bin" in name or name.endswith("vbaproject.bin") for name in names
            )
        except (zipfile.BadZipFile, OSError):
            pass
    if has_macro:
        findings.append(
            _finding(
                "DOC010",
                "Document contains macros",
                Severity.HIGH,
                "Malicious document",
                "Macro-enabled documents can run code when opened. Only enable macros for files "
                "you expected to receive from a trusted source.",
                "VBA project or macro marker found",
                30,
                mitre=["T1204.002", "T1059.005"],
            )
        )
    for marker, title, severity, weight, rule_id in [
        (b"autoopen", "AutoOpen macro entry point", Severity.HIGH, 24, "DOC011"),
        (b"document_open", "Document_Open macro entry point", Severity.HIGH, 24, "DOC012"),
        (b"createobject", "CreateObject automation call", Severity.MEDIUM, 14, "DOC013"),
        (b"shell(", "Shell execution call", Severity.HIGH, 24, "DOC014"),
        (b"http://", "External URL", Severity.MEDIUM, 10, "DOC015"),
        (b"https://", "External URL", Severity.MEDIUM, 10, "DOC016"),
    ]:
        if marker in lowered:
            findings.append(
                _finding(
                    rule_id,
                    title,
                    severity,
                    "Malicious document",
                    "Documents that auto-run code or contact external hosts are a common phishing "
                    "payload. Confirm the sender and enable Protected View.",
                    f"marker: {marker.decode()}",
                    weight,
                    mitre=["T1204.002"],
                )
            )
    return findings


def _evaluate_script(path: Path, suffix: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")[:2_000_000]
    except OSError:
        return findings
    lowered = text.lower()
    patterns = [
        (
            "SCRIPT010",
            "Encoded or obfuscated command",
            Severity.HIGH,
            26,
            ["-enc", "frombase64string", "encodedcommand"],
        ),
        (
            "SCRIPT011",
            "Dynamic code execution",
            Severity.HIGH,
            24,
            ["invoke-expression", "iex", "eval(", "exec("],
        ),
        (
            "SCRIPT012",
            "Remote download",
            Severity.HIGH,
            26,
            ["downloadstring", "downloadfile", "webclient", "invoke-webrequest", "curl "],
        ),
        (
            "SCRIPT013",
            "Persistence command",
            Severity.HIGH,
            22,
            ["schtasks", "currentversion\\run", "reg add"],
        ),
        (
            "SCRIPT014",
            "Defense evasion command",
            Severity.CRITICAL,
            36,
            ["set-mppreference", "vssadmin delete", "bcdedit", "netsh advfirewall"],
        ),
        (
            "SCRIPT015",
            "Shadow copy deletion",
            Severity.CRITICAL,
            38,
            ["vssadmin delete shadows", "wbadmin delete catalog"],
        ),
    ]
    for rule_id, title, severity, weight, needles in patterns:
        hits = [needle for needle in needles if needle in lowered]
        if hits:
            findings.append(
                _finding(
                    rule_id,
                    title,
                    severity,
                    "Script",
                    "The script contains behavior commonly used by droppers, loaders, or ransomware.",
                    ", ".join(hits),
                    weight,
                    mitre=["T1059", "T1204.002"],
                    critical=severity == Severity.CRITICAL,
                )
            )
    return findings


def evaluate_filename(file_name: str) -> list[Finding]:
    findings: list[Finding] = []
    lowered = file_name.lower()
    if lowered.endswith(tuple(DOUBLE_EXTENSIONS)):
        findings.append(
            _finding(
                "NAME010",
                "Double extension in filename",
                Severity.HIGH,
                "Social engineering",
                "The filename uses a document or image extension before an executable extension. "
                "This is a common trick to make a program look like a harmless file.",
                file_name,
                26,
            )
        )
    if re.search(r"[\u202e\u202d\u200f]", file_name):
        findings.append(
            _finding(
                "NAME011",
                "Right-to-left override in filename",
                Severity.HIGH,
                "Social engineering",
                "The filename contains Unicode direction-control characters, which can disguise the "
                "real extension.",
                file_name.encode("unicode_escape").decode("ascii"),
                26,
            )
        )
    return findings


def evaluate_file_type_mismatch(file_name: str, head: bytes) -> list[Finding]:
    findings: list[Finding] = []
    suffix = Path(file_name).suffix.lower()
    expected = {
        ".pdf": b"%PDF",
        ".zip": b"PK",
        ".jar": b"PK",
        ".docm": b"PK",
        ".xlsm": b"PK",
        ".pptm": b"PK",
        ".doc": b"\xd0\xcf\x11\xe0",
        ".xls": b"\xd0\xcf\x11\xe0",
        ".ppt": b"\xd0\xcf\x11\xe0",
    }
    if suffix in expected and not head.startswith(expected[suffix]):
        findings.append(
            _finding(
                "TYPE010",
                "File content does not match its extension",
                Severity.HIGH,
                "File structure",
                f"The file is named as {suffix}, but its header does not match that format. "
                "Attackers often rename executables or archives to bypass filters.",
                f"first bytes: {head[:8].hex(' ')}",
                26,
            )
        )
    if suffix in {".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx"} and not head.startswith(b"MZ"):
        findings.append(
            _finding(
                "TYPE011",
                "Executable extension without an executable header",
                Severity.MEDIUM,
                "File structure",
                "The file has an executable extension but does not start with the MZ marker. It may "
                "be corrupted, a shortcut, or a disguised format.",
                f"first bytes: {head[:8].hex(' ')}",
                14,
            )
        )
    return findings
