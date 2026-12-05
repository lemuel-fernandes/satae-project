"""String and indicator extraction from untrusted files.

Only a bounded prefix/suffix of the file is read. Nothing is executed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

ASCII_STRING_RE = re.compile(rb"[\x20-\x7e]{5,200}")
UTF16_STRING_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,200}")

URL_RE = re.compile(r"https?://[^\s\"'<>]{4,300}", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|ru|cn|top|xyz|info|biz|onion|co|uk|de|br|in)\b",
    re.IGNORECASE,
)
REGISTRY_RE = re.compile(
    r"(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU|HKCC)\\[^\x00\r\n\"']{3,200}",
    re.IGNORECASE,
)
COMMAND_RE = re.compile(
    r"(?:cmd\.exe|powershell(?:\.exe)?|wscript|cscript|mshta|certutil|bitsadmin|"
    r"regsvr32|rundll32|schtasks|wmic|vssadmin|bcdedit|netsh)[^\x00\r\n]{0,160}",
    re.IGNORECASE,
)
BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/])")


@dataclass
class StringIndicators:
    strings: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    registry_keys: list[str] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)
    base64_blobs: int = 0
    sampled_bytes: int = 0

    def to_dict(self) -> dict:
        return {
            "strings": self.strings,
            "urls": self.urls,
            "ips": self.ips,
            "domains": self.domains,
            "registry_keys": self.registry_keys,
            "commands": self.commands,
            "base64_blobs": self.base64_blobs,
            "sampled_bytes": self.sampled_bytes,
        }


def _unique(values: list[str], limit: int) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        value = value.strip("\x00").strip()
        if not value or value in seen:
            continue
        seen.add(value)
        result.append(value)
        if len(result) >= limit:
            break
    return result


def extract_strings(path: Path, sample_limit: int = 4 * 1024 * 1024) -> StringIndicators:
    """Extract bounded ASCII/UTF-16 strings and common indicators."""
    try:
        size = path.stat().st_size
    except OSError:
        return StringIndicators()

    with path.open("rb") as handle:
        prefix = handle.read(sample_limit)
        if size > sample_limit * 2:
            handle.seek(-sample_limit, 2)
            suffix = handle.read(sample_limit)
            data = prefix + b"\n" + suffix
        else:
            handle.seek(0)
            data = handle.read(sample_limit * 2)

    raw_strings: list[str] = []
    for match in ASCII_STRING_RE.finditer(data):
        raw_strings.append(match.group().decode("ascii", errors="ignore"))
    for match in UTF16_STRING_RE.finditer(data):
        decoded = match.group().decode("utf-16-le", errors="ignore")
        if decoded:
            raw_strings.append(decoded)

    strings = _unique(raw_strings, 400)
    joined = "\n".join(strings)
    urls = _unique(URL_RE.findall(joined), 25)
    ips = _unique(
        [
            ip
            for ip in IPV4_RE.findall(joined)
            if all(0 <= int(part) <= 255 for part in ip.split("."))
        ],
        25,
    )
    domains = _unique(
        [domain for domain in DOMAIN_RE.findall(joined) if not IPV4_RE.fullmatch(domain)],
        25,
    )
    registry_keys = _unique(REGISTRY_RE.findall(joined), 25)
    commands = _unique(COMMAND_RE.findall(joined), 25)
    base64_blobs = len(BASE64_RE.findall(joined))

    return StringIndicators(
        strings=strings,
        urls=urls,
        ips=ips,
        domains=domains,
        registry_keys=registry_keys,
        commands=commands,
        base64_blobs=base64_blobs,
        sampled_bytes=len(data),
    )
