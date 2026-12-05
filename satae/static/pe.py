"""Portable Executable (PE) parsing and feature extraction.

The analyzer only reads headers, sections, imports, and embedded strings. It
never loads or executes the file. All parsing is wrapped in defensive error
handling because malformed input is expected in a malware triage workflow.
"""

from __future__ import annotations

import contextlib
import io
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pefile

from satae.static.entropy import shannon_entropy
from satae.static.strings import StringIndicators, extract_strings

# ClaMP was built from these PE header fields. Keeping the same shape lets the
# shipped model score live files without a separate feature translation layer.
CLAMP_FEATURE_COLUMNS: list[str] = [
    "e_cblp",
    "e_cp",
    "e_cparhdr",
    "e_maxalloc",
    "e_sp",
    "e_lfanew",
    "NumberOfSections",
    "CreationYear",
    *[f"FH_char{i}" for i in range(15)],
    "MajorLinkerVersion",
    "MinorLinkerVersion",
    "SizeOfCode",
    "SizeOfInitializedData",
    "SizeOfUninitializedData",
    "AddressOfEntryPoint",
    "BaseOfCode",
    "BaseOfData",
    "ImageBase",
    "SectionAlignment",
    "FileAlignment",
    "MajorOperatingSystemVersion",
    "MinorOperatingSystemVersion",
    "MajorImageVersion",
    "MinorImageVersion",
    "MajorSubsystemVersion",
    "MinorSubsystemVersion",
    "SizeOfImage",
    "SizeOfHeaders",
    "CheckSum",
    "Subsystem",
    *[f"OH_DLLchar{i}" for i in range(11)],
    "SizeOfStackReserve",
    "SizeOfStackCommit",
    "SizeOfHeapReserve",
    "SizeOfHeapCommit",
    "LoaderFlags",
    "sus_sections",
    "non_sus_sections",
    "packer",
    "E_text",
    "E_data",
    "filesize",
    "E_file",
    "fileinfo",
]

PACKER_SECTION_NAMES = {
    "upx0": "UPX",
    "upx1": "UPX",
    "upx2": "UPX",
    ".upx": "UPX",
    ".aspack": "ASPack",
    ".adata": "ASPack",
    ".packed": "Packed",
    ".petite": "Petite",
    ".mpress1": "MPRESS",
    ".mpress2": "MPRESS",
    ".themida": "Themida",
    ".winlice": "WinLicense",
    ".vmp0": "VMProtect",
    ".vmp1": "VMProtect",
    ".enigma1": "Enigma",
    ".enigma2": "Enigma",
    ".nsp0": "nSpack",
    ".nsp1": "nSpack",
    ".pklstb": "PKLite",
    ".taz": "Packed",
    ".charmve": "Packed",
}

SUSPICIOUS_SECTION_NAMES = {
    "upx0",
    "upx1",
    "upx2",
    ".aspack",
    ".adata",
    ".packed",
    ".petite",
    ".mpress1",
    ".mpress2",
    ".themida",
    ".winlice",
    ".vmp0",
    ".vmp1",
    ".enigma1",
    ".enigma2",
    ".nsp0",
    ".nsp1",
    ".pklstb",
}

MACHINE_TYPES = {
    0x014C: "x86",
    0x8664: "x86-64",
    0x01C0: "ARM",
    0x01C4: "ARMv7",
    0xAA64: "ARM64",
    0x0200: "IA64",
}

SUBSYSTEMS = {
    1: "Native",
    2: "Windows GUI",
    3: "Windows console",
    5: "OS/2 console",
    7: "POSIX console",
    9: "Windows CE GUI",
    10: "EFI application",
    11: "EFI boot service driver",
    12: "EFI runtime driver",
    13: "EFI ROM",
    14: "Xbox",
    16: "Windows boot application",
}


@dataclass
class SectionInfo:
    name: str
    virtual_address: int
    virtual_size: int
    raw_size: int
    raw_offset: int
    entropy: float
    characteristics: int
    readable: bool
    writable: bool
    executable: bool

    @property
    def is_suspicious(self) -> bool:
        normalized = self.name.strip().lower()
        return (
            normalized in SUSPICIOUS_SECTION_NAMES
            or self.entropy >= 7.2
            or (self.writable and self.executable)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "virtual_address": self.virtual_address,
            "virtual_size": self.virtual_size,
            "raw_size": self.raw_size,
            "raw_offset": self.raw_offset,
            "entropy": round(self.entropy, 4),
            "characteristics": self.characteristics,
            "readable": self.readable,
            "writable": self.writable,
            "executable": self.executable,
            "suspicious": self.is_suspicious,
        }


@dataclass
class PEInfo:
    is_pe: bool = False
    parse_error: str = ""
    machine: str = ""
    file_type: str = ""
    timestamp: str = ""
    timestamp_anomaly: bool = False
    subsystem: str = ""
    dll_characteristics: int = 0
    characteristics: int = 0
    linker_version: str = ""
    entry_point: int = 0
    image_base: int = 0
    section_alignment: int = 0
    file_alignment: int = 0
    size_of_image: int = 0
    size_of_headers: int = 0
    checksum: int = 0
    num_sections: int = 0
    num_imports: int = 0
    num_exported_functions: int = 0
    has_imports: bool = False
    has_exports: bool = False
    has_resources: bool = False
    has_relocations: bool = False
    has_debug: bool = False
    has_tls: bool = False
    has_rich_header: bool = False
    is_dotnet: bool = False
    overlay_offset: int | None = None
    overlay_size: int = 0
    overlay_entropy: float = 0.0
    overlay_has_embedded_pe: bool = False
    file_entropy: float = 0.0
    file_size: int = 0
    has_signature: bool = False
    signature_parsed: bool = False
    signature_subject: str = ""
    signature_issuer: str = ""
    signature_not_before: str = ""
    signature_not_after: str = ""
    signature_expired: bool = False
    signature_error: str = ""
    packer: bool = False
    packer_name: str = "NoPacker"
    high_entropy_sections: int = 0
    suspicious_sections: int = 0
    entrypoint_outside_sections: bool = False
    entrypoint_section: str = ""
    w_x_sections: int = 0
    sections: list[SectionInfo] = field(default_factory=list)
    imports: dict[str, list[str]] = field(default_factory=dict)
    exports: list[str] = field(default_factory=list)
    strings: StringIndicators = field(default_factory=StringIndicators)
    imphash: str = ""
    feature_vector: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_pe": self.is_pe,
            "parse_error": self.parse_error,
            "machine": self.machine,
            "file_type": self.file_type,
            "timestamp": self.timestamp,
            "timestamp_anomaly": self.timestamp_anomaly,
            "subsystem": self.subsystem,
            "dll_characteristics": self.dll_characteristics,
            "characteristics": self.characteristics,
            "linker_version": self.linker_version,
            "entry_point": self.entry_point,
            "image_base": self.image_base,
            "section_alignment": self.section_alignment,
            "file_alignment": self.file_alignment,
            "size_of_image": self.size_of_image,
            "size_of_headers": self.size_of_headers,
            "checksum": self.checksum,
            "num_sections": self.num_sections,
            "num_imports": self.num_imports,
            "num_exported_functions": self.num_exported_functions,
            "has_imports": self.has_imports,
            "has_exports": self.has_exports,
            "has_resources": self.has_resources,
            "has_relocations": self.has_relocations,
            "has_debug": self.has_debug,
            "has_tls": self.has_tls,
            "has_rich_header": self.has_rich_header,
            "is_dotnet": self.is_dotnet,
            "overlay_offset": self.overlay_offset,
            "overlay_size": self.overlay_size,
            "overlay_entropy": round(self.overlay_entropy, 4),
            "overlay_has_embedded_pe": self.overlay_has_embedded_pe,
            "file_entropy": round(self.file_entropy, 4),
            "file_size": self.file_size,
            "has_signature": self.has_signature,
            "signature_parsed": self.signature_parsed,
            "signature_subject": self.signature_subject,
            "signature_issuer": self.signature_issuer,
            "signature_not_before": self.signature_not_before,
            "signature_not_after": self.signature_not_after,
            "signature_expired": self.signature_expired,
            "signature_error": self.signature_error,
            "packer": self.packer,
            "packer_name": self.packer_name,
            "high_entropy_sections": self.high_entropy_sections,
            "suspicious_sections": self.suspicious_sections,
            "entrypoint_outside_sections": self.entrypoint_outside_sections,
            "entrypoint_section": self.entrypoint_section,
            "w_x_sections": self.w_x_sections,
            "sections": [section.to_dict() for section in self.sections],
            "imports": self.imports,
            "exports": self.exports[:100],
            "strings": self.strings.to_dict(),
            "imphash": self.imphash,
            "feature_vector": self.feature_vector,
        }


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _read_at(path: Path, offset: int, size: int) -> bytes:
    if offset < 0 or size <= 0:
        return b""
    try:
        with path.open("rb") as handle:
            handle.seek(offset)
            return handle.read(size)
    except OSError:
        return b""


def _section_entropy(path: Path, section: Any, limit: int = 4 * 1024 * 1024) -> float:
    raw_size = _safe_int(getattr(section, "SizeOfRawData", 0))
    raw_offset = _safe_int(getattr(section, "PointerToRawData", 0))
    if raw_size <= 0:
        return 0.0
    data = _read_at(path, raw_offset, min(raw_size, limit))
    return shannon_entropy(data)


def _section_name(section: Any) -> str:
    raw = getattr(section, "Name", b"")
    if isinstance(raw, bytes):
        return raw.rstrip(b"\x00").decode("ascii", errors="ignore")
    return str(raw).rstrip("\x00")


def _detect_packer(sections: list[SectionInfo]) -> tuple[bool, str]:
    names = {section.name.strip().lower() for section in sections}
    for name, packer in PACKER_SECTION_NAMES.items():
        if name in names:
            return True, packer
    high_entropy = sum(1 for section in sections if section.entropy >= 7.2)
    if high_entropy >= 2:
        return True, "High-entropy sections (possibly packed)"
    if high_entropy == 1 and len(sections) <= 4:
        return True, "High-entropy section (possibly packed)"
    return False, "NoPacker"


def _parse_signature(pe: pefile.PE, path: Path) -> dict[str, Any]:
    result = {
        "has_signature": False,
        "parsed": False,
        "subject": "",
        "issuer": "",
        "not_before": "",
        "not_after": "",
        "expired": False,
        "error": "",
    }
    try:
        directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        ]
        if directory.VirtualAddress == 0 or directory.Size == 0:
            return result
        result["has_signature"] = True
        blob = _read_at(path, int(directory.VirtualAddress), min(int(directory.Size), 1024 * 1024))
        if len(blob) < 8:
            result["error"] = "security directory is too small"
            return result
        length, _revision, _cert_type = struct.unpack_from("<IHH", blob, 0)
        certificate = blob[8 : min(length, len(blob))]
        from cryptography.hazmat.primitives.serialization import pkcs7

        certificates = pkcs7.load_der_pkcs7_certificates(certificate)
        if not certificates:
            result["error"] = "no certificates found in signature"
            return result
        leaf = certificates[0]
        result.update(
            {
                "parsed": True,
                "subject": leaf.subject.rfc4514_string(),
                "issuer": leaf.issuer.rfc4514_string(),
                "not_before": leaf.not_valid_before_utc.isoformat()
                if hasattr(leaf, "not_valid_before_utc")
                else leaf.not_valid_before.isoformat(),
                "not_after": leaf.not_valid_after_utc.isoformat()
                if hasattr(leaf, "not_valid_after_utc")
                else leaf.not_valid_after.isoformat(),
            }
        )
        now = datetime.now(timezone.utc)
        not_after = (
            leaf.not_valid_after_utc
            if hasattr(leaf, "not_valid_after_utc")
            else leaf.not_valid_after.replace(tzinfo=timezone.utc)
        )
        result["expired"] = not_after < now
    except Exception as exc:  # pragma: no cover - depends on malformed certificates
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


def _build_feature_vector(
    pe: pefile.PE,
    sections: list[SectionInfo],
    file_size: int,
    file_entropy: float,
    packer: bool,
) -> dict[str, float]:
    dos = pe.DOS_HEADER
    fh = pe.FILE_HEADER
    optional = pe.OPTIONAL_HEADER
    timestamp = _safe_int(getattr(fh, "TimeDateStamp", 0))
    try:
        year = datetime.fromtimestamp(timestamp, tz=timezone.utc).year
        creation_year = 1 if year >= 2000 else 0
    except (OverflowError, OSError, ValueError):
        creation_year = 0

    section_entropies = {}
    for section in sections:
        section_entropies[section.name.lower()] = section.entropy

    features: dict[str, float] = {
        "e_cblp": _safe_int(getattr(dos, "e_cblp", 0)),
        "e_cp": _safe_int(getattr(dos, "e_cp", 0)),
        "e_cparhdr": _safe_int(getattr(dos, "e_cparhdr", 0)),
        "e_maxalloc": _safe_int(getattr(dos, "e_maxalloc", 0)),
        "e_sp": _safe_int(getattr(dos, "e_sp", 0)),
        "e_lfanew": _safe_int(getattr(dos, "e_lfanew", 0)),
        "NumberOfSections": _safe_int(getattr(fh, "NumberOfSections", 0)),
        "CreationYear": creation_year,
        "MajorLinkerVersion": _safe_int(getattr(optional, "MajorLinkerVersion", 0)),
        "MinorLinkerVersion": _safe_int(getattr(optional, "MinorLinkerVersion", 0)),
        "SizeOfCode": _safe_int(getattr(optional, "SizeOfCode", 0)),
        "SizeOfInitializedData": _safe_int(getattr(optional, "SizeOfInitializedData", 0)),
        "SizeOfUninitializedData": _safe_int(getattr(optional, "SizeOfUninitializedData", 0)),
        "AddressOfEntryPoint": _safe_int(getattr(optional, "AddressOfEntryPoint", 0)),
        "BaseOfCode": _safe_int(getattr(optional, "BaseOfCode", 0)),
        "BaseOfData": _safe_int(getattr(optional, "BaseOfData", 0)),
        "ImageBase": _safe_int(getattr(optional, "ImageBase", 0)),
        "SectionAlignment": _safe_int(getattr(optional, "SectionAlignment", 0)),
        "FileAlignment": _safe_int(getattr(optional, "FileAlignment", 0)),
        "MajorOperatingSystemVersion": _safe_int(
            getattr(optional, "MajorOperatingSystemVersion", 0)
        ),
        "MinorOperatingSystemVersion": _safe_int(
            getattr(optional, "MinorOperatingSystemVersion", 0)
        ),
        "MajorImageVersion": _safe_int(getattr(optional, "MajorImageVersion", 0)),
        "MinorImageVersion": _safe_int(getattr(optional, "MinorImageVersion", 0)),
        "MajorSubsystemVersion": _safe_int(getattr(optional, "MajorSubsystemVersion", 0)),
        "MinorSubsystemVersion": _safe_int(getattr(optional, "MinorSubsystemVersion", 0)),
        "SizeOfImage": _safe_int(getattr(optional, "SizeOfImage", 0)),
        "SizeOfHeaders": _safe_int(getattr(optional, "SizeOfHeaders", 0)),
        "CheckSum": _safe_int(getattr(optional, "CheckSum", 0)),
        "Subsystem": _safe_int(getattr(optional, "Subsystem", 0)),
        "SizeOfStackReserve": _safe_int(getattr(optional, "SizeOfStackReserve", 0)),
        "SizeOfStackCommit": _safe_int(getattr(optional, "SizeOfStackCommit", 0)),
        "SizeOfHeapReserve": _safe_int(getattr(optional, "SizeOfHeapReserve", 0)),
        "SizeOfHeapCommit": _safe_int(getattr(optional, "SizeOfHeapCommit", 0)),
        "LoaderFlags": _safe_int(getattr(optional, "LoaderFlags", 0)),
        "sus_sections": sum(1 for section in sections if section.is_suspicious),
        "non_sus_sections": sum(1 for section in sections if not section.is_suspicious),
        "packer": int(packer),
        "E_text": section_entropies.get(".text", 0.0),
        "E_data": section_entropies.get(".data", 0.0),
        "filesize": file_size,
        "E_file": file_entropy,
        "fileinfo": 1,
    }

    characteristics = _safe_int(getattr(fh, "Characteristics", 0))
    for index in range(15):
        features[f"FH_char{index}"] = float((characteristics >> index) & 1)

    dll_characteristics = _safe_int(getattr(optional, "DllCharacteristics", 0))
    for index in range(11):
        features[f"OH_DLLchar{index}"] = float((dll_characteristics >> index) & 1)

    # Unknown keys are filled with zero for a stable model input shape.
    return {name: float(features.get(name, 0.0)) for name in CLAMP_FEATURE_COLUMNS}


def extract_pe_info(path: Path) -> PEInfo:
    """Parse a PE file and return normalized static features."""
    info = PEInfo()
    try:
        info.file_size = path.stat().st_size
        with path.open("rb") as handle:
            head = handle.read(min(info.file_size, 8 * 1024 * 1024))
        info.file_entropy = shannon_entropy(head)
        info.strings = extract_strings(path)
    except OSError as exc:
        info.parse_error = f"file could not be read: {exc}"
        return info

    if len(head) < 64 or head[:2] != b"MZ":
        info.parse_error = "missing DOS MZ signature"
        return info

    pe: pefile.PE | None = None
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            pe = pefile.PE(str(path), fast_load=False)
    except Exception as exc:
        info.parse_error = f"{type(exc).__name__}: {exc}"
        return info

    try:
        info.is_pe = True
        info.machine = MACHINE_TYPES.get(
            _safe_int(getattr(pe.FILE_HEADER, "Machine", 0)), "Unknown"
        )
        characteristics = _safe_int(getattr(pe.FILE_HEADER, "Characteristics", 0))
        info.characteristics = characteristics
        info.file_type = "DLL" if characteristics & 0x2000 else "Executable"
        if _safe_int(getattr(pe.OPTIONAL_HEADER, "Magic", 0)) == 0x20B:
            info.file_type += " (PE32+)"
        else:
            info.file_type += " (PE32)"

        timestamp = _safe_int(getattr(pe.FILE_HEADER, "TimeDateStamp", 0))
        if timestamp:
            try:
                compiled = datetime.fromtimestamp(timestamp, tz=timezone.utc)
                info.timestamp = compiled.isoformat()
                now = datetime.now(timezone.utc)
                info.timestamp_anomaly = compiled.year < 1990 or compiled > now.replace(
                    microsecond=0
                ) + __import__("datetime").timedelta(days=1)
            except (OverflowError, OSError, ValueError):
                info.timestamp_anomaly = True
        else:
            info.timestamp_anomaly = True

        optional = pe.OPTIONAL_HEADER
        info.subsystem = SUBSYSTEMS.get(_safe_int(getattr(optional, "Subsystem", 0)), "Unknown")
        info.dll_characteristics = _safe_int(getattr(optional, "DllCharacteristics", 0))
        info.linker_version = (
            f"{_safe_int(getattr(optional, 'MajorLinkerVersion', 0))}."
            f"{_safe_int(getattr(optional, 'MinorLinkerVersion', 0))}"
        )
        info.entry_point = _safe_int(getattr(optional, "AddressOfEntryPoint", 0))
        info.image_base = _safe_int(getattr(optional, "ImageBase", 0))
        info.section_alignment = _safe_int(getattr(optional, "SectionAlignment", 0))
        info.file_alignment = _safe_int(getattr(optional, "FileAlignment", 0))
        info.size_of_image = _safe_int(getattr(optional, "SizeOfImage", 0))
        info.size_of_headers = _safe_int(getattr(optional, "SizeOfHeaders", 0))
        info.checksum = _safe_int(getattr(optional, "CheckSum", 0))

        for section in getattr(pe, "sections", []) or []:
            section_chars = _safe_int(getattr(section, "Characteristics", 0))
            info.sections.append(
                SectionInfo(
                    name=_section_name(section),
                    virtual_address=_safe_int(getattr(section, "VirtualAddress", 0)),
                    virtual_size=_safe_int(getattr(section, "Misc_VirtualSize", 0)),
                    raw_size=_safe_int(getattr(section, "SizeOfRawData", 0)),
                    raw_offset=_safe_int(getattr(section, "PointerToRawData", 0)),
                    entropy=_section_entropy(path, section),
                    characteristics=section_chars,
                    readable=bool(section_chars & 0x40000000),
                    writable=bool(section_chars & 0x80000000),
                    executable=bool(section_chars & 0x20000000),
                )
            )

        info.num_sections = len(info.sections)
        info.high_entropy_sections = sum(1 for section in info.sections if section.entropy >= 7.2)
        info.w_x_sections = sum(
            1 for section in info.sections if section.writable and section.executable
        )
        info.suspicious_sections = sum(1 for section in info.sections if section.is_suspicious)

        entry = info.entry_point
        for section in info.sections:
            end = section.virtual_address + max(section.virtual_size, section.raw_size)
            if section.virtual_address <= entry < end:
                info.entrypoint_section = section.name
                break
        info.entrypoint_outside_sections = bool(
            info.sections and entry and not info.entrypoint_section
        )

        info.packer, info.packer_name = _detect_packer(info.sections)

        try:
            for entry_import in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
                dll = getattr(entry_import, "dll", b"").decode("ascii", errors="ignore")
                names: list[str] = []
                for imported in getattr(entry_import, "imports", []) or []:
                    name = getattr(imported, "name", None)
                    if name:
                        names.append(name.decode("ascii", errors="ignore"))
                    else:
                        names.append(f"ordinal_{_safe_int(getattr(imported, 'ordinal', 0))}")
                info.imports[dll] = names
            info.num_imports = sum(len(names) for names in info.imports.values())
            info.has_imports = bool(info.imports)
        except Exception:
            info.imports = {}

        try:
            export_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
            if export_dir is not None:
                for symbol in getattr(export_dir, "symbols", []) or []:
                    name = getattr(symbol, "name", None)
                    if name:
                        info.exports.append(name.decode("ascii", errors="ignore"))
            info.has_exports = bool(info.exports)
            info.num_exported_functions = len(info.exports)
        except Exception:
            info.exports = []

        info.has_resources = hasattr(pe, "DIRECTORY_ENTRY_RESOURCE")
        info.has_relocations = hasattr(pe, "DIRECTORY_ENTRY_BASERELOC")
        info.has_debug = hasattr(pe, "DIRECTORY_ENTRY_DEBUG")
        info.has_tls = hasattr(pe, "DIRECTORY_ENTRY_TLS")
        info.has_rich_header = b"Rich" in head[:0x1000]

        try:
            com_directory = optional.DATA_DIRECTORY[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]
            ]
            info.is_dotnet = _safe_int(com_directory.Size) > 0
        except Exception:
            info.is_dotnet = False

        try:
            overlay_offset = pe.get_overlay_data_start_offset()
            if overlay_offset:
                try:
                    security_dir = optional.DATA_DIRECTORY[
                        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
                    ]
                    certificate_offset = _safe_int(security_dir.VirtualAddress)
                    certificate_size = _safe_int(security_dir.Size)
                except Exception:
                    certificate_offset = 0
                    certificate_size = 0
                end = info.file_size
                if (
                    certificate_offset
                    and certificate_size
                    and overlay_offset <= certificate_offset < info.file_size
                ):
                    # Authenticode certificates live at the end of the file and
                    # have high entropy. They are not an overlay payload.
                    end = certificate_offset
                if end > overlay_offset:
                    overlay = _read_at(
                        path, overlay_offset, min(end - overlay_offset, 8 * 1024 * 1024)
                    )
                    info.overlay_offset = overlay_offset
                    info.overlay_size = max(end - overlay_offset, 0)
                    info.overlay_entropy = shannon_entropy(overlay)
                    info.overlay_has_embedded_pe = b"MZ" in overlay[:2] or b"MZ" in overlay[:4096]
        except Exception:
            pass

        signature = _parse_signature(pe, path)
        info.has_signature = signature["has_signature"]
        info.signature_parsed = signature["parsed"]
        info.signature_subject = signature["subject"]
        info.signature_issuer = signature["issuer"]
        info.signature_not_before = signature["not_before"]
        info.signature_not_after = signature["not_after"]
        info.signature_expired = signature["expired"]
        info.signature_error = signature["error"]

        try:
            info.imphash = pe.get_imphash()
        except Exception:
            info.imphash = ""

        info.feature_vector = _build_feature_vector(
            pe, info.sections, info.file_size, info.file_entropy, info.packer
        )
        return info
    except Exception as exc:
        info.parse_error = f"{type(exc).__name__}: {exc}"
        return info
    finally:
        try:
            pe.close()
        except Exception:
            pass
