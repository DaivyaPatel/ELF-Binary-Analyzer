"""Printable ASCII / UTF-16LE string extractor, IOC classifier, vaddr mapper, and hexdump."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .parser import ELFBinary

URL_RE = re.compile(r"https?://[^\s\"'<>\\]{4,180}", re.IGNORECASE)
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
UNIX_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._-]+){2,}")

SUSPICIOUS_COMMANDS = (
    "/bin/sh",
    "/bin/bash",
    "/bin/dash",
    "wget ",
    "curl ",
    "chmod ",
    "chown ",
    "nc ",
    "netcat",
    "socat",
    "mkfifo",
    "iptables",
    "rm -rf",
    "base64",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/ld.so.preload",
)

SENSITIVE_APIS_AND_EVASION = (
    "ptrace",
    "TracerPid",
    "/proc/self/status",
    "/proc/self/maps",
    "LD_PRELOAD",
    "mprotect",
    "execve",
    "system",
    "popen",
    "dlopen",
    "dlsym",
    "socket",
    "connect",
    "bind",
    "listen",
    "accept",
    "setuid",
    "setgid",
    "prctl",
)

PACKER_SIGNATURES = ("UPX!", "UPX0", "UPX1", "UPX2", "MPRESS", "Themida", "ASPack")


@dataclass
class ExtractedString:
    offset: int
    vaddr: int | None
    section: str | None
    encoding: str
    value: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "offset": f"0x{self.offset:x}",
            "offsetInt": self.offset,
            "vaddr": f"0x{self.vaddr:x}" if self.vaddr is not None else None,
            "vaddrInt": self.vaddr,
            "section": self.section,
            "encoding": self.encoding,
            "value": self.value,
        }


def _find_section_for_offset(binary: ELFBinary, offset: int) -> str | None:
    for sec in binary.sections:
        if sec.type != "SHT_NOBITS" and sec.size > 0:
            if sec.offset <= offset < sec.offset + sec.size:
                return sec.name or f"<sec#{sec.index}>"
    return None


def extract_strings(
    binary: ELFBinary,
    min_len: int = 4,
    include_utf16: bool = True,
    max_items: int = 2000,
) -> list[ExtractedString]:
    """Extract ASCII and UTF-16LE strings with section and virtual address mapping."""
    raw = binary.raw
    results: list[ExtractedString] = []
    seen_offsets: set[tuple[int, str]] = set()

    ascii_re = re.compile(rb"[\x20-\x7e]{%d,}" % max(2, min_len))
    for match in ascii_re.finditer(raw):
        off = match.start()
        val = match.group(0).decode("ascii", errors="replace")
        seen_offsets.add((off, "ascii"))
        results.append(
            ExtractedString(
                offset=off,
                vaddr=binary.offset_to_vaddr(off),
                section=_find_section_for_offset(binary, off),
                encoding="ascii",
                value=val,
            )
        )
        if len(results) >= max_items:
            return results

    if include_utf16:
        utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % max(2, min_len))
        for match in utf16_re.finditer(raw):
            off = match.start()
            if (off, "ascii") in seen_offsets:
                continue
            val = match.group(0).decode("utf-16-le", errors="replace")
            results.append(
                ExtractedString(
                    offset=off,
                    vaddr=binary.offset_to_vaddr(off),
                    section=_find_section_for_offset(binary, off),
                    encoding="utf-16le",
                    value=val,
                )
            )
            if len(results) >= max_items:
                break

    results.sort(key=lambda item: item.offset)
    return results


def build_vaddr_string_map(binary: ELFBinary, min_len: int = 4) -> dict[int, str]:
    """Map virtual addresses to extracted string values for disassembler xref annotation."""
    mapping: dict[int, str] = {}
    for item in extract_strings(binary, min_len=min_len, include_utf16=True):
        if item.vaddr is not None:
            mapping[item.vaddr] = item.value
    return mapping


def analyze_strings(
    binary: ELFBinary,
    min_len: int = 4,
    sample_limit: int = 250,
) -> dict[str, Any]:
    """Extract strings and categorize IOCs, commands, APIs, paths, and packer markers."""
    extracted = extract_strings(binary, min_len=min_len)
    sym_names = binary.all_symbol_names()

    urls: list[str] = []
    ips: list[str] = []
    paths: list[str] = []
    commands: list[str] = []
    apis: list[str] = []
    packers: list[str] = []

    seen: dict[str, set[str]] = {
        "urls": set(),
        "ips": set(),
        "paths": set(),
        "commands": set(),
        "apis": set(),
        "packers": set(),
    }

    for entry in extracted:
        text = entry.value
        for u in URL_RE.findall(text):
            if u not in seen["urls"]:
                seen["urls"].add(u)
                urls.append(u)
        for ip in IPV4_RE.findall(text):
            if ip not in seen["ips"]:
                seen["ips"].add(ip)
                ips.append(ip)
        for p in UNIX_PATH_RE.findall(text):
            if p not in seen["paths"]:
                seen["paths"].add(p)
                paths.append(p)

        low = text.lower()
        for cmd in SUSPICIOUS_COMMANDS:
            if cmd.lower() in low and text[:180] not in seen["commands"]:
                seen["commands"].add(text[:180])
                commands.append(text[:180])
                break

        for api in SENSITIVE_APIS_AND_EVASION:
            if api in text and api not in seen["apis"]:
                seen["apis"].add(api)
                apis.append(api)

        for sig in PACKER_SIGNATURES:
            if sig in text and sig not in seen["packers"]:
                seen["packers"].add(sig)
                packers.append(sig)

    for sym in sorted(sym_names):
        if sym in SENSITIVE_APIS_AND_EVASION and sym not in seen["apis"]:
            seen["apis"].add(sym)
            apis.append(sym)

    risk_points = (
        len(urls) * 5
        + len(ips) * 5
        + len(commands) * 8
        + len(apis) * 3
        + len(packers) * 15
    )
    risk_score = min(100, risk_points)
    if risk_score >= 35:
        risk_level = "high"
    elif risk_score >= 15:
        risk_level = "medium"
    else:
        risk_level = "low"

    return {
        "totalExtracted": len(extracted),
        "riskScore": risk_score,
        "riskLevel": risk_level,
        "categories": {
            "urls": urls[:80],
            "ips": ips[:80],
            "filePaths": paths[:100],
            "commands": commands[:80],
            "suspiciousApis": apis[:80],
            "packerSignatures": packers,
        },
        "strings": [item.to_dict() for item in extracted[:sample_limit]],
    }


def format_hexdump(data: bytes, base_addr: int = 0, width: int = 16) -> list[dict[str, str]]:
    """Format raw bytes into hex + ASCII dump rows."""
    rows: list[dict[str, str]] = []
    half = width // 2
    for idx in range(0, len(data), width):
        chunk = data[idx : idx + width]
        left = " ".join(f"{b:02x}" for b in chunk[:half])
        right = " ".join(f"{b:02x}" for b in chunk[half:])
        hex_col = f"{left}  {right}".ljust(width * 3)
        ascii_col = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
        rows.append(
            {
                "addr": f"0x{base_addr + idx:08x}",
                "hex": hex_col.rstrip(),
                "ascii": ascii_col,
            }
        )
    return rows
