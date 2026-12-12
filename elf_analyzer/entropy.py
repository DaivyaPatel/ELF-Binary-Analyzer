"""Shannon entropy, chi-square randomness, packer heuristics, and overlay scanner."""

from __future__ import annotations

import math
from collections import Counter
from typing import Any

from .parser import ELFBinary

PACKED_THRESHOLD = 7.0
ENTROPY_WINDOWS = 64
SPARK_CHARS = "▁▂▃▄▅▆▇█"


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte [0.0, 8.0]."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def chi_square_uniformity(data: bytes) -> float:
    """Compute Pearson's chi-square statistic against a uniform byte distribution.

    Lower values (~180-330 on large buffers) indicate near-uniform random/encrypted data.
    """
    if len(data) < 256:
        return 0.0
    expected = len(data) / 256.0
    counts = Counter(data)
    chi2 = sum(((counts.get(b, 0) - expected) ** 2) / expected for b in range(256))
    return round(chi2, 2)


def classify_entropy(value: float) -> str:
    if value >= PACKED_THRESHOLD:
        return "packed_or_encrypted"
    if value >= 6.2:
        return "high"
    if value >= 3.0:
        return "normal"
    return "low"


def build_sparkline(values: list[float]) -> str:
    if not values:
        return ""
    chars = []
    for val in values:
        idx = min(len(SPARK_CHARS) - 1, max(0, int((val / 8.0) * (len(SPARK_CHARS) - 1))))
        chars.append(SPARK_CHARS[idx])
    return "".join(chars)


def detect_overlay(binary: ELFBinary) -> dict[str, Any]:
    """Detect data appended past the end of all ELF headers, segments, and sections."""
    max_mapped_end = binary.header.ehsize

    if binary.header.phoff and binary.header.phnum:
        ph_end = binary.header.phoff + binary.header.phnum * binary.header.phentsize
        max_mapped_end = max(max_mapped_end, ph_end)
    if binary.header.shoff and binary.header.shnum:
        sh_end = binary.header.shoff + binary.header.shnum * binary.header.shentsize
        max_mapped_end = max(max_mapped_end, sh_end)

    for ph in binary.program_headers:
        if ph.filesz > 0:
            max_mapped_end = max(max_mapped_end, ph.offset + ph.filesz)
    for sec in binary.sections:
        if sec.type != "SHT_NOBITS" and sec.size > 0:
            max_mapped_end = max(max_mapped_end, sec.offset + sec.size)

    total_size = len(binary.raw)
    if total_size > max_mapped_end:
        overlay_bytes = binary.raw[max_mapped_end:]
        return {
            "present": True,
            "offset": max_mapped_end,
            "offsetHex": f"0x{max_mapped_end:x}",
            "size": len(overlay_bytes),
            "entropy": shannon_entropy(overlay_bytes),
        }
    return {"present": False, "offset": None, "offsetHex": None, "size": 0, "entropy": 0.0}


def analyze_entropy(binary: ELFBinary, window_count: int = ENTROPY_WINDOWS) -> dict[str, Any]:
    """Profile file-wide, per-section, sliding-window entropy and packing heuristics."""
    raw = binary.raw
    overall = shannon_entropy(raw)
    chi2 = chi_square_uniformity(raw)

    section_profiles: list[dict[str, Any]] = []
    for sec in binary.sections:
        sec_bytes = binary.read_section(sec)
        sec_ent = shannon_entropy(sec_bytes)
        if sec.size == 0 and sec.type == "SHT_NULL":
            continue
        section_profiles.append(
            {
                "name": sec.name or f"<sec#{sec.index}>",
                "type": sec.type,
                "flags": sec.flags,
                "offset": f"0x{sec.offset:x}",
                "size": sec.size,
                "entropy": sec_ent,
                "packed": sec_ent >= PACKED_THRESHOLD and sec.size >= 256,
                "classification": classify_entropy(sec_ent),
            }
        )

    windows: list[dict[str, Any]] = []
    if raw:
        chunk_size = max(128, math.ceil(len(raw) / max(1, window_count)))
        for off in range(0, len(raw), chunk_size):
            chunk = raw[off : off + chunk_size]
            windows.append(
                {
                    "offset": off,
                    "offsetHex": f"0x{off:x}",
                    "size": len(chunk),
                    "entropy": shannon_entropy(chunk),
                }
            )

    overlay = detect_overlay(binary)

    reasons: list[str] = []
    if overall >= 7.1:
        reasons.append(f"High overall binary entropy ({overall:.2f} bits/byte)")
    for sp in section_profiles:
        if sp["packed"]:
            reasons.append(
                f"Section {sp['name']} exceeds packed threshold ({sp['entropy']:.2f} >= {PACKED_THRESHOLD})"
            )
        upper_name = sp["name"].upper()
        if any(sig in upper_name for sig in ("UPX", "MPRESS", "PACK", "ASPACK")):
            reasons.append(f"Packer-like section name detected: {sp['name']}")
    if overlay["present"] and overlay["size"] >= 64:
        reasons.append(
            f"Trailing overlay detected at {overlay['offsetHex']} ({overlay['size']} bytes, entropy {overlay['entropy']:.2f})"
        )

    sparkline = build_sparkline([w["entropy"] for w in windows])

    return {
        "overall": overall,
        "chiSquare": chi2,
        "classification": classify_entropy(overall),
        "packingSuspected": len(reasons) > 0,
        "packingReasons": reasons,
        "sparkline": sparkline,
        "overlay": overlay,
        "sections": section_profiles,
        "windows": windows,
    }
