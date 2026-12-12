"""Unified static ELF report builder and JSON / Markdown exporters."""

from __future__ import annotations

import json
import os
from typing import Any

from .checksec import analyze_mitigations
from .entropy import analyze_entropy
from .parser import ELFBinary, parse_elf
from .strings import analyze_strings


def build_report(binary: ELFBinary) -> dict[str, Any]:
    """Build a complete static analysis report from a parsed ELFBinary."""
    mitigations = analyze_mitigations(binary)
    entropy = analyze_entropy(binary)
    strings_report = analyze_strings(binary)

    sec_entropies = {s["name"]: s["entropy"] for s in entropy.get("sections", [])}
    sections = []
    for sec in binary.sections:
        sec_dict = sec.to_dict()
        key = sec.name or f"<sec#{sec.index}>"
        sec_dict["entropy"] = sec_entropies.get(key, 0.0)
        sections.append(sec_dict)

    return {
        "filename": os.path.basename(binary.path),
        "path": os.path.abspath(binary.path),
        "interpreter": binary.interpreter,
        "elfHeader": binary.header.to_dict(),
        "programHeaders": [p.to_dict() for p in binary.program_headers],
        "sections": sections,
        "dynamic": [d.to_dict() for d in binary.dynamic],
        "notes": binary.notes,
        "symbols": {
            "stripped": mitigations["stripped"],
            "neededLibraries": binary.needed_libraries(),
            "imports": binary.imports(),
            "exports": binary.exports(),
            "dynamic": [s.to_dict() for s in binary.dynsym[:500]],
            "symtab": [s.to_dict() for s in binary.symtab[:500]],
            "relocations": [r.to_dict() for r in binary.relocations[:500]],
        },
        "mitigations": mitigations,
        "entropy": entropy,
        "suspiciousStrings": strings_report,
        "anomalies": binary.anomalies,
    }


def analyze_binary(file_path: str) -> dict[str, Any]:
    """Parse an ELF binary from disk and return its full static analysis report."""
    return build_report(parse_elf(file_path))


def report_to_json(report: dict[str, Any]) -> str:
    """Serialize an analysis report as formatted JSON."""
    return json.dumps(report, indent=2)


def report_to_markdown(report: dict[str, Any]) -> str:
    """Render an analysis report as a Markdown reverse-engineering summary."""
    hdr = report["elfHeader"]
    mit = report["mitigations"]
    ent = report["entropy"]
    strs = report["suspiciousStrings"]
    cats = strs["categories"]

    lines = [
        f"# ELF Static Analysis Report: `{report['filename']}`",
        "",
        "## Overview",
        f"- **Architecture:** `{hdr['class']}` / `{hdr['machine']}` / `{hdr['data']}`",
        f"- **Type:** `{hdr['type']}`",
        f"- **Entry Point:** `{hdr['entryPoint']}`",
        f"- **File Size:** {hdr['fileSize']} bytes",
        f"- **SHA-256:** `{hdr['sha256']}`",
        f"- **Hardening Score:** **{mit['score']}/100**",
        f"- **Overall Entropy:** `{ent['overall']:.4f}` ({ent['classification']}) `{ent['sparkline']}`",
        f"- **IOC Risk Level:** **{strs['riskLevel'].upper()}** (score: {strs['riskScore']}/100)",
        "",
        "## Exploit Mitigations (checksec)",
        f"- **NX:** {'Enabled' if mit['nx']['enabled'] else 'Disabled'} — {mit['nx']['detail']}",
        f"- **PIE:** `{mit['pie']['status']}` — {mit['pie']['detail']}",
        f"- **RELRO:** `{mit['relro']['status']}` — {mit['relro']['detail']}",
        f"- **Stack Canary:** {'Present' if mit['canary']['enabled'] else 'Not Found'}",
        f"- **FORTIFY_SOURCE:** {'Detected' if mit['fortify']['enabled'] else 'None'}",
        f"- **Stripped:** {'Yes' if mit['stripped'] else 'No'}",
        "",
        "## Sections",
        "| Index | Name | Type | Flags | Addr | Size | Entropy |",
        "|---:|---|---|---|---|---:|---:|",
    ]

    for sec in report["sections"]:
        lines.append(
            f"| {sec['index']} | `{sec['name'] or '<null>'}` | `{sec['type']}` | `{sec['flags']}` | `{sec['addr']}` | {sec['size']} | {sec['entropy']:.2f} |"
        )

    lines.extend(
        [
            "",
            "## Shared Libraries (`DT_NEEDED`)",
            ", ".join(f"`{lib}`" for lib in report["symbols"]["neededLibraries"]) or "_None_",
            "",
            "## Suspicious IOCs",
            f"- **URLs:** {', '.join(f'`{u}`' for u in cats['urls']) or '_None_'}",
            f"- **IPs:** {', '.join(f'`{ip}`' for ip in cats['ips']) or '_None_'}",
            f"- **Commands:** {', '.join(f'`{c}`' for c in cats['commands']) or '_None_'}",
            f"- **Sensitive APIs:** {', '.join(f'`{a}`' for a in cats['suspiciousApis']) or '_None_'}",
        ]
    )

    if report["anomalies"]:
        lines.extend(["", "## Structural Anomalies"])
        for anomaly in report["anomalies"]:
            lines.append(f"- {anomaly}")

    return "\n".join(lines) + "\n"
