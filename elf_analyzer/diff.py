"""Binary patch and variant diffing engine for two ELF binaries."""

from __future__ import annotations

from typing import Any

from .checksec import analyze_mitigations
from .entropy import analyze_entropy
from .parser import ELFBinary, parse_elf
from .strings import analyze_strings


def _section_map(binary: ELFBinary, ent_data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    ent_by_name = {s["name"]: s["entropy"] for s in ent_data.get("sections", [])}
    out: dict[str, dict[str, Any]] = {}
    for sec in binary.sections:
        if sec.type == "SHT_NULL" and not sec.name:
            continue
        key = sec.name or f"<sec#{sec.index}>"
        out[key] = {
            "name": key,
            "type": sec.type,
            "flags": sec.flags,
            "size": sec.size,
            "addr": f"0x{sec.addr:x}",
            "entropy": ent_by_name.get(key, 0.0),
        }
    return out


def diff_elf_binaries(bin_a: ELFBinary, bin_b: ELFBinary) -> dict[str, Any]:
    """Compare two parsed ELF binaries across headers, mitigations, sections, symbols, and IOCs."""
    mit_a = analyze_mitigations(bin_a)
    mit_b = analyze_mitigations(bin_b)
    ent_a = analyze_entropy(bin_a)
    ent_b = analyze_entropy(bin_b)
    str_a = analyze_strings(bin_a)
    str_b = analyze_strings(bin_b)

    # Header deltas
    header_diff = {
        "a": {
            "path": bin_a.path,
            "class": bin_a.header.elf_class,
            "machine": bin_a.header.machine,
            "type": bin_a.header.elf_type,
            "entryPoint": f"0x{bin_a.header.entry_point:x}",
            "fileSize": bin_a.header.file_size,
            "sha256": bin_a.header.sha256,
        },
        "b": {
            "path": bin_b.path,
            "class": bin_b.header.elf_class,
            "machine": bin_b.header.machine,
            "type": bin_b.header.elf_type,
            "entryPoint": f"0x{bin_b.header.entry_point:x}",
            "fileSize": bin_b.header.file_size,
            "sha256": bin_b.header.sha256,
        },
        "identicalHash": bin_a.header.sha256 == bin_b.header.sha256,
        "sizeDelta": bin_b.header.file_size - bin_a.header.file_size,
        "entropyDelta": round(ent_b["overall"] - ent_a["overall"], 4),
    }

    # Mitigation deltas
    mitigation_fields = {
        "nx": (mit_a["nx"]["enabled"], mit_b["nx"]["enabled"]),
        "pie": (mit_a["pie"]["status"], mit_b["pie"]["status"]),
        "relro": (mit_a["relro"]["status"], mit_b["relro"]["status"]),
        "canary": (mit_a["canary"]["enabled"], mit_b["canary"]["enabled"]),
        "fortify": (mit_a["fortify"]["enabled"], mit_b["fortify"]["enabled"]),
        "stripped": (mit_a["stripped"], mit_b["stripped"]),
    }
    mitigation_changes = [
        {"field": k, "before": v[0], "after": v[1]}
        for k, v in mitigation_fields.items()
        if v[0] != v[1]
    ]

    # Section deltas
    sec_a = _section_map(bin_a, ent_a)
    sec_b = _section_map(bin_b, ent_b)
    names_a = set(sec_a)
    names_b = set(sec_b)

    added_sections = [sec_b[n] for n in sorted(names_b - names_a)]
    removed_sections = [sec_a[n] for n in sorted(names_a - names_b)]
    modified_sections = []
    for name in sorted(names_a & names_b):
        sa, sb = sec_a[name], sec_b[name]
        size_delta = sb["size"] - sa["size"]
        ent_delta = round(sb["entropy"] - sa["entropy"], 4)
        if size_delta != 0 or abs(ent_delta) >= 0.01 or sa["flags"] != sb["flags"]:
            modified_sections.append(
                {
                    "name": name,
                    "sizeBefore": sa["size"],
                    "sizeAfter": sb["size"],
                    "sizeDelta": size_delta,
                    "entropyBefore": sa["entropy"],
                    "entropyAfter": sb["entropy"],
                    "entropyDelta": ent_delta,
                    "flagsBefore": sa["flags"],
                    "flagsAfter": sb["flags"],
                }
            )

    # Library & Symbol deltas
    libs_a = set(bin_a.needed_libraries())
    libs_b = set(bin_b.needed_libraries())
    imp_a = set(bin_a.imports())
    imp_b = set(bin_b.imports())
    exp_a = set(bin_a.exports())
    exp_b = set(bin_b.exports())

    # IOC string deltas
    def _ioc_set(s_report: dict[str, Any]) -> set[str]:
        cats = s_report.get("categories", {})
        combined: set[str] = set()
        for key in ("urls", "ips", "commands", "suspiciousApis", "packerSignatures"):
            combined.update(cats.get(key, []))
        return combined

    iocs_a = _ioc_set(str_a)
    iocs_b = _ioc_set(str_b)

    return {
        "headers": header_diff,
        "mitigations": {
            "scoreBefore": mit_a["score"],
            "scoreAfter": mit_b["score"],
            "scoreDelta": mit_b["score"] - mit_a["score"],
            "changes": mitigation_changes,
        },
        "sections": {
            "added": added_sections,
            "removed": removed_sections,
            "modified": modified_sections,
        },
        "libraries": {
            "added": sorted(libs_b - libs_a),
            "removed": sorted(libs_a - libs_b),
        },
        "symbols": {
            "importsAdded": sorted(imp_b - imp_a),
            "importsRemoved": sorted(imp_a - imp_b),
            "exportsAdded": sorted(exp_b - exp_a),
            "exportsRemoved": sorted(exp_a - exp_b),
        },
        "iocs": {
            "added": sorted(iocs_b - iocs_a),
            "removed": sorted(iocs_a - iocs_b),
        },
    }


def diff_binaries(path_a: str, path_b: str) -> dict[str, Any]:
    """Parse and diff two ELF binaries from disk."""
    return diff_elf_binaries(parse_elf(path_a), parse_elf(path_b))
