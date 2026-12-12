"""Binary exploit-mitigation and hardening auditor (checksec-style analysis)."""

from __future__ import annotations

from typing import Any

from .constants import DF_1_NOW, DF_1_PIE, DF_BIND_NOW, DF_TEXTREL, PF_W, PF_X
from .parser import ELFBinary

CANARY_SYMBOLS = {"__stack_chk_fail", "__stack_chk_guard", "__intel_security_cookie"}


def analyze_mitigations(binary: ELFBinary) -> dict[str, Any]:
    """Audit ELF binary hardening properties and security mitigations."""
    all_symbols = binary.all_symbol_names()
    has_symtab = len(binary.symtab) > 0

    # Dynamic flags inspection
    bind_now = False
    is_pie_flag = False
    textrel = False
    rpath: str | None = None
    runpath: str | None = None

    for entry in binary.dynamic:
        if entry.tag == "DT_BIND_NOW":
            bind_now = True
        elif entry.tag == "DT_TEXTREL":
            textrel = True
        elif entry.tag == "DT_RPATH":
            rpath = entry.value_str
        elif entry.tag == "DT_RUNPATH":
            runpath = entry.value_str
        elif entry.tag == "DT_FLAGS":
            if entry.val & DF_BIND_NOW:
                bind_now = True
            if entry.val & DF_TEXTREL:
                textrel = True
        elif entry.tag == "DT_FLAGS_1":
            if entry.val & DF_1_NOW:
                bind_now = True
            if entry.val & DF_1_PIE:
                is_pie_flag = True

    # 1. NX (Non-Executable Stack)
    gnu_stack = next((p for p in binary.program_headers if p.type == "PT_GNU_STACK"), None)
    if gnu_stack is not None:
        nx_enabled = not bool(gnu_stack.flags_raw & PF_X)
        nx_detail = (
            "Stack is non-executable (PT_GNU_STACK lacks PF_X)"
            if nx_enabled
            else "Executable stack enabled (PT_GNU_STACK has PF_X)"
        )
    else:
        nx_enabled = False
        nx_detail = "No PT_GNU_STACK segment found"

    # 2. PIE (Position Independent Executable)
    e_type = binary.header.elf_type
    has_interp = any(p.type == "PT_INTERP" for p in binary.program_headers)
    if e_type == "ET_DYN":
        if has_interp or is_pie_flag:
            pie_status = "enabled"
            pie_detail = "Position Independent Executable (ET_DYN with PT_INTERP/DF_1_PIE)"
        else:
            pie_status = "dso"
            pie_detail = "Shared object / position-independent code (ET_DYN)"
    elif e_type == "ET_EXEC":
        pie_status = "disabled"
        pie_detail = "Fixed-address executable (ET_EXEC)"
    else:
        pie_status = "not_applicable"
        pie_detail = f"Binary type is {e_type}"

    # 3. RELRO
    has_relro = any(p.type == "PT_GNU_RELRO" for p in binary.program_headers)
    if has_relro and bind_now:
        relro_status = "full"
        relro_detail = "Full RELRO (PT_GNU_RELRO + BIND_NOW)"
    elif has_relro:
        relro_status = "partial"
        relro_detail = "Partial RELRO (PT_GNU_RELRO without BIND_NOW; GOT writable)"
    else:
        relro_status = "none"
        relro_detail = "No PT_GNU_RELRO segment"

    # 4. Stack Canary
    found_canaries = sorted(CANARY_SYMBOLS.intersection(all_symbols))
    canary_enabled = len(found_canaries) > 0
    canary_detail = (
        f"Present ({', '.join(found_canaries)})"
        if canary_enabled
        else "No stack canary symbols detected"
    )

    # 5. FORTIFY_SOURCE
    fortified = sorted(
        sym for sym in all_symbols if sym.endswith("_chk") and sym != "__stack_chk_fail"
    )
    fortify_enabled = len(fortified) > 0
    fortify_detail = (
        f"{len(fortified)} fortified function(s): {', '.join(fortified[:8])}"
        if fortify_enabled
        else "No fortified (*_chk) functions detected"
    )

    # 6. Hardware CFI (Intel CET / AArch64 BTI & PAC)
    props = binary.gnu_properties
    cet_ibt = bool(props.get("x86_ibt"))
    cet_shstk = bool(props.get("x86_shstk"))
    arm_bti = bool(props.get("aarch64_bti"))
    arm_pac = bool(props.get("aarch64_pac"))

    # 7. RWX LOAD segments & insecure RPATH/RUNPATH
    rwx_segments = [
        p.index
        for p in binary.program_headers
        if p.type == "PT_LOAD" and (p.flags_raw & PF_W) and (p.flags_raw & PF_X)
    ]
    insecure_rpath = any(
        val
        and (
            val.startswith(".")
            or ":." in val
            or "::" in val
            or "$ORIGIN" in val
            or "/tmp" in val
        )
        for val in (rpath, runpath)
    )

    # Hardening Score (0 - 100)
    score = 0
    if nx_enabled:
        score += 25
    if pie_status in ("enabled", "dso"):
        score += 25
    if relro_status == "full":
        score += 25
    elif relro_status == "partial":
        score += 12
    if canary_enabled:
        score += 15
    if fortify_enabled:
        score += 10
    if textrel:
        score = max(0, score - 15)
    if insecure_rpath:
        score = max(0, score - 10)
    if rwx_segments:
        score = max(0, score - 20)

    return {
        "score": score,
        "nx": {"enabled": nx_enabled, "detail": nx_detail},
        "pie": {"status": pie_status, "detail": pie_detail},
        "relro": {"status": relro_status, "detail": relro_detail},
        "canary": {"enabled": canary_enabled, "detail": canary_detail},
        "fortify": {
            "enabled": fortify_enabled,
            "functions": fortified[:25],
            "detail": fortify_detail,
        },
        "cet": {"ibt": cet_ibt, "shstk": cet_shstk},
        "aarch64Cfi": {"bti": arm_bti, "pac": arm_pac},
        "stripped": not has_symtab,
        "rpath": rpath,
        "runpath": runpath,
        "insecureRpath": insecure_rpath,
        "textrel": textrel,
        "rwxSegments": rwx_segments,
    }
