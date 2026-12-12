"""Disassembler (Capstone + native x86/x86-64 fallback), symbol/string xrefs, and CFG builder."""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from typing import Any

import networkx as nx

from .parser import ELFBinary
from .strings import build_vaddr_string_map

try:
    import capstone  # type: ignore
except ImportError:
    capstone = None

REG64 = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
]
REG32 = [
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
    "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
]
JCC_NAMES = [
    "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja",
    "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg",
]
ALU_OPS = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"]
HEX_ADDR_RE = re.compile(r"0x([0-9a-fA-F]+)")


@dataclass
class DisasmInstruction:
    addr: int
    raw_bytes: bytes
    mnemonic: str
    op_str: str
    target_addr: int | None = None
    xref_addr: int | None = None
    comment: str | None = None
    is_ret: bool = False
    is_uncond_jump: bool = False
    is_cond_jump: bool = False
    is_call: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "addr": f"0x{self.addr:x}",
            "bytes": self.raw_bytes.hex(" "),
            "mnemonic": self.mnemonic,
            "opStr": self.op_str,
            "targetAddr": f"0x{self.target_addr:x}" if self.target_addr is not None else None,
            "xrefAddr": f"0x{self.xref_addr:x}" if self.xref_addr is not None else None,
            "comment": self.comment,
        }


@dataclass
class BasicBlock:
    start_addr: int
    end_addr: int
    instructions: list[DisasmInstruction] = field(default_factory=list)
    edges: list[tuple[int, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": f"0x{self.start_addr:x}",
            "startAddr": f"0x{self.start_addr:x}",
            "endAddr": f"0x{self.end_addr:x}",
            "instructions": [i.to_dict() for i in self.instructions],
            "edges": [{"target": f"0x{t:x}", "kind": k} for t, k in self.edges],
        }


def _modrm_extra_len(code: bytes, pos: int, is_64: bool) -> tuple[int, int, int, int, int | None]:
    """Parse ModR/M (+ optional SIB + disp) starting at pos.

    Returns: (total_extra_bytes, mod, reg, rm, rip_disp32)
    """
    if pos >= len(code):
        return (0, 0, 0, 0, None)
    modrm = code[pos]
    mod = (modrm >> 6) & 0x3
    reg = (modrm >> 3) & 0x7
    rm = modrm & 0x7
    extra = 1
    rip_disp = None

    if mod != 3 and rm == 4:
        extra += 1  # SIB byte

    if mod == 0 and rm == 5:
        if pos + extra + 4 <= len(code):
            disp = struct.unpack_from("<i", code, pos + extra)[0]
            if is_64:
                rip_disp = disp
            extra += 4
    elif mod == 1:
        extra += 1
    elif mod == 2:
        extra += 4

    return (extra, mod, reg, rm, rip_disp)


def _format_modrm_rm(
    code: bytes,
    pos: int,
    mod: int,
    rm: int,
    rex_b: int,
    is_64: bool,
    instr_end_addr: int,
    regs: list[str],
) -> tuple[str, int | None]:
    idx = rm | (8 if (is_64 and rex_b) else 0)
    if mod == 3:
        return (regs[idx], None)
    if mod == 0 and rm == 5:
        if pos + 5 <= len(code):
            disp = struct.unpack_from("<i", code, pos + 1)[0]
            if is_64:
                target = instr_end_addr + disp
                return (f"[rip + 0x{target:x}]", target)
            return (f"[0x{disp & 0xFFFFFFFF:x}]", disp & 0xFFFFFFFF)
    base_name = regs[idx] if rm != 4 else ("rsp" if is_64 else "esp")
    if mod == 0:
        return (f"[{base_name}]", None)
    if mod == 1 and pos + 2 <= len(code):
        disp_off = pos + (2 if rm == 4 else 1)
        if disp_off < len(code):
            disp8 = struct.unpack_from("<b", code, disp_off)[0]
            sign = "+" if disp8 >= 0 else "-"
            return (f"[{base_name} {sign} 0x{abs(disp8):x}]", None)
    if mod == 2:
        disp_off = pos + (2 if rm == 4 else 1)
        if disp_off + 4 <= len(code):
            disp32 = struct.unpack_from("<i", code, disp_off)[0]
            sign = "+" if disp32 >= 0 else "-"
            return (f"[{base_name} {sign} 0x{abs(disp32):x}]", None)
    return (f"[{base_name}]", None)


def _decode_x86_native(code: bytes, base_addr: int, bits: int, max_count: int) -> list[DisasmInstruction]:
    """Zero-dependency x86/x86-64 decoder covering common RE patterns and branches."""
    is_64 = bits == 64
    regs_default = REG64 if is_64 else REG32
    out: list[DisasmInstruction] = []
    pos = 0
    n = len(code)

    while pos < n and len(out) < max_count:
        start_pos = pos
        addr = base_addr + pos

        # Check endbr64 / endbr32
        if code[pos : pos + 4] == b"\xf3\x0f\x1e\xfa":
            out.append(DisasmInstruction(addr, code[pos : pos + 4], "endbr64", ""))
            pos += 4
            continue
        if code[pos : pos + 4] == b"\xf3\x0f\x1e\xfb":
            out.append(DisasmInstruction(addr, code[pos : pos + 4], "endbr32", ""))
            pos += 4
            continue

        # Optional 66h / REX prefix
        rex_w = rex_r = rex_b = 0
        has_66 = False
        if pos < n and code[pos] == 0x66:
            has_66 = True
            pos += 1
        if is_64 and pos < n and 0x40 <= code[pos] <= 0x4F:
            rex = code[pos]
            rex_w = (rex >> 3) & 1
            rex_r = (rex >> 2) & 1
            rex_b = rex & 1
            pos += 1

        if pos >= n:
            out.append(DisasmInstruction(addr, code[start_pos:n], "db", f"0x{code[start_pos]:02x}"))
            break

        op = code[pos]
        regs = REG64 if (is_64 and rex_w) else REG32

        # Simple 1-byte opcodes
        if op == 0x90:
            pos += 1
            out.append(DisasmInstruction(addr, code[start_pos:pos], "nop", ""))
            continue
        if op == 0xC3:
            pos += 1
            out.append(DisasmInstruction(addr, code[start_pos:pos], "ret", "", is_ret=True))
            continue
        if op == 0xC2 and pos + 3 <= n:
            imm = struct.unpack_from("<H", code, pos + 1)[0]
            pos += 3
            out.append(DisasmInstruction(addr, code[start_pos:pos], "ret", f"0x{imm:x}", is_ret=True))
            continue
        if op == 0xC9:
            pos += 1
            out.append(DisasmInstruction(addr, code[start_pos:pos], "leave", ""))
            continue
        if op == 0xCC:
            pos += 1
            out.append(DisasmInstruction(addr, code[start_pos:pos], "int3", ""))
            continue
        if op == 0xCD and pos + 2 <= n:
            imm = code[pos + 1]
            pos += 2
            out.append(DisasmInstruction(addr, code[start_pos:pos], "int", f"0x{imm:x}"))
            continue
        if 0x50 <= op <= 0x57:
            reg_name = regs_default[(op - 0x50) | (8 if (is_64 and rex_b) else 0)]
            pos += 1
            out.append(DisasmInstruction(addr, code[start_pos:pos], "push", reg_name))
            continue
        if 0x58 <= op <= 0x5F:
            reg_name = regs_default[(op - 0x58) | (8 if (is_64 and rex_b) else 0)]
            pos += 1
            out.append(DisasmInstruction(addr, code[start_pos:pos], "pop", reg_name))
            continue
        if op == 0x6A and pos + 2 <= n:
            imm = struct.unpack_from("<b", code, pos + 1)[0]
            pos += 2
            out.append(DisasmInstruction(addr, code[start_pos:pos], "push", f"0x{imm & 0xFF:x}"))
            continue
        if op == 0x68 and pos + 5 <= n:
            imm = struct.unpack_from("<I", code, pos + 1)[0]
            pos += 5
            out.append(DisasmInstruction(addr, code[start_pos:pos], "push", f"0x{imm:x}"))
            continue

        # Control flow: call, jmp, jcc
        if op == 0xE8 and pos + 5 <= n:
            rel = struct.unpack_from("<i", code, pos + 1)[0]
            pos += 5
            target = base_addr + pos + rel
            out.append(
                DisasmInstruction(
                    addr, code[start_pos:pos], "call", f"0x{target:x}",
                    target_addr=target, is_call=True,
                )
            )
            continue
        if op == 0xE9 and pos + 5 <= n:
            rel = struct.unpack_from("<i", code, pos + 1)[0]
            pos += 5
            target = base_addr + pos + rel
            out.append(
                DisasmInstruction(
                    addr, code[start_pos:pos], "jmp", f"0x{target:x}",
                    target_addr=target, is_uncond_jump=True,
                )
            )
            continue
        if op == 0xEB and pos + 2 <= n:
            rel = struct.unpack_from("<b", code, pos + 1)[0]
            pos += 2
            target = base_addr + pos + rel
            out.append(
                DisasmInstruction(
                    addr, code[start_pos:pos], "jmp", f"0x{target:x}",
                    target_addr=target, is_uncond_jump=True,
                )
            )
            continue
        if 0x70 <= op <= 0x7F and pos + 2 <= n:
            rel = struct.unpack_from("<b", code, pos + 1)[0]
            pos += 2
            target = base_addr + pos + rel
            out.append(
                DisasmInstruction(
                    addr, code[start_pos:pos], JCC_NAMES[op - 0x70], f"0x{target:x}",
                    target_addr=target, is_cond_jump=True,
                )
            )
            continue

        # 2-byte 0x0F opcodes
        if op == 0x0F and pos + 2 <= n:
            op2 = code[pos + 1]
            if op2 == 0x05:
                pos += 2
                out.append(DisasmInstruction(addr, code[start_pos:pos], "syscall", ""))
                continue
            if 0x80 <= op2 <= 0x8F and pos + 6 <= n:
                rel = struct.unpack_from("<i", code, pos + 2)[0]
                pos += 6
                target = base_addr + pos + rel
                out.append(
                    DisasmInstruction(
                        addr, code[start_pos:pos], JCC_NAMES[op2 - 0x80], f"0x{target:x}",
                        target_addr=target, is_cond_jump=True,
                    )
                )
                continue
            if op2 == 0x1F and pos + 3 <= n:
                extra, *_ = _modrm_extra_len(code, pos + 2, is_64)
                pos += 2 + extra
                out.append(DisasmInstruction(addr, code[start_pos:pos], "nop", ""))
                continue

        # mov reg, imm
        if 0xB8 <= op <= 0xBF:
            imm_size = 8 if (is_64 and rex_w) else (2 if has_66 else 4)
            if pos + 1 + imm_size <= n:
                fmt = {2: "<H", 4: "<I", 8: "<Q"}[imm_size]
                imm = struct.unpack_from(fmt, code, pos + 1)[0]
                reg_name = regs[(op - 0xB8) | (8 if (is_64 and rex_b) else 0)]
                pos += 1 + imm_size
                out.append(
                    DisasmInstruction(
                        addr, code[start_pos:pos], "mov", f"{reg_name}, 0x{imm:x}",
                        xref_addr=imm if imm >= 0x1000 else None,
                    )
                )
                continue

        # ModRM-based ALU / MOV / LEA / TEST
        modrm_ops = {
            0x89: ("mov", "rm_r"),
            0x8B: ("mov", "r_rm"),
            0x8D: ("lea", "r_rm"),
            0x31: ("xor", "rm_r"),
            0x33: ("xor", "r_rm"),
            0x39: ("cmp", "rm_r"),
            0x3B: ("cmp", "r_rm"),
            0x85: ("test", "rm_r"),
            0x01: ("add", "rm_r"),
            0x29: ("sub", "rm_r"),
        }
        if op in modrm_ops and pos + 2 <= n:
            mnem, direction = modrm_ops[op]
            extra, mod, reg, rm, _ = _modrm_extra_len(code, pos + 1, is_64)
            if pos + 1 + extra <= n:
                end_pos = pos + 1 + extra
                reg_op = regs[reg | (8 if (is_64 and rex_r) else 0)]
                rm_op, xref = _format_modrm_rm(
                    code, pos + 1, mod, rm, rex_b, is_64, base_addr + end_pos, regs
                )
                op_str = f"{rm_op}, {reg_op}" if direction == "rm_r" else f"{reg_op}, {rm_op}"
                pos = end_pos
                out.append(
                    DisasmInstruction(
                        addr, code[start_pos:pos], mnem, op_str, xref_addr=xref
                    )
                )
                continue

        if op in (0x81, 0x83) and pos + 2 <= n:
            extra, mod, reg, rm, _ = _modrm_extra_len(code, pos + 1, is_64)
            imm_size = 1 if op == 0x83 else 4
            if pos + 1 + extra + imm_size <= n:
                end_pos = pos + 1 + extra + imm_size
                rm_op, xref = _format_modrm_rm(
                    code, pos + 1, mod, rm, rex_b, is_64, base_addr + end_pos, regs
                )
                imm = (
                    struct.unpack_from("<b", code, pos + 1 + extra)[0]
                    if imm_size == 1
                    else struct.unpack_from("<i", code, pos + 1 + extra)[0]
                )
                pos = end_pos
                out.append(
                    DisasmInstruction(
                        addr, code[start_pos:pos], ALU_OPS[reg], f"{rm_op}, 0x{imm & 0xFFFFFFFF:x}",
                        xref_addr=xref,
                    )
                )
                continue

        # Fallback 1-byte db
        pos = start_pos + 1
        out.append(
            DisasmInstruction(addr, code[start_pos:pos], "db", f"0x{code[start_pos]:02x}")
        )

    return out


def _decode_with_capstone(
    code: bytes, base_addr: int, machine: str, endian: str, max_count: int
) -> list[DisasmInstruction] | None:
    if capstone is None:
        return None
    little = endian == "<"
    arch_map = {
        "EM_X86_64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
        "EM_386": (capstone.CS_ARCH_X86, capstone.CS_MODE_32),
        "EM_AARCH64": (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM),
        "EM_ARM": (capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM),
        "EM_MIPS": (
            capstone.CS_ARCH_MIPS,
            capstone.CS_MODE_MIPS32 + (capstone.CS_MODE_LITTLE_ENDIAN if little else capstone.CS_MODE_BIG_ENDIAN),
        ),
    }
    if machine not in arch_map:
        return None
    arch, mode = arch_map[machine]
    md = capstone.Cs(arch, mode)
    out: list[DisasmInstruction] = []
    for insn in md.disasm(code, base_addr):
        mnem = insn.mnemonic.lower()
        target = None
        is_call = mnem in ("call", "bl", "blr", "jal", "jalr")
        is_ret = mnem in ("ret", "retn", "retq")
        is_uncond = mnem in ("jmp", "b")
        is_cond = (mnem.startswith("j") and not is_uncond) or mnem.startswith("b.")
        m = HEX_ADDR_RE.search(insn.op_str)
        if m and (is_call or is_uncond or is_cond):
            target = int(m.group(1), 16)
        out.append(
            DisasmInstruction(
                addr=insn.address,
                raw_bytes=bytes(insn.bytes),
                mnemonic=mnem,
                op_str=insn.op_str,
                target_addr=target,
                is_ret=is_ret,
                is_uncond_jump=is_uncond,
                is_cond_jump=is_cond,
                is_call=is_call,
            )
        )
        if len(out) >= max_count:
            break
    return out


def build_symbol_addr_map(binary: ELFBinary) -> dict[int, str]:
    """Map virtual addresses to symbol / relocation names."""
    sym_map: dict[int, str] = {}
    for sym in binary.dynsym + binary.symtab:
        if sym.name and sym.value > 0:
            sym_map[sym.value] = sym.name
    for rel in binary.relocations:
        if rel.symbol and rel.offset > 0 and rel.offset not in sym_map:
            sym_map[rel.offset] = f"{rel.symbol}@GOT"
    return sym_map


def resolve_start_address(
    binary: ELFBinary,
    symbol_name: str | None = None,
    addr: int | None = None,
    section_name: str | None = None,
) -> tuple[int, bytes]:
    """Resolve target virtual address and raw code slice for disassembly."""
    if addr is not None:
        off = binary.vaddr_to_offset(addr)
        if off is None:
            raise ValueError(f"Virtual address 0x{addr:x} does not map to any loadable ELF segment")
        return addr, binary.raw[off : min(len(binary.raw), off + 4096)]

    if symbol_name:
        for sym in binary.symtab + binary.dynsym:
            if sym.name == symbol_name and sym.value > 0:
                off = binary.vaddr_to_offset(sym.value)
                if off is not None:
                    span = sym.size if sym.size > 0 else 2048
                    return sym.value, binary.raw[off : min(len(binary.raw), off + span)]
        raise ValueError(f"Symbol '{symbol_name}' not found or has address 0x0")

    target_sec = binary.get_section(section_name or ".text")
    if target_sec and target_sec.size > 0:
        return target_sec.addr, binary.read_section(target_sec)[:8192]

    entry = binary.header.entry_point
    off = binary.vaddr_to_offset(entry)
    if off is not None:
        return entry, binary.raw[off : min(len(binary.raw), off + 4096)]

    raise ValueError("Unable to locate executable code section or entry point")


def disassemble_range(
    binary: ELFBinary,
    *,
    symbol_name: str | None = None,
    addr: int | None = None,
    section_name: str | None = None,
    max_count: int = 80,
) -> dict[str, Any]:
    """Disassemble ELF code and annotate with symbol targets and string xrefs."""
    start_addr, code = resolve_start_address(
        binary, symbol_name=symbol_name, addr=addr, section_name=section_name
    )

    instructions = _decode_with_capstone(
        code, start_addr, binary.header.machine, binary.header.endian, max_count
    )
    engine = "capstone"
    if instructions is None:
        if binary.header.machine in ("EM_X86_64", "EM_386"):
            instructions = _decode_x86_native(code, start_addr, binary.header.bits, max_count)
            engine = f"native-x86_{binary.header.bits}"
        else:
            raise ValueError(
                f"Architecture {binary.header.machine} requires 'capstone' installed for disassembly"
            )

    sym_map = build_symbol_addr_map(binary)
    str_map = build_vaddr_string_map(binary)

    for insn in instructions:
        notes: list[str] = []
        if insn.target_addr is not None and insn.target_addr in sym_map:
            notes.append(f"<{sym_map[insn.target_addr]}>")
        if insn.xref_addr is not None:
            if insn.xref_addr in str_map:
                preview = str_map[insn.xref_addr][:60].replace("\n", "\\n")
                notes.append(f'"{preview}"')
            elif insn.xref_addr in sym_map:
                notes.append(f"<{sym_map[insn.xref_addr]}>")
        if notes:
            insn.comment = " ".join(notes)

    return {
        "engine": engine,
        "machine": binary.header.machine,
        "startAddr": f"0x{start_addr:x}",
        "count": len(instructions),
        "instructions": instructions,
    }


def build_cfg(
    binary: ELFBinary,
    *,
    symbol_name: str | None = None,
    addr: int | None = None,
    max_instructions: int = 200,
) -> dict[str, Any]:
    """Extract basic blocks and a NetworkX control-flow graph for a function/range."""
    disasm = disassemble_range(
        binary,
        symbol_name=symbol_name,
        addr=addr,
        section_name=".text" if (symbol_name is None and addr is None) else None,
        max_count=max_instructions,
    )
    insns: list[DisasmInstruction] = disasm["instructions"]
    if not insns:
        return {"startAddr": disasm["startAddr"], "blocks": [], "graph": nx.DiGraph()}

    # Trim at final top-level ret when no forward target jumps beyond it
    trimmed: list[DisasmInstruction] = []
    max_forward_target = insns[0].addr
    for insn in insns:
        trimmed.append(insn)
        if insn.target_addr and (insn.is_cond_jump or insn.is_uncond_jump):
            max_forward_target = max(max_forward_target, insn.target_addr)
        if insn.is_ret and insn.addr >= max_forward_target:
            break
    insns = trimmed

    addr_set = {i.addr for i in insns}
    leaders: set[int] = {insns[0].addr}
    for idx, insn in enumerate(insns):
        if insn.is_cond_jump or insn.is_uncond_jump:
            if insn.target_addr in addr_set:
                leaders.add(insn.target_addr)
            if idx + 1 < len(insns):
                leaders.add(insns[idx + 1].addr)
        elif insn.is_ret and idx + 1 < len(insns):
            leaders.add(insns[idx + 1].addr)

    sorted_leaders = sorted(leaders)
    blocks: list[BasicBlock] = []
    block_by_start: dict[int, BasicBlock] = {}

    current: list[DisasmInstruction] = []
    for insn in insns:
        if insn.addr in leaders and current:
            blk = BasicBlock(current[0].addr, current[-1].addr, current)
            blocks.append(blk)
            block_by_start[blk.start_addr] = blk
            current = []
        current.append(insn)
    if current:
        blk = BasicBlock(current[0].addr, current[-1].addr, current)
        blocks.append(blk)
        block_by_start[blk.start_addr] = blk

    graph = nx.DiGraph()
    for blk in blocks:
        graph.add_node(blk.start_addr, block=blk)

    for idx, blk in enumerate(blocks):
        last = blk.instructions[-1]
        next_blk_addr = blocks[idx + 1].start_addr if idx + 1 < len(blocks) else None
        if last.is_ret:
            continue
        if last.is_uncond_jump:
            if last.target_addr in block_by_start:
                blk.edges.append((last.target_addr, "unconditional"))
                graph.add_edge(blk.start_addr, last.target_addr, kind="unconditional")
        elif last.is_cond_jump:
            if last.target_addr in block_by_start:
                blk.edges.append((last.target_addr, "branch-true"))
                graph.add_edge(blk.start_addr, last.target_addr, kind="branch-true")
            if next_blk_addr is not None:
                blk.edges.append((next_blk_addr, "branch-false"))
                graph.add_edge(blk.start_addr, next_blk_addr, kind="branch-false")
        elif next_blk_addr is not None:
            blk.edges.append((next_blk_addr, "fallthrough"))
            graph.add_edge(blk.start_addr, next_blk_addr, kind="fallthrough")

    return {
        "engine": disasm["engine"],
        "startAddr": disasm["startAddr"],
        "blockCount": len(blocks),
        "edgeCount": graph.number_of_edges(),
        "blocks": blocks,
        "graph": graph,
    }


def cfg_to_dot(cfg: dict[str, Any]) -> str:
    lines = ["digraph CFG {", '  node [shape=box, fontname="monospace"];']
    for blk in cfg["blocks"]:
        body = "\\l".join(
            f"0x{i.addr:x}: {i.mnemonic} {i.op_str}".strip() for i in blk.instructions
        ) + "\\l"
        body = body.replace('"', '\\"')
        lines.append(f'  "0x{blk.start_addr:x}" [label="{body}"];')
    for src, dst, data in cfg["graph"].edges(data=True):
        kind = data.get("kind", "")
        color = {"branch-true": "green", "branch-false": "red", "unconditional": "blue"}.get(
            kind, "gray"
        )
        lines.append(f'  "0x{src:x}" -> "0x{dst:x}" [label="{kind}", color="{color}"];')
    lines.append("}")
    return "\n".join(lines)


def cfg_to_mermaid(cfg: dict[str, Any]) -> str:
    lines = ["flowchart TD"]
    for blk in cfg["blocks"]:
        nid = f"bb_{blk.start_addr:x}"
        text = "<br/>".join(
            f"0x{i.addr:x}: {i.mnemonic} {i.op_str}".strip() for i in blk.instructions
        ).replace('"', "'")
        lines.append(f'  {nid}["{text}"]')
    for src, dst, data in cfg["graph"].edges(data=True):
        kind = data.get("kind", "")
        lines.append(f"  bb_{src:x} -->|{kind}| bb_{dst:x}")
    return "\n".join(lines)
