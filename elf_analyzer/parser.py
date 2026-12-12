"""Pure-Python ELF32/ELF64 (LSB & MSB) static binary parser."""

from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass, field
from typing import Any

from .constants import (
    DT_TAGS,
    E_MACHINE,
    E_TYPE,
    EI_CLASS,
    EI_DATA,
    EI_OSABI,
    ELF_MAGIC,
    GNU_PROPERTY_AARCH64_FEATURE_1_AND,
    GNU_PROPERTY_AARCH64_FEATURE_1_BTI,
    GNU_PROPERTY_AARCH64_FEATURE_1_PAC,
    GNU_PROPERTY_X86_FEATURE_1_AND,
    GNU_PROPERTY_X86_FEATURE_1_IBT,
    GNU_PROPERTY_X86_FEATURE_1_SHSTK,
    NT_GNU_ABI_TAG,
    NT_GNU_BUILD_ID,
    NT_GNU_PROPERTY_TYPE_0,
    PF_R,
    PF_W,
    PF_X,
    PT_TYPE,
    R_386,
    R_AARCH64,
    R_X86_64,
    SH_TYPE,
    SHF_ALLOC,
    SHF_EXECINSTR,
    SHF_GROUP,
    SHF_INFO_LINK,
    SHF_MERGE,
    SHF_STRINGS,
    SHF_TLS,
    SHF_WRITE,
    SHN_SPECIAL,
    STB_BIND,
    STT_TYPE,
    STV_VISIBILITY,
)


class InvalidELFError(ValueError):
    """Raised when an input binary is malformed or not an ELF file."""


def read_cstr(buf: bytes, offset: int) -> str:
    """Safely read a null-terminated string from a byte buffer."""
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset)
    if end == -1:
        end = len(buf)
    return buf[offset:end].decode("utf-8", errors="replace")


def format_p_flags(flags: int) -> str:
    return (
        ("R" if flags & PF_R else "-")
        + ("W" if flags & PF_W else "-")
        + ("X" if flags & PF_X else "-")
    )


def format_sh_flags(flags: int) -> str:
    parts = []
    if flags & SHF_WRITE:
        parts.append("W")
    if flags & SHF_ALLOC:
        parts.append("A")
    if flags & SHF_EXECINSTR:
        parts.append("X")
    if flags & SHF_MERGE:
        parts.append("M")
    if flags & SHF_STRINGS:
        parts.append("S")
    if flags & SHF_INFO_LINK:
        parts.append("I")
    if flags & SHF_GROUP:
        parts.append("G")
    if flags & SHF_TLS:
        parts.append("T")
    return "".join(parts) or "-"


@dataclass
class ELFHeader:
    elf_class: str
    bits: int
    endian: str
    data_encoding: str
    version: int
    os_abi: str
    abi_version: int
    elf_type: str
    machine: str
    machine_raw: int
    entry_point: int
    phoff: int
    shoff: int
    flags: int
    ehsize: int
    phentsize: int
    phnum: int
    shentsize: int
    shnum: int
    shstrndx: int
    file_size: int
    md5: str
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "class": self.elf_class,
            "bits": self.bits,
            "data": self.data_encoding,
            "endian": "<" if self.endian == "<" else ">",
            "version": self.version,
            "osAbi": self.os_abi,
            "abiVersion": self.abi_version,
            "type": self.elf_type,
            "machine": self.machine,
            "entryPoint": f"0x{self.entry_point:x}",
            "entryPointInt": self.entry_point,
            "phoff": self.phoff,
            "shoff": self.shoff,
            "flags": f"0x{self.flags:x}",
            "ehsize": self.ehsize,
            "phentsize": self.phentsize,
            "phnum": self.phnum,
            "shentsize": self.shentsize,
            "shnum": self.shnum,
            "shstrndx": self.shstrndx,
            "fileSize": self.file_size,
            "md5": self.md5,
            "sha256": self.sha256,
        }


@dataclass
class ProgramHeader:
    index: int
    type_raw: int
    type: str
    flags_raw: int
    flags: str
    offset: int
    vaddr: int
    paddr: int
    filesz: int
    memsz: int
    align: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "type": self.type,
            "flags": self.flags,
            "offset": f"0x{self.offset:x}",
            "vaddr": f"0x{self.vaddr:x}",
            "paddr": f"0x{self.paddr:x}",
            "filesz": self.filesz,
            "memsz": self.memsz,
            "align": f"0x{self.align:x}",
        }


@dataclass
class SectionHeader:
    index: int
    name: str
    type_raw: int
    type: str
    flags_raw: int
    flags: str
    addr: int
    offset: int
    size: int
    link: int
    info: int
    addralign: int
    entsize: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "name": self.name,
            "type": self.type,
            "flags": self.flags,
            "addr": f"0x{self.addr:x}",
            "offset": f"0x{self.offset:x}",
            "size": self.size,
            "link": self.link,
            "info": self.info,
            "align": self.addralign,
            "entsize": self.entsize,
        }


@dataclass
class SymbolEntry:
    table: str
    name: str
    bind: str
    type: str
    visibility: str
    shndx: str
    value: int
    size: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "table": self.table,
            "name": self.name,
            "bind": self.bind,
            "type": self.type,
            "visibility": self.visibility,
            "shndx": self.shndx,
            "value": f"0x{self.value:x}",
            "size": self.size,
        }


@dataclass
class RelocationEntry:
    section: str
    offset: int
    type_name: str
    type_raw: int
    symbol: str
    addend: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "section": self.section,
            "offset": f"0x{self.offset:x}",
            "type": self.type_name,
            "symbol": self.symbol,
            "addend": self.addend,
        }


@dataclass
class DynamicEntry:
    tag: str
    tag_raw: int
    val: int
    value_str: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "tag": self.tag,
            "val": f"0x{self.val:x}",
            "value": self.value_str,
        }


@dataclass
class ELFBinary:
    path: str
    raw: bytes
    header: ELFHeader
    program_headers: list[ProgramHeader] = field(default_factory=list)
    sections: list[SectionHeader] = field(default_factory=list)
    dynamic: list[DynamicEntry] = field(default_factory=list)
    dynsym: list[SymbolEntry] = field(default_factory=list)
    symtab: list[SymbolEntry] = field(default_factory=list)
    relocations: list[RelocationEntry] = field(default_factory=list)
    notes: list[dict[str, Any]] = field(default_factory=list)
    gnu_properties: dict[str, bool] = field(default_factory=dict)
    interpreter: str | None = None
    anomalies: list[str] = field(default_factory=list)

    def get_section(self, name: str) -> SectionHeader | None:
        for sec in self.sections:
            if sec.name == name:
                return sec
        return None

    def read_section(self, sec: SectionHeader) -> bytes:
        if sec.type == "SHT_NOBITS" or sec.size <= 0:
            return b""
        if sec.offset < 0 or sec.offset >= len(self.raw):
            return b""
        end = min(len(self.raw), sec.offset + sec.size)
        return self.raw[sec.offset : end]

    def vaddr_to_offset(self, vaddr: int) -> int | None:
        for ph in self.program_headers:
            if ph.type == "PT_LOAD" and ph.filesz > 0:
                if ph.vaddr <= vaddr < ph.vaddr + ph.filesz:
                    return ph.offset + (vaddr - ph.vaddr)
        for sec in self.sections:
            if (sec.flags_raw & SHF_ALLOC) and sec.type != "SHT_NOBITS" and sec.size > 0:
                if sec.addr <= vaddr < sec.addr + sec.size:
                    return sec.offset + (vaddr - sec.addr)
        return None

    def offset_to_vaddr(self, offset: int) -> int | None:
        for ph in self.program_headers:
            if ph.type == "PT_LOAD" and ph.filesz > 0:
                if ph.offset <= offset < ph.offset + ph.filesz:
                    return ph.vaddr + (offset - ph.offset)
        for sec in self.sections:
            if (sec.flags_raw & SHF_ALLOC) and sec.type != "SHT_NOBITS" and sec.size > 0:
                if sec.offset <= offset < sec.offset + sec.size:
                    return sec.addr + (offset - sec.offset)
        return None

    def all_symbol_names(self) -> set[str]:
        return {s.name for s in self.dynsym if s.name} | {s.name for s in self.symtab if s.name}

    def needed_libraries(self) -> list[str]:
        return [d.value_str for d in self.dynamic if d.tag == "DT_NEEDED" and d.value_str]

    def imports(self) -> list[str]:
        return sorted(
            {s.name for s in self.dynsym if s.name and s.shndx == "SHN_UNDEF"}
        )

    def exports(self) -> list[str]:
        return sorted(
            {
                s.name
                for s in self.dynsym
                if s.name and s.shndx != "SHN_UNDEF" and s.bind in ("STB_GLOBAL", "STB_WEAK")
            }
        )


def _reloc_type_name(machine: str, r_type: int) -> str:
    if machine == "EM_X86_64":
        return R_X86_64.get(r_type, f"R_X86_64_{r_type}")
    if machine == "EM_386":
        return R_386.get(r_type, f"R_386_{r_type}")
    if machine == "EM_AARCH64":
        return R_AARCH64.get(r_type, f"R_AARCH64_{r_type}")
    return f"R_TYPE_{r_type}"


def _parse_notes(
    raw: bytes,
    offset: int,
    size: int,
    endian: str,
    notes: list[dict[str, Any]],
    gnu_properties: dict[str, bool],
) -> None:
    if offset < 0 or size <= 0 or offset + size > len(raw):
        return
    pos = offset
    end = offset + size
    while pos + 12 <= end:
        namesz, descsz, ntype = struct.unpack_from(f"{endian}III", raw, pos)
        pos += 12
        name_aligned = (namesz + 3) & ~3
        desc_aligned = (descsz + 3) & ~3
        if pos + name_aligned > end:
            break
        name = raw[pos : pos + max(0, namesz - 1)].decode("ascii", errors="replace")
        pos += name_aligned
        if pos + desc_aligned > end:
            break
        desc = raw[pos : pos + descsz]
        pos += desc_aligned

        note_info: dict[str, Any] = {"name": name, "type": ntype}
        if name == "GNU" and ntype == NT_GNU_BUILD_ID:
            note_info["kind"] = "NT_GNU_BUILD_ID"
            note_info["buildId"] = desc.hex()
        elif name == "GNU" and ntype == NT_GNU_ABI_TAG and len(desc) >= 16:
            os_val, maj, min_v, patch = struct.unpack_from(f"{endian}IIII", desc, 0)
            note_info["kind"] = "NT_GNU_ABI_TAG"
            note_info["abi"] = f"OS={os_val} kernel>={maj}.{min_v}.{patch}"
        elif name == "GNU" and ntype == NT_GNU_PROPERTY_TYPE_0:
            note_info["kind"] = "NT_GNU_PROPERTY_TYPE_0"
            ppos = 0
            props = []
            while ppos + 8 <= len(desc):
                pr_type, pr_datasz = struct.unpack_from(f"{endian}II", desc, ppos)
                ppos += 8
                if ppos + pr_datasz > len(desc):
                    break
                pdata = desc[ppos : ppos + pr_datasz]
                ppos += (pr_datasz + 7) & ~7  # 8-byte align in ELF64; safe fallback
                if pr_type == GNU_PROPERTY_X86_FEATURE_1_AND and len(pdata) >= 4:
                    feat = struct.unpack_from(f"{endian}I", pdata, 0)[0]
                    if feat & GNU_PROPERTY_X86_FEATURE_1_IBT:
                        gnu_properties["x86_ibt"] = True
                        props.append("X86_IBT")
                    if feat & GNU_PROPERTY_X86_FEATURE_1_SHSTK:
                        gnu_properties["x86_shstk"] = True
                        props.append("X86_SHSTK")
                elif pr_type == GNU_PROPERTY_AARCH64_FEATURE_1_AND and len(pdata) >= 4:
                    feat = struct.unpack_from(f"{endian}I", pdata, 0)[0]
                    if feat & GNU_PROPERTY_AARCH64_FEATURE_1_BTI:
                        gnu_properties["aarch64_bti"] = True
                        props.append("AARCH64_BTI")
                    if feat & GNU_PROPERTY_AARCH64_FEATURE_1_PAC:
                        gnu_properties["aarch64_pac"] = True
                        props.append("AARCH64_PAC")
            note_info["properties"] = props
        notes.append(note_info)


def parse_elf(file_path: str) -> ELFBinary:
    """Parse an ELF32 or ELF64 binary into structured reverse-engineering models."""
    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"Binary not found: {file_path}")

    with open(file_path, "rb") as f:
        raw = f.read()

    if len(raw) < 52 or raw[:4] != ELF_MAGIC:
        raise InvalidELFError("File is missing valid ELF magic bytes (\\x7fELF)")

    ei_class_val = raw[4]
    ei_data_val = raw[5]
    ei_version_val = raw[6]
    ei_osabi_val = raw[7]
    ei_abiversion_val = raw[8]

    if ei_class_val not in EI_CLASS:
        raise InvalidELFError(f"Unsupported EI_CLASS value: {ei_class_val}")
    if ei_data_val not in EI_DATA:
        raise InvalidELFError(f"Unsupported EI_DATA endianness value: {ei_data_val}")

    bits = 32 if ei_class_val == 1 else 64
    endian = "<" if ei_data_val == 1 else ">"

    if bits == 64 and len(raw) < 64:
        raise InvalidELFError("Truncated ELF64 header")

    if bits == 64:
        (
            e_type_val,
            e_machine_val,
            _e_version,
            e_entry,
            e_phoff,
            e_shoff,
            e_flags,
            e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack_from(f"{endian}HHIQQQIHHHHHH", raw, 16)
    else:
        (
            e_type_val,
            e_machine_val,
            _e_version,
            e_entry,
            e_phoff,
            e_shoff,
            e_flags,
            e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack_from(f"{endian}HHIIIIIHHHHHH", raw, 16)

    header = ELFHeader(
        elf_class=EI_CLASS[ei_class_val],
        bits=bits,
        endian=endian,
        data_encoding=EI_DATA[ei_data_val],
        version=ei_version_val,
        os_abi=EI_OSABI.get(ei_osabi_val, f"OSABI_{ei_osabi_val}"),
        abi_version=ei_abiversion_val,
        elf_type=E_TYPE.get(e_type_val, f"ET_0x{e_type_val:x}"),
        machine=E_MACHINE.get(e_machine_val, f"EM_{e_machine_val}"),
        machine_raw=e_machine_val,
        entry_point=e_entry,
        phoff=e_phoff,
        shoff=e_shoff,
        flags=e_flags,
        ehsize=e_ehsize,
        phentsize=e_phentsize,
        phnum=e_phnum,
        shentsize=e_shentsize,
        shnum=e_shnum,
        shstrndx=e_shstrndx,
        file_size=len(raw),
        md5=hashlib.md5(raw).hexdigest(),
        sha256=hashlib.sha256(raw).hexdigest(),
    )

    binary = ELFBinary(path=file_path, raw=raw, header=header)

    # Parse Program Headers
    expected_phent = 56 if bits == 64 else 32
    phent = e_phentsize if e_phentsize >= expected_phent else expected_phent
    if e_phoff > 0 and e_phnum > 0:
        for idx in range(e_phnum):
            pos = e_phoff + idx * phent
            if pos + expected_phent > len(raw):
                binary.anomalies.append(f"Program header {idx} extends beyond EOF")
                break
            if bits == 64:
                p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = (
                    struct.unpack_from(f"{endian}IIQQQQQQ", raw, pos)
                )
            else:
                p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = (
                    struct.unpack_from(f"{endian}IIIIIIII", raw, pos)
                )
            ph = ProgramHeader(
                index=idx,
                type_raw=p_type,
                type=PT_TYPE.get(p_type, f"PT_0x{p_type:x}"),
                flags_raw=p_flags,
                flags=format_p_flags(p_flags),
                offset=p_offset,
                vaddr=p_vaddr,
                paddr=p_paddr,
                filesz=p_filesz,
                memsz=p_memsz,
                align=p_align,
            )
            binary.program_headers.append(ph)
            if ph.type == "PT_INTERP" and p_filesz > 0 and p_offset + p_filesz <= len(raw):
                binary.interpreter = read_cstr(raw, p_offset)

    # Parse Section Headers
    expected_shent = 64 if bits == 64 else 40
    shent = e_shentsize if e_shentsize >= expected_shent else expected_shent
    raw_sections: list[dict[str, Any]] = []
    if e_shoff > 0 and e_shnum > 0:
        for idx in range(e_shnum):
            pos = e_shoff + idx * shent
            if pos + expected_shent > len(raw):
                binary.anomalies.append(f"Section header {idx} extends beyond EOF")
                break
            if bits == 64:
                (
                    sh_name,
                    sh_type,
                    sh_flags,
                    sh_addr,
                    sh_offset,
                    sh_size,
                    sh_link,
                    sh_info,
                    sh_addralign,
                    sh_entsize,
                ) = struct.unpack_from(f"{endian}IIQQQQIIQQ", raw, pos)
            else:
                (
                    sh_name,
                    sh_type,
                    sh_flags,
                    sh_addr,
                    sh_offset,
                    sh_size,
                    sh_link,
                    sh_info,
                    sh_addralign,
                    sh_entsize,
                ) = struct.unpack_from(f"{endian}IIIIIIIIII", raw, pos)
            raw_sections.append(
                {
                    "index": idx,
                    "sh_name": sh_name,
                    "sh_type": sh_type,
                    "sh_flags": sh_flags,
                    "sh_addr": sh_addr,
                    "sh_offset": sh_offset,
                    "sh_size": sh_size,
                    "sh_link": sh_link,
                    "sh_info": sh_info,
                    "sh_addralign": sh_addralign,
                    "sh_entsize": sh_entsize,
                }
            )
    else:
        binary.anomalies.append("Section header table is absent (stripped/sectionless ELF)")

    # Resolve section names from .shstrtab
    shstrtab_bytes = b""
    if 0 <= e_shstrndx < len(raw_sections):
        str_sec = raw_sections[e_shstrndx]
        off, sz = str_sec["sh_offset"], str_sec["sh_size"]
        if off + sz <= len(raw):
            shstrtab_bytes = raw[off : off + sz]

    for rs in raw_sections:
        name = read_cstr(shstrtab_bytes, rs["sh_name"])
        sec = SectionHeader(
            index=rs["index"],
            name=name,
            type_raw=rs["sh_type"],
            type=SH_TYPE.get(rs["sh_type"], f"SHT_0x{rs['sh_type']:x}"),
            flags_raw=rs["sh_flags"],
            flags=format_sh_flags(rs["sh_flags"]),
            addr=rs["sh_addr"],
            offset=rs["sh_offset"],
            size=rs["sh_size"],
            link=rs["sh_link"],
            info=rs["sh_info"],
            addralign=rs["sh_addralign"],
            entsize=rs["sh_entsize"],
        )
        binary.sections.append(sec)
        if sec.type != "SHT_NOBITS" and sec.size > 0 and sec.offset + sec.size > len(raw):
            binary.anomalies.append(f"Section {sec.name or sec.index} exceeds file size")

    # Parse Symbol Tables (.dynsym & .symtab)
    sym_tables_by_sec: dict[int, list[SymbolEntry]] = {}
    for sec in binary.sections:
        if sec.type not in ("SHT_SYMTAB", "SHT_DYNSYM"):
            continue
        is_dyn = sec.type == "SHT_DYNSYM" or sec.name == ".dynsym"
        strtab = b""
        if 0 <= sec.link < len(binary.sections):
            strtab = binary.read_section(binary.sections[sec.link])
        elif is_dyn:
            dynstr = binary.get_section(".dynstr")
            if dynstr:
                strtab = binary.read_section(dynstr)

        sec_bytes = binary.read_section(sec)
        entry_sz = sec.entsize or (24 if bits == 64 else 16)
        if entry_sz <= 0:
            continue
        entries_for_sec: list[SymbolEntry] = []
        for off in range(0, len(sec_bytes) - entry_sz + 1, entry_sz):
            if bits == 64:
                st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                    f"{endian}IBBHQQ", sec_bytes, off
                )
            else:
                st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from(
                    f"{endian}IIIBBH", sec_bytes, off
                )
            sym_name = read_cstr(strtab, st_name)
            bind_val = (st_info >> 4) & 0xF
            type_val = st_info & 0xF
            vis_val = st_other & 0x3
            if st_shndx in SHN_SPECIAL:
                shndx_str = SHN_SPECIAL[st_shndx]
            elif 0 <= st_shndx < len(binary.sections) and binary.sections[st_shndx].name:
                shndx_str = binary.sections[st_shndx].name
            else:
                shndx_str = str(st_shndx)

            sym = SymbolEntry(
                table=".dynsym" if is_dyn else ".symtab",
                name=sym_name,
                bind=STB_BIND.get(bind_val, f"STB_{bind_val}"),
                type=STT_TYPE.get(type_val, f"STT_{type_val}"),
                visibility=STV_VISIBILITY.get(vis_val, f"STV_{vis_val}"),
                shndx=shndx_str,
                value=st_value,
                size=st_size,
            )
            entries_for_sec.append(sym)
            if sym_name:
                if is_dyn:
                    binary.dynsym.append(sym)
                else:
                    binary.symtab.append(sym)
        sym_tables_by_sec[sec.index] = entries_for_sec

    # Parse Dynamic Section (prefer SHT_DYNAMIC, fallback to PT_DYNAMIC)
    dyn_bytes = b""
    dyn_strtab = b""
    dyn_sec = next((s for s in binary.sections if s.type == "SHT_DYNAMIC"), None)
    if dyn_sec:
        dyn_bytes = binary.read_section(dyn_sec)
        if 0 <= dyn_sec.link < len(binary.sections):
            dyn_strtab = binary.read_section(binary.sections[dyn_sec.link])
    else:
        pt_dyn = next((p for p in binary.program_headers if p.type == "PT_DYNAMIC"), None)
        if pt_dyn and pt_dyn.filesz > 0 and pt_dyn.offset + pt_dyn.filesz <= len(raw):
            dyn_bytes = raw[pt_dyn.offset : pt_dyn.offset + pt_dyn.filesz]

    if dyn_bytes:
        dyn_step = 16 if bits == 64 else 8
        dyn_fmt = f"{endian}qQ" if bits == 64 else f"{endian}iI"
        raw_dyn: list[tuple[int, int]] = []
        strtab_vaddr = None
        strsz = 0
        for off in range(0, len(dyn_bytes) - dyn_step + 1, dyn_step):
            d_tag, d_val = struct.unpack_from(dyn_fmt, dyn_bytes, off)
            if d_tag == 0:  # DT_NULL
                break
            raw_dyn.append((d_tag, d_val))
            if d_tag == 5:  # DT_STRTAB
                strtab_vaddr = d_val
            elif d_tag == 10:  # DT_STRSZ
                strsz = d_val

        if not dyn_strtab and strtab_vaddr is not None:
            str_off = binary.vaddr_to_offset(strtab_vaddr)
            if str_off is not None and strsz > 0 and str_off + strsz <= len(raw):
                dyn_strtab = raw[str_off : str_off + strsz]

        string_tags = {"DT_NEEDED", "DT_SONAME", "DT_RPATH", "DT_RUNPATH"}
        for d_tag, d_val in raw_dyn:
            tag_name = DT_TAGS.get(d_tag, f"DT_0x{d_tag & 0xFFFFFFFF:x}")
            val_str = read_cstr(dyn_strtab, d_val) if tag_name in string_tags else None
            binary.dynamic.append(
                DynamicEntry(tag=tag_name, tag_raw=d_tag, val=d_val, value_str=val_str)
            )

    # Parse Relocations (SHT_RELA / SHT_REL)
    for sec in binary.sections:
        if sec.type not in ("SHT_RELA", "SHT_REL"):
            continue
        is_rela = sec.type == "SHT_RELA"
        sec_bytes = binary.read_section(sec)
        linked_syms = sym_tables_by_sec.get(sec.link, [])
        if bits == 64:
            step = 24 if is_rela else 16
            fmt = f"{endian}QQq" if is_rela else f"{endian}QQ"
        else:
            step = 12 if is_rela else 8
            fmt = f"{endian}IIi" if is_rela else f"{endian}II"

        for off in range(0, len(sec_bytes) - step + 1, step):
            unpacked = struct.unpack_from(fmt, sec_bytes, off)
            r_offset, r_info = unpacked[0], unpacked[1]
            r_addend = unpacked[2] if is_rela else None
            if bits == 64:
                sym_idx = r_info >> 32
                r_type = r_info & 0xFFFFFFFF
            else:
                sym_idx = r_info >> 8
                r_type = r_info & 0xFF
            sym_name = linked_syms[sym_idx].name if sym_idx < len(linked_syms) else ""
            binary.relocations.append(
                RelocationEntry(
                    section=sec.name,
                    offset=r_offset,
                    type_name=_reloc_type_name(header.machine, r_type),
                    type_raw=r_type,
                    symbol=sym_name,
                    addend=r_addend,
                )
            )

    # Parse Notes (SHT_NOTE or fallback PT_NOTE)
    note_secs = [s for s in binary.sections if s.type == "SHT_NOTE"]
    if note_secs:
        for s in note_secs:
            _parse_notes(raw, s.offset, s.size, endian, binary.notes, binary.gnu_properties)
    else:
        for p in binary.program_headers:
            if p.type == "PT_NOTE":
                _parse_notes(raw, p.offset, p.filesz, endian, binary.notes, binary.gnu_properties)

    # Structural & RE Anomaly Detection
    for ph in binary.program_headers:
        if ph.type == "PT_LOAD" and (ph.flags_raw & PF_W) and (ph.flags_raw & PF_X):
            binary.anomalies.append(
                f"Segment #{ph.index} (PT_LOAD) is both Writable and Executable (RWX)"
            )

    if header.entry_point > 0:
        exec_loads = [
            p for p in binary.program_headers if p.type == "PT_LOAD" and (p.flags_raw & PF_X)
        ]
        if exec_loads and not any(
            p.vaddr <= header.entry_point < p.vaddr + max(p.memsz, p.filesz)
            for p in exec_loads
        ):
            binary.anomalies.append(
                f"Entry point 0x{header.entry_point:x} does not fall inside any executable PT_LOAD segment"
            )

    return binary
