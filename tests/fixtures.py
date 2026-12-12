"""Programmatic synthetic ELF32 / ELF64 (LSB & MSB) binary builders for tests."""

from __future__ import annotations

import hashlib
import struct

from elf_analyzer.constants import (
    GNU_PROPERTY_X86_FEATURE_1_AND,
    GNU_PROPERTY_X86_FEATURE_1_IBT,
    GNU_PROPERTY_X86_FEATURE_1_SHSTK,
    NT_GNU_BUILD_ID,
    NT_GNU_PROPERTY_TYPE_0,
)


def _make_strtab(items: list[str]) -> tuple[bytes, dict[str, int]]:
    buf = bytearray(b"\x00")
    offsets: dict[str, int] = {"": 0}
    for item in items:
        if item not in offsets:
            offsets[item] = len(buf)
            buf.extend(item.encode("ascii") + b"\x00")
    return bytes(buf), offsets


def _pseudo_random_bytes(count: int) -> bytes:
    out = bytearray()
    seed = b"elf-analyzer-test-seed"
    while len(out) < count:
        seed = hashlib.sha256(seed).digest()
        out.extend(seed)
    return bytes(out[:count])


def build_elf64_binary(
    *,
    endian: str = "<",
    e_type: int = 3,  # ET_DYN
    e_machine: int = 62,  # EM_X86_64
    nx_stack: bool = True,
    with_relro: bool = True,
    bind_now: bool = True,
    with_canary: bool = True,
    with_fortify: bool = True,
    with_cet: bool = True,
    with_symtab: bool = True,
    with_rwx_segment: bool = False,
    rpath: str | None = None,
    high_entropy_blob: bool = False,
    overlay: bytes = b"",
) -> bytes:
    """Build a realistic ELF64 binary with segments, sections, symbols, relocs, notes, and code."""
    base_vaddr = 0x400000
    ehdr_size = 64
    phdr_size = 56
    shdr_size = 64

    # Prepare strings in .rodata (first string at rodata+0 is "/bin/sh")
    utf16_tracer = "TracerPid".encode("utf-16-le") + b"\x00\x00"
    rodata_prefix = (
        b"/bin/sh\x00"
        b"https://c2.example.invalid/stage2\x00"
        b"10.20.30.40\x00"
        b"ptrace\x00"
        + utf16_tracer
    )
    if high_entropy_blob:
        rodata_data = rodata_prefix + _pseudo_random_bytes(1024)
    else:
        rodata_data = rodata_prefix + b"\x00" * 32

    interp_data = b"/lib64/ld-linux-x86-64.so.2\x00"

    # Build .dynstr and .dynsym
    dyn_libs = ["libc.so.6"]
    dyn_sym_names = ["system", "main"]
    if with_canary:
        dyn_sym_names.append("__stack_chk_fail")
    if with_fortify:
        dyn_sym_names.append("__printf_chk")

    dynstr_items = dyn_libs + dyn_sym_names + ([rpath] if rpath else [])
    dynstr_data, dynstr_off = _make_strtab(dynstr_items)

    # Build .strtab
    symtab_names = ["main", "helper_fn"] if with_symtab else []
    strtab_data, strtab_off = _make_strtab(symtab_names)

    # Build .note.gnu.build-id and .note.gnu.property
    def make_note(name: str, ntype: int, desc: bytes) -> bytes:
        name_b = name.encode("ascii") + b"\x00"
        name_pad = name_b + b"\x00" * ((4 - len(name_b) % 4) % 4)
        desc_pad = desc + b"\x00" * ((4 - len(desc) % 4) % 4)
        return struct.pack(f"{endian}III", len(name_b), len(desc), ntype) + name_pad + desc_pad

    note_data = make_note("GNU", NT_GNU_BUILD_ID, bytes.fromhex("deadbeefcafebabe1234567890abcdef"))
    if with_cet:
        prop_val = struct.pack(
            f"{endian}III",
            GNU_PROPERTY_X86_FEATURE_1_AND,
            4,
            GNU_PROPERTY_X86_FEATURE_1_IBT | GNU_PROPERTY_X86_FEATURE_1_SHSTK,
        )
        prop_val += b"\x00" * ((8 - len(prop_val) % 8) % 8)
        note_data += make_note("GNU", NT_GNU_PROPERTY_TYPE_0, prop_val)

    # Program headers count
    ph_count = 3 + (1 if with_relro else 0) + (1 if with_rwx_segment else 0)
    # Sections:
    # 0 NULL, 1 .interp, 2 .text, 3 .rodata, 4 .dynstr, 5 .dynsym, 6 .rela.plt,
    # 7 .dynamic, 8 .note.ABI, [9 .strtab, 10 .symtab], last .shstrtab
    sec_names = [
        ".interp", ".text", ".rodata", ".dynstr", ".dynsym",
        ".rela.plt", ".dynamic", ".note.gnu.build-id",
    ]
    if with_symtab:
        sec_names.extend([".strtab", ".symtab"])
    sec_names.append(".shstrtab")
    shstrtab_data, shstr_off = _make_strtab(sec_names)

    # Layout offsets after ehdr + phdrs
    cursor = ehdr_size + ph_count * phdr_size

    interp_off = cursor
    cursor += len(interp_data)

    # Align .text to 16 bytes
    cursor = (cursor + 15) & ~15
    text_off = cursor
    text_vaddr = base_vaddr + text_off

    # Reserve exact length of x86-64 .text so we can patch RIP-relative displacement to .rodata!
    # Instructions:
    # +0x00: endbr64                  (4B) f3 0f 1e fa
    # +0x04: push rbp                 (1B) 55
    # +0x05: mov rbp, rsp             (3B) 48 89 e5
    # +0x08: lea rdi, [rip + disp32]  (7B) 48 8d 3d <disp32>  -> next IP is text_vaddr + 0x0f
    # +0x0f: call helper_fn           (5B) e8 <rel32 to +0x1b>
    # +0x14: test eax, eax            (2B) 85 c0
    # +0x16: je +0x1a                 (2B) 74 02 (jumps to +0x1a)
    # +0x18: nop                      (1B) 90
    # +0x19: ret                      (1B) c3
    # +0x1a: ret                      (1B) c3
    # +0x1b: push rbp; mov rbp,rsp; ret (5B) 55 48 89 e5 c3  (helper_fn)
    text_len = 0x20
    cursor += text_len

    cursor = (cursor + 15) & ~15
    rodata_off = cursor
    rodata_vaddr = base_vaddr + rodata_off
    cursor += len(rodata_data)

    rip_disp = rodata_vaddr - (text_vaddr + 0x0F)
    helper_rel = (text_vaddr + 0x1B) - (text_vaddr + 0x14)
    text_data = (
        b"\xf3\x0f\x1e\xfa"
        + b"\x55"
        + b"\x48\x89\xe5"
        + b"\x48\x8d\x3d" + struct.pack("<i", rip_disp)
        + b"\xe8" + struct.pack("<i", helper_rel)
        + b"\x85\xc0"
        + b"\x74\x02"
        + b"\x90"
        + b"\xc3"
        + b"\xc3"
        + b"\x55\x48\x89\xe5\xc3"
    )
    assert len(text_data) == text_len

    # .dynstr
    dynstr_file_off = cursor
    cursor += len(dynstr_data)

    # .dynsym (entry 0 is STN_UNDEF)
    def make_sym64(name_off: int, bind: int, stype: int, shndx: int, val: int, sz: int) -> bytes:
        info = ((bind & 0xF) << 4) | (stype & 0xF)
        return struct.pack(f"{endian}IBBHQQ", name_off, info, 0, shndx, val, sz)

    dynsym_entries = [make_sym64(0, 0, 0, 0, 0, 0)]
    # index 1: system (UNDEF import)
    dynsym_entries.append(make_sym64(dynstr_off["system"], 1, 2, 0, 0, 0))
    # index 2: main (GLOBAL FUNC in .text = sec 2)
    dynsym_entries.append(make_sym64(dynstr_off["main"], 1, 2, 2, text_vaddr, 0x1B))
    if with_canary:
        dynsym_entries.append(make_sym64(dynstr_off["__stack_chk_fail"], 1, 2, 0, 0, 0))
    if with_fortify:
        dynsym_entries.append(make_sym64(dynstr_off["__printf_chk"], 1, 2, 0, 0, 0))
    dynsym_data = b"".join(dynsym_entries)
    dynsym_file_off = cursor
    cursor += len(dynsym_data)

    # .rela.plt (1 relocation pointing to dynsym index 1 = system)
    rela_data = struct.pack(f"{endian}QQq", base_vaddr + 0x3000, (1 << 32) | 7, 0)
    rela_off = cursor
    cursor += len(rela_data)

    # .dynamic
    dyn_entries = [
        (1, dynstr_off["libc.so.6"]),  # DT_NEEDED
        (5, base_vaddr + dynstr_file_off),  # DT_STRTAB
        (10, len(dynstr_data)),  # DT_STRSZ
    ]
    if rpath:
        dyn_entries.append((15, dynstr_off[rpath]))  # DT_RPATH
    if bind_now:
        dyn_entries.append((24, 0))  # DT_BIND_NOW
        dyn_entries.append((30, 0x8))  # DT_FLAGS DF_BIND_NOW
    if e_type == 3:
        dyn_entries.append((0x6FFFFFFB, 0x08000000 | (0x1 if bind_now else 0)))  # DT_FLAGS_1 DF_1_PIE
    dyn_entries.append((0, 0))  # DT_NULL
    dynamic_data = b"".join(struct.pack(f"{endian}qQ", tag, val) for tag, val in dyn_entries)
    dynamic_off = cursor
    cursor += len(dynamic_data)

    # .note.gnu.build-id
    note_off = cursor
    cursor += len(note_data)

    # Optional .strtab and .symtab
    if with_symtab:
        strtab_file_off = cursor
        cursor += len(strtab_data)
        symtab_data = b"".join(
            [
                make_sym64(0, 0, 0, 0, 0, 0),
                make_sym64(strtab_off["main"], 1, 2, 2, text_vaddr, 0x1B),
                make_sym64(strtab_off["helper_fn"], 0, 2, 2, text_vaddr + 0x1B, 5),
            ]
        )
        symtab_file_off = cursor
        cursor += len(symtab_data)
    else:
        strtab_file_off = symtab_file_off = 0
        symtab_data = b""

    shstrtab_off = cursor
    cursor += len(shstrtab_data)

    sh_off = cursor
    sh_count = 1 + len(sec_names)
    shstr_idx = sh_count - 1

    # Assemble body before shdrs
    blob = bytearray(ehdr_size + ph_count * phdr_size)
    # Build ELF64 Header
    e_ident = (
        b"\x7fELF"
        + bytes([2, 1 if endian == "<" else 2, 1, 0, 0])
        + b"\x00" * 7
    )
    ehdr = e_ident + struct.pack(
        f"{endian}HHIQQQIHHHHHH",
        e_type,
        e_machine,
        1,
        text_vaddr,
        ehdr_size,
        sh_off,
        0,
        ehdr_size,
        phdr_size,
        ph_count,
        shdr_size,
        sh_count,
        shstr_idx,
    )
    blob[0:ehdr_size] = ehdr

    def pack_phdr(p_type: int, p_flags: int, offset: int, vaddr: int, filesz: int, memsz: int) -> bytes:
        return struct.pack(
            f"{endian}IIQQQQQQ",
            p_type, p_flags, offset, vaddr, vaddr, filesz, memsz, 0x1000,
        )

    phdrs = bytearray()
    # PT_LOAD covering everything up to sh_off
    phdrs.extend(pack_phdr(1, 5, 0, base_vaddr, sh_off, sh_off))
    # PT_INTERP
    phdrs.extend(pack_phdr(3, 4, interp_off, base_vaddr + interp_off, len(interp_data), len(interp_data)))
    # PT_GNU_STACK
    phdrs.extend(pack_phdr(0x6474E551, 6 if nx_stack else 7, 0, 0, 0, 0))
    if with_relro:
        phdrs.extend(pack_phdr(0x6474E552, 4, rodata_off, rodata_vaddr, len(rodata_data), len(rodata_data)))
    if with_rwx_segment:
        phdrs.extend(pack_phdr(1, 7, rodata_off, rodata_vaddr, 64, 64))
    blob[ehdr_size : ehdr_size + len(phdrs)] = phdrs

    def pad_to(target_off: int) -> None:
        if len(blob) < target_off:
            blob.extend(b"\x00" * (target_off - len(blob)))

    for off, data in [
        (interp_off, interp_data),
        (text_off, text_data),
        (rodata_off, rodata_data),
        (dynstr_file_off, dynstr_data),
        (dynsym_file_off, dynsym_data),
        (rela_off, rela_data),
        (dynamic_off, dynamic_data),
        (note_off, note_data),
    ]:
        pad_to(off)
        blob.extend(data)

    if with_symtab:
        pad_to(strtab_file_off)
        blob.extend(strtab_data)
        pad_to(symtab_file_off)
        blob.extend(symtab_data)

    pad_to(shstrtab_off)
    blob.extend(shstrtab_data)
    pad_to(sh_off)

    def pack_shdr(
        name_i: int, stype: int, sflags: int, addr: int, off: int, sz: int, link: int = 0, info: int = 0, entsz: int = 0
    ) -> bytes:
        return struct.pack(
            f"{endian}IIQQQQIIQQ",
            name_i, stype, sflags, addr, off, sz, link, info, 8, entsz,
        )

    shdrs = [
        pack_shdr(0, 0, 0, 0, 0, 0),
        pack_shdr(shstr_off[".interp"], 1, 2, base_vaddr + interp_off, interp_off, len(interp_data)),
        pack_shdr(shstr_off[".text"], 1, 6, text_vaddr, text_off, len(text_data)),
        pack_shdr(shstr_off[".rodata"], 1, 2, rodata_vaddr, rodata_off, len(rodata_data)),
        pack_shdr(shstr_off[".dynstr"], 3, 2, base_vaddr + dynstr_file_off, dynstr_file_off, len(dynstr_data)),
        pack_shdr(shstr_off[".dynsym"], 11, 2, base_vaddr + dynsym_file_off, dynsym_file_off, len(dynsym_data), link=4, entsz=24),
        pack_shdr(shstr_off[".rela.plt"], 4, 2, base_vaddr + rela_off, rela_off, len(rela_data), link=5, entsz=24),
        pack_shdr(shstr_off[".dynamic"], 6, 3, base_vaddr + dynamic_off, dynamic_off, len(dynamic_data), link=4, entsz=16),
        pack_shdr(shstr_off[".note.gnu.build-id"], 7, 2, base_vaddr + note_off, note_off, len(note_data)),
    ]
    if with_symtab:
        shdrs.append(pack_shdr(shstr_off[".strtab"], 3, 0, 0, strtab_file_off, len(strtab_data)))
        shdrs.append(pack_shdr(shstr_off[".symtab"], 2, 0, 0, symtab_file_off, len(symtab_data), link=9, entsz=24))
    shdrs.append(pack_shdr(shstr_off[".shstrtab"], 3, 0, 0, shstrtab_off, len(shstrtab_data)))

    blob.extend(b"".join(shdrs))
    blob.extend(overlay)
    return bytes(blob)


def build_elf32_binary() -> bytes:
    """Build a minimal valid ELF32 LSB executable binary."""
    ehdr_size = 52
    phdr_size = 32
    shdr_size = 40
    base_vaddr = 0x08048000

    shstrtab_data, shstr_off = _make_strtab([".text", ".rodata", ".shstrtab"])
    text_data = b"\x55\x89\xe5\x31\xc0\x5d\xc3"
    rodata_data = b"hello_elf32\x00"

    ph_off = ehdr_size
    text_off = ehdr_size + 2 * phdr_size
    rodata_off = text_off + len(text_data)
    shstr_file_off = rodata_off + len(rodata_data)
    sh_off = shstr_file_off + len(shstrtab_data)

    e_ident = b"\x7fELF" + bytes([1, 1, 1, 3, 0]) + b"\x00" * 7
    ehdr = e_ident + struct.pack(
        "<HHIIIIIHHHHHH",
        2,  # ET_EXEC
        3,  # EM_386
        1,
        base_vaddr + text_off,
        ph_off,
        sh_off,
        0,
        ehdr_size,
        phdr_size,
        2,
        shdr_size,
        4,
        3,
    )

    phdrs = (
        struct.pack("<IIIIIIII", 1, 0, base_vaddr, base_vaddr, sh_off, sh_off, 5, 0x1000)
        + struct.pack("<IIIIIIII", 0x6474E551, 0, 0, 0, 0, 0, 6, 16)
    )

    shdrs = b"".join(
        [
            struct.pack("<IIIIIIIIII", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            struct.pack("<IIIIIIIIII", shstr_off[".text"], 1, 6, base_vaddr + text_off, text_off, len(text_data), 0, 0, 4, 0),
            struct.pack("<IIIIIIIIII", shstr_off[".rodata"], 1, 2, base_vaddr + rodata_off, rodata_off, len(rodata_data), 0, 0, 4, 0),
            struct.pack("<IIIIIIIIII", shstr_off[".shstrtab"], 3, 0, 0, shstr_file_off, len(shstrtab_data), 0, 0, 1, 0),
        ]
    )
    return ehdr + phdrs + text_data + rodata_data + shstrtab_data + shdrs


def build_sectionless_elf64() -> bytes:
    """Build a valid ELF64 binary with stripped section headers (e_shoff=0, e_shnum=0) and PT_DYNAMIC."""
    base_vaddr = 0x400000
    ehdr_size = 64
    phdr_size = 56
    ph_count = 2

    dynstr = b"\x00libcurl.so.4\x00"
    dynstr_off = ehdr_size + ph_count * phdr_size
    dynamic_off = dynstr_off + len(dynstr)
    dynamic_data = b"".join(
        [
            struct.pack("<qQ", 1, 1),  # DT_NEEDED -> libcurl.so.4
            struct.pack("<qQ", 5, base_vaddr + dynstr_off),  # DT_STRTAB
            struct.pack("<qQ", 10, len(dynstr)),  # DT_STRSZ
            struct.pack("<qQ", 0, 0),  # DT_NULL
        ]
    )
    total_sz = dynamic_off + len(dynamic_data)

    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0, 0]) + b"\x00" * 7
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        3, 62, 1, base_vaddr + ehdr_size, ehdr_size, 0, 0,
        ehdr_size, phdr_size, ph_count, 64, 0, 0,
    )
    phdrs = (
        struct.pack("<IIQQQQQQ", 1, 5, 0, base_vaddr, base_vaddr, total_sz, total_sz, 0x1000)
        + struct.pack("<IIQQQQQQ", 2, 6, dynamic_off, base_vaddr + dynamic_off, base_vaddr + dynamic_off, len(dynamic_data), len(dynamic_data), 8)
    )
    return ehdr + phdrs + dynstr + dynamic_data
