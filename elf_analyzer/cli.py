"""Rich + Click reverse-engineering CLI and interactive RE shell."""

from __future__ import annotations

import shlex
from pathlib import Path
from typing import Any

import click
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from . import __version__
from .checksec import analyze_mitigations
from .diff import diff_binaries
from .disasm import build_cfg, cfg_to_dot, cfg_to_mermaid, disassemble_range
from .entropy import analyze_entropy
from .parser import ELFBinary, InvalidELFError, parse_elf
from .report import build_report, report_to_json, report_to_markdown
from .strings import analyze_strings, extract_strings, format_hexdump

console = Console()


def parse_int_arg(value: str) -> int:
    return int(value.strip(), 0)


def _load_elf_or_exit(binary_path: str) -> ELFBinary:
    try:
        return parse_elf(binary_path)
    except (FileNotFoundError, InvalidELFError) as exc:
        raise click.ClickException(str(exc)) from exc


def _render_checksec(mit: dict[str, Any]) -> None:
    tbl = Table(title=f"Exploit Mitigations (Score: {mit['score']}/100)", box=box.ROUNDED)
    tbl.add_column("Mitigation", style="cyan bold")
    tbl.add_column("Status")
    tbl.add_column("Detail", style="dim")

    tbl.add_row(
        "NX",
        "[green]ENABLED[/green]" if mit["nx"]["enabled"] else "[red]DISABLED[/red]",
        mit["nx"]["detail"],
    )
    pie_st = mit["pie"]["status"]
    pie_style = "green" if pie_st in ("enabled", "dso") else ("yellow" if pie_st == "not_applicable" else "red")
    tbl.add_row("PIE", f"[{pie_style}]{pie_st.upper()}[/{pie_style}]", mit["pie"]["detail"])

    relro_st = mit["relro"]["status"]
    relro_style = "green" if relro_st == "full" else ("yellow" if relro_st == "partial" else "red")
    tbl.add_row("RELRO", f"[{relro_style}]{relro_st.upper()}[/{relro_style}]", mit["relro"]["detail"])

    tbl.add_row(
        "Stack Canary",
        "[green]PRESENT[/green]" if mit["canary"]["enabled"] else "[red]MISSING[/red]",
        mit["canary"]["detail"],
    )
    tbl.add_row(
        "FORTIFY_SOURCE",
        "[green]DETECTED[/green]" if mit["fortify"]["enabled"] else "[yellow]NONE[/yellow]",
        mit["fortify"]["detail"],
    )
    tbl.add_row(
        "Stripped (.symtab)",
        "[yellow]YES[/yellow]" if mit["stripped"] else "[green]NO[/green]",
        "No debug symbol table" if mit["stripped"] else "Symbol table intact",
    )
    cet = mit.get("cet", {})
    arm_cfi = mit.get("aarch64Cfi", {})
    cfi_bits = [
        name
        for name, enabled in (
            ("X86_IBT", cet.get("ibt")),
            ("X86_SHSTK", cet.get("shstk")),
            ("ARM_BTI", arm_cfi.get("bti")),
            ("ARM_PAC", arm_cfi.get("pac")),
        )
        if enabled
    ]
    tbl.add_row(
        "Hardware CFI",
        f"[green]{', '.join(cfi_bits)}[/green]" if cfi_bits else "[dim]None[/dim]",
        "GNU property note CFI bits",
    )
    tbl.add_row(
        "RPATH / RUNPATH",
        "[red]INSECURE[/red]" if mit["insecureRpath"] else "[green]SAFE[/green]",
        mit["rpath"] or mit["runpath"] or "None",
    )
    tbl.add_row(
        "TEXTREL / RWX",
        "[red]WARNING[/red]" if (mit["textrel"] or mit["rwxSegments"]) else "[green]CLEAN[/green]",
        f"textrel={mit['textrel']}, rwx_segments={mit['rwxSegments']}",
    )
    console.print(tbl)


def _render_sections(binary: ELFBinary, ent: dict[str, Any]) -> None:
    ent_map = {s["name"]: s for s in ent.get("sections", [])}
    tbl = Table(title="ELF Sections & Entropy", box=box.ROUNDED)
    tbl.add_column("#", justify="right", style="dim")
    tbl.add_column("Name", style="cyan")
    tbl.add_column("Type")
    tbl.add_column("Flags", style="magenta")
    tbl.add_column("VAddr", style="green")
    tbl.add_column("Offset")
    tbl.add_column("Size", justify="right")
    tbl.add_column("Entropy", justify="right")

    for sec in binary.sections:
        key = sec.name or f"<sec#{sec.index}>"
        s_ent = ent_map.get(key, {}).get("entropy", 0.0)
        ent_color = "red" if s_ent >= 7.0 else ("yellow" if s_ent >= 6.2 else "green")
        tbl.add_row(
            str(sec.index),
            sec.name or "<null>",
            sec.type,
            sec.flags,
            f"0x{sec.addr:x}",
            f"0x{sec.offset:x}",
            str(sec.size),
            f"[{ent_color}]{s_ent:.2f}[/{ent_color}]",
        )
    console.print(tbl)


def _render_disasm(res: dict[str, Any]) -> None:
    tbl = Table(
        title=f"Disassembly @ {res['startAddr']} ({res['machine']} via {res['engine']})",
        box=box.SIMPLE_HEAD,
    )
    tbl.add_column("Address", style="green")
    tbl.add_column("Bytes", style="dim")
    tbl.add_column("Mnemonic", style="cyan bold")
    tbl.add_column("Operands", style="white")
    tbl.add_column("Xrefs / Annotations", style="yellow")

    for insn in res["instructions"]:
        tbl.add_row(
            f"0x{insn.addr:x}",
            insn.raw_bytes.hex(" "),
            insn.mnemonic,
            insn.op_str,
            f"; {insn.comment}" if insn.comment else "",
        )
    console.print(tbl)


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=__version__, prog_name="elf-analyzer")
def cli() -> None:
    """Pure static reverse-engineering & ELF binary analysis toolkit."""


@cli.command()
@click.argument("binary")
def inspect(binary: str) -> None:
    """Full reverse-engineering overview (headers, checksec, entropy, IOCs, anomalies)."""
    elf = _load_elf_or_exit(binary)
    report = build_report(elf)
    hdr = report["elfHeader"]
    ent = report["entropy"]
    strs = report["suspiciousStrings"]

    summary = (
        f"[bold cyan]{report['filename']}[/bold cyan]  ({hdr['class']}, {hdr['machine']}, {hdr['data']})\n"
        f"Type: [bold]{hdr['type']}[/bold]   Entry: [green]{hdr['entryPoint']}[/green]   "
        f"Size: {hdr['fileSize']} bytes\n"
        f"SHA-256: [dim]{hdr['sha256']}[/dim]\n"
        f"Interpreter: {report['interpreter'] or 'None (static/DSO)'}\n"
        f"Entropy: [bold]{ent['overall']:.3f}[/bold] ({ent['classification']})  "
        f"Sparkline: [cyan]{ent['sparkline']}[/cyan]\n"
        f"Overlay: {'Yes (' + str(ent['overlay']['size']) + ' bytes @ ' + str(ent['overlay']['offsetHex']) + ')' if ent['overlay']['present'] else 'None'}\n"
        f"IOC Risk: [bold]{strs['riskLevel'].upper()}[/bold] ({strs['riskScore']}/100)  "
        f"Strings: {strs['totalExtracted']}   Imports: {len(report['symbols']['imports'])}"
    )
    console.print(Panel(summary, title="ELF Binary Overview", border_style="cyan"))
    _render_checksec(report["mitigations"])

    if report["anomalies"]:
        console.print(
            Panel(
                "\n".join(f"• {a}" for a in report["anomalies"]),
                title="Structural & RE Anomalies",
                border_style="red",
            )
        )

    if ent["packingReasons"]:
        console.print(
            Panel(
                "\n".join(f"• {r}" for r in ent["packingReasons"]),
                title="Packing / Entropy Warnings",
                border_style="yellow",
            )
        )

    cats = strs["categories"]
    if any(cats.values()):
        ioc_lines = []
        for k, vals in cats.items():
            if vals:
                ioc_lines.append(f"[cyan]{k}[/cyan]: {', '.join(vals[:8])}")
        console.print(Panel("\n".join(ioc_lines), title="IOC Highlights", border_style="magenta"))


@cli.command()
@click.argument("binary")
def headers(binary: str) -> None:
    """Display ELF header, program headers, dynamic tags, and GNU notes."""
    elf = _load_elf_or_exit(binary)
    hdr = elf.header.to_dict()

    htbl = Table(title="ELF Header", box=box.ROUNDED)
    htbl.add_column("Field", style="cyan")
    htbl.add_column("Value")
    for k, v in hdr.items():
        htbl.add_row(k, str(v))
    console.print(htbl)

    ptbl = Table(title="Program Headers (Segments)", box=box.ROUNDED)
    ptbl.add_column("#", justify="right", style="dim")
    ptbl.add_column("Type", style="cyan")
    ptbl.add_column("Flags", style="magenta")
    ptbl.add_column("Offset")
    ptbl.add_column("VAddr", style="green")
    ptbl.add_column("FileSz", justify="right")
    ptbl.add_column("MemSz", justify="right")
    for ph in elf.program_headers:
        ptbl.add_row(
            str(ph.index),
            ph.type,
            ph.flags,
            f"0x{ph.offset:x}",
            f"0x{ph.vaddr:x}",
            str(ph.filesz),
            str(ph.memsz),
        )
    console.print(ptbl)

    if elf.dynamic:
        dtbl = Table(title="Dynamic Section (.dynamic)", box=box.ROUNDED)
        dtbl.add_column("Tag", style="cyan")
        dtbl.add_column("Value / Address")
        for d in elf.dynamic:
            dtbl.add_row(d.tag, d.value_str or f"0x{d.val:x}")
        console.print(dtbl)

    if elf.notes:
        ntbl = Table(title="ELF Notes", box=box.ROUNDED)
        ntbl.add_column("Owner", style="cyan")
        ntbl.add_column("Kind")
        ntbl.add_column("Details")
        for n in elf.notes:
            detail = n.get("buildId") or n.get("abi") or ", ".join(n.get("properties", [])) or ""
            ntbl.add_row(n.get("name", ""), n.get("kind", str(n.get("type"))), detail)
        console.print(ntbl)


@cli.command()
@click.argument("binary")
def sections(binary: str) -> None:
    """List ELF sections with flags, virtual addresses, sizes, and entropy."""
    elf = _load_elf_or_exit(binary)
    ent = analyze_entropy(elf)
    _render_sections(elf, ent)


@cli.command()
@click.argument("binary")
@click.option("--filter", "name_filter", default="", help="Filter symbol names (case-insensitive)")
@click.option("--relocs", is_flag=True, help="Also display relocation entries")
def symbols(binary: str, name_filter: str, relocs: bool) -> None:
    """Inspect .dynsym, .symtab, DT_NEEDED libraries, and relocations."""
    elf = _load_elf_or_exit(binary)
    libs = elf.needed_libraries()
    console.print(
        Panel(
            ", ".join(libs) if libs else "None (static binary or no DT_NEEDED)",
            title="Shared Libraries (DT_NEEDED)",
            border_style="cyan",
        )
    )

    q = name_filter.strip().lower()
    stbl = Table(title="Symbols (.dynsym & .symtab)", box=box.ROUNDED)
    stbl.add_column("Table", style="magenta")
    stbl.add_column("Name", style="cyan")
    stbl.add_column("Bind")
    stbl.add_column("Type")
    stbl.add_column("Section")
    stbl.add_column("Value", style="green")
    stbl.add_column("Size", justify="right")

    for sym in elf.dynsym + elf.symtab:
        if q and q not in sym.name.lower():
            continue
        stbl.add_row(
            sym.table,
            sym.name,
            sym.bind,
            sym.type,
            sym.shndx,
            f"0x{sym.value:x}",
            str(sym.size),
        )
    console.print(stbl)

    if relocs:
        rtbl = Table(title="Relocations", box=box.ROUNDED)
        rtbl.add_column("Section", style="magenta")
        rtbl.add_column("Offset", style="green")
        rtbl.add_column("Type", style="cyan")
        rtbl.add_column("Symbol")
        rtbl.add_column("Addend", justify="right")
        for r in elf.relocations:
            if q and q not in r.symbol.lower():
                continue
            rtbl.add_row(
                r.section,
                f"0x{r.offset:x}",
                r.type_name,
                r.symbol or "-",
                str(r.addend) if r.addend is not None else "-",
            )
        console.print(rtbl)


@cli.command()
@click.argument("binary")
def checksec(binary: str) -> None:
    """Audit exploit mitigations (NX, PIE, RELRO, Canary, FORTIFY, CET)."""
    elf = _load_elf_or_exit(binary)
    _render_checksec(analyze_mitigations(elf))


@cli.command()
@click.argument("binary")
@click.option("--min-len", default=4, show_default=True, help="Minimum string length")
@click.option("--iocs-only", is_flag=True, help="Only show categorized IOC matches")
@click.option("--filter", "text_filter", default="", help="Substring filter")
def strings(binary: str, min_len: int, iocs_only: bool, text_filter: str) -> None:
    """Extract vaddr-mapped strings and categorized IOCs."""
    elf = _load_elf_or_exit(binary)
    report = analyze_strings(elf, min_len=min_len)
    cats = report["categories"]

    itbl = Table(
        title=f"IOC Summary (Risk: {report['riskLevel'].upper()} / {report['riskScore']}/100)",
        box=box.ROUNDED,
    )
    itbl.add_column("Category", style="cyan")
    itbl.add_column("Matches")
    for k, vals in cats.items():
        itbl.add_row(k, ", ".join(vals[:15]) if vals else "[dim]None[/dim]")
    console.print(itbl)

    if not iocs_only:
        q = text_filter.strip().lower()
        all_strs = extract_strings(elf, min_len=min_len)
        stbl = Table(title=f"Extracted Strings ({len(all_strs)} total)", box=box.SIMPLE_HEAD)
        stbl.add_column("Offset", style="dim")
        stbl.add_column("VAddr", style="green")
        stbl.add_column("Section", style="magenta")
        stbl.add_column("Enc")
        stbl.add_column("Value")
        shown = 0
        for item in all_strs:
            if q and q not in item.value.lower():
                continue
            stbl.add_row(
                f"0x{item.offset:x}",
                f"0x{item.vaddr:x}" if item.vaddr is not None else "-",
                item.section or "-",
                item.encoding,
                item.value[:160],
            )
            shown += 1
            if shown >= 200:
                break
        console.print(stbl)


@cli.command()
@click.argument("binary")
@click.option("--section", "section_name", default=None, help="Dump specific ELF section")
@click.option("--offset", "offset_str", default=None, help="File offset (hex or int)")
@click.option("--vaddr", "vaddr_str", default=None, help="Virtual address (hex or int)")
@click.option("--length", default=256, show_default=True, help="Number of bytes to dump")
def hexdump(
    binary: str,
    section_name: str | None,
    offset_str: str | None,
    vaddr_str: str | None,
    length: int,
) -> None:
    """Colorized hex + ASCII dump of a file offset, virtual address, or section."""
    elf = _load_elf_or_exit(binary)
    base_addr = 0
    if section_name:
        sec = elf.get_section(section_name)
        if not sec:
            raise click.ClickException(f"Section '{section_name}' not found")
        data = elf.read_section(sec)[:length]
        base_addr = sec.addr or sec.offset
    elif vaddr_str:
        vaddr = parse_int_arg(vaddr_str)
        off = elf.vaddr_to_offset(vaddr)
        if off is None:
            raise click.ClickException(f"Virtual address 0x{vaddr:x} not mapped in ELF")
        data = elf.raw[off : off + length]
        base_addr = vaddr
    else:
        off = parse_int_arg(offset_str) if offset_str else 0
        data = elf.raw[off : off + length]
        base_addr = off

    for row in format_hexdump(data, base_addr=base_addr):
        console.print(f"[green]{row['addr']}[/green]  [white]{row['hex']}[/white]  [cyan]|{row['ascii']}|[/cyan]")


@cli.command()
@click.argument("binary")
@click.option("--symbol", "symbol_name", default=None, help="Function/symbol name to disassemble")
@click.option("--addr", "addr_str", default=None, help="Start virtual address (hex or int)")
@click.option("--section", "section_name", default=None, help="Section name (default .text)")
@click.option("--count", default=60, show_default=True, help="Max instructions")
def disasm(
    binary: str,
    symbol_name: str | None,
    addr_str: str | None,
    section_name: str | None,
    count: int,
) -> None:
    """Disassemble ELF code with symbol and string cross-reference annotations."""
    elf = _load_elf_or_exit(binary)
    addr = parse_int_arg(addr_str) if addr_str else None
    try:
        res = disassemble_range(
            elf, symbol_name=symbol_name, addr=addr, section_name=section_name, max_count=count
        )
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    _render_disasm(res)


@cli.command()
@click.argument("binary")
@click.option("--symbol", "symbol_name", default=None, help="Target function symbol")
@click.option("--addr", "addr_str", default=None, help="Target virtual address")
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["table", "dot", "mermaid"]),
    default="table",
    show_default=True,
)
def cfg(binary: str, symbol_name: str | None, addr_str: str | None, fmt: str) -> None:
    """Build basic-block Control-Flow Graph (table, DOT, or Mermaid)."""
    elf = _load_elf_or_exit(binary)
    addr = parse_int_arg(addr_str) if addr_str else None
    try:
        cfg_data = build_cfg(elf, symbol_name=symbol_name, addr=addr)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc

    if fmt == "dot":
        click.echo(cfg_to_dot(cfg_data))
        return
    if fmt == "mermaid":
        click.echo(cfg_to_mermaid(cfg_data))
        return

    tbl = Table(
        title=f"CFG @ {cfg_data['startAddr']} ({cfg_data['blockCount']} blocks, {cfg_data['edgeCount']} edges)",
        box=box.ROUNDED,
    )
    tbl.add_column("Block", style="cyan")
    tbl.add_column("Range", style="green")
    tbl.add_column("Insns", justify="right")
    tbl.add_column("Edges")
    for blk in cfg_data["blocks"]:
        edges_str = ", ".join(f"0x{dst:x} ({kind})" for dst, kind in blk.edges) or "RET/EXIT"
        tbl.add_row(
            f"0x{blk.start_addr:x}",
            f"0x{blk.start_addr:x}..0x{blk.end_addr:x}",
            str(len(blk.instructions)),
            edges_str,
        )
    console.print(tbl)


@cli.command()
@click.argument("bin_a")
@click.argument("bin_b")
def diff(bin_a: str, bin_b: str) -> None:
    """Compare two ELF binaries (mitigations, sections, entropy, symbols, IOCs)."""
    try:
        res = diff_binaries(bin_a, bin_b)
    except (FileNotFoundError, InvalidELFError) as exc:
        raise click.ClickException(str(exc)) from exc

    hdr = res["headers"]
    mit = res["mitigations"]
    console.print(
        Panel(
            f"A: {hdr['a']['path']} ({hdr['a']['fileSize']} B)\n"
            f"B: {hdr['b']['path']} ({hdr['b']['fileSize']} B)\n"
            f"Size Delta: {hdr['sizeDelta']:+d} B   Entropy Delta: {hdr['entropyDelta']:+.4f}   "
            f"Hardening Score: {mit['scoreBefore']} -> {mit['scoreAfter']} ({mit['scoreDelta']:+d})",
            title="Binary Diff Summary",
            border_style="cyan",
        )
    )

    if mit["changes"]:
        mtbl = Table(title="Mitigation Changes", box=box.ROUNDED)
        mtbl.add_column("Field", style="cyan")
        mtbl.add_column("Before", style="yellow")
        mtbl.add_column("After", style="green")
        for c in mit["changes"]:
            mtbl.add_row(c["field"], str(c["before"]), str(c["after"]))
        console.print(mtbl)

    sec = res["sections"]
    if sec["modified"] or sec["added"] or sec["removed"]:
        stbl = Table(title="Section Deltas", box=box.ROUNDED)
        stbl.add_column("Section", style="cyan")
        stbl.add_column("Change")
        stbl.add_column("Size Delta", justify="right")
        stbl.add_column("Entropy Delta", justify="right")
        for s in sec["added"]:
            stbl.add_row(s["name"], "[green]ADDED[/green]", f"+{s['size']}", f"{s['entropy']:.2f}")
        for s in sec["removed"]:
            stbl.add_row(s["name"], "[red]REMOVED[/red]", f"-{s['size']}", f"{s['entropy']:.2f}")
        for s in sec["modified"]:
            stbl.add_row(
                s["name"],
                "[yellow]MODIFIED[/yellow]",
                f"{s['sizeDelta']:+d}",
                f"{s['entropyDelta']:+.2f}",
            )
        console.print(stbl)


@cli.command()
@click.argument("binary")
@click.option("-o", "--output", "out_path", required=True, help="Output file path")
@click.option(
    "-f",
    "--format",
    "fmt",
    type=click.Choice(["json", "md"]),
    default="json",
    show_default=True,
)
def export(binary: str, out_path: str, fmt: str) -> None:
    """Export full static analysis report to JSON or Markdown."""
    elf = _load_elf_or_exit(binary)
    report = build_report(elf)
    text = report_to_json(report) if fmt == "json" else report_to_markdown(report)
    Path(out_path).write_text(text, encoding="utf-8")
    console.print(f"[green]Exported {fmt.upper()} report to {out_path}[/green]")


@cli.command()
@click.argument("binary")
def shell(binary: str) -> None:
    """Launch an interactive reverse-engineering REPL shell on an ELF binary."""
    elf = _load_elf_or_exit(binary)
    console.print(
        Panel(
            f"Loaded [bold cyan]{Path(binary).name}[/bold cyan] ({elf.header.elf_class}, {elf.header.machine}, entry=0x{elf.header.entry_point:x})\n"
            "Commands: [bold]info[/bold], [bold]checksec[/bold], [bold]sections[/bold], [bold]symbols [filter][/bold], "
            "[bold]relocs[/bold], [bold]disasm [sym|0xaddr][/bold], [bold]cfg [sym|0xaddr][/bold], "
            "[bold]strings [filter][/bold], [bold]hex [section|0xoff][/bold], [bold]help[/bold], [bold]quit[/bold]",
            title="ELF Interactive RE Shell",
            border_style="cyan",
        )
    )

    while True:
        try:
            raw_line = console.input("[bold cyan]rev>[/bold cyan] ").strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\nExiting shell.")
            break
        if not raw_line:
            continue
        parts = shlex.split(raw_line)
        cmd, args = parts[0].lower(), parts[1:]

        if cmd in ("quit", "exit", "q"):
            break
        if cmd == "help":
            console.print(
                "info | checksec | sections | symbols [filter] | relocs | disasm [sym|0xaddr] | cfg [sym|0xaddr] | strings [filter] | hex [section|0xoff] | quit"
            )
        elif cmd == "info":
            hdr = elf.header.to_dict()
            console.print(f"{hdr['class']} {hdr['machine']} {hdr['type']} entry={hdr['entryPoint']} size={hdr['fileSize']} sha256={hdr['sha256']}")
        elif cmd == "checksec":
            _render_checksec(analyze_mitigations(elf))
        elif cmd == "sections":
            _render_sections(elf, analyze_entropy(elf))
        elif cmd == "symbols":
            q = args[0].lower() if args else ""
            for sym in (elf.dynsym + elf.symtab)[:100]:
                if not q or q in sym.name.lower():
                    console.print(f"[magenta]{sym.table}[/magenta] 0x{sym.value:x} {sym.bind} {sym.type} [cyan]{sym.name}[/cyan]")
        elif cmd == "relocs":
            for r in elf.relocations[:100]:
                console.print(f"{r.section} 0x{r.offset:x} {r.type_name} [cyan]{r.symbol}[/cyan]")
        elif cmd == "disasm":
            target = args[0] if args else None
            try:
                if target and target.startswith("0x"):
                    res = disassemble_range(elf, addr=parse_int_arg(target), max_count=40)
                elif target:
                    res = disassemble_range(elf, symbol_name=target, max_count=40)
                else:
                    res = disassemble_range(elf, section_name=".text", max_count=40)
                _render_disasm(res)
            except ValueError as exc:
                console.print(f"[red]{exc}[/red]")
        elif cmd == "cfg":
            target = args[0] if args else None
            try:
                if target and target.startswith("0x"):
                    c = build_cfg(elf, addr=parse_int_arg(target))
                elif target:
                    c = build_cfg(elf, symbol_name=target)
                else:
                    c = build_cfg(elf)
                console.print(cfg_to_mermaid(c))
            except ValueError as exc:
                console.print(f"[red]{exc}[/red]")
        elif cmd == "strings":
            q = args[0].lower() if args else ""
            for s in extract_strings(elf)[:150]:
                if not q or q in s.value.lower():
                    vstr = f"0x{s.vaddr:x}" if s.vaddr is not None else "-"
                    console.print(f"0x{s.offset:x} ({vstr}) [{s.section or '-'}] {s.value}")
        elif cmd == "hex":
            arg = args[0] if args else None
            if arg and arg.startswith("."):
                sec = elf.get_section(arg)
                if not sec:
                    console.print(f"[red]Section {arg} not found[/red]")
                    continue
                data, base = elf.read_section(sec)[:128], sec.addr or sec.offset
            else:
                off = parse_int_arg(arg) if arg else 0
                data, base = elf.raw[off : off + 128], off
            for row in format_hexdump(data, base_addr=base):
                console.print(f"[green]{row['addr']}[/green]  {row['hex']}  [cyan]|{row['ascii']}|[/cyan]")
        else:
            console.print(f"[yellow]Unknown command '{cmd}'. Type 'help'.[/yellow]")


def main() -> None:
    cli()
