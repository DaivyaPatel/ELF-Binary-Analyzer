# ELF Binary Analyzer

A pure static reverse-engineering and binary-analysis toolkit for Linux **ELF32** and **ELF64** binaries (little-endian and big-endian), built entirely in Python with no web servers, databases, or external runtime dependencies required.

Inspect headers, segments, sections, symbols, relocations, exploit mitigations (`checksec`), Shannon entropy & packing anomalies, virtual-address-mapped strings & IOCs, x86/x86-64 disassembly with string/symbol cross-references, control-flow graphs (CFGs), and binary patch diffs directly from the terminal or Python.

---

## Key Capabilities

- **Pure-Python ELF32 / ELF64 Parser** (`elf_analyzer/parser.py`)
  - Parses `Ehdr`, `Phdr`, and `Shdr` for both little-endian (`ELFDATA2LSB`) and big-endian (`ELFDATA2MSB`) binaries.
  - Handles stripped or sectionless ELF binaries (`e_shoff == 0`) by falling back to `PT_DYNAMIC` and `PT_NOTE` segments.
  - Extracts `.dynsym`, `.symtab`, `DT_NEEDED` shared libraries, `.dynamic` tags, `SHT_REL`/`SHT_RELA` relocations (`x86_64`, `i386`, `AArch64`), and GNU notes (`NT_GNU_BUILD_ID`, `NT_GNU_ABI_TAG`, `NT_GNU_PROPERTY_TYPE_0`).
  - Bidirectional `vaddr_to_offset` / `offset_to_vaddr` translation and structural anomaly checks (RWX `PT_LOAD` segments, out-of-bounds sections, anomalous entry points).
- **Hardening & Exploit Mitigation Audit (`checksec`)** (`elf_analyzer/checksec.py`)
  - Detects **NX** (`PT_GNU_STACK`), **PIE** (`ET_DYN` + `PT_INTERP`/`DF_1_PIE`), **Partial/Full RELRO**, **Stack Canaries** (`__stack_chk_fail`), **FORTIFY_SOURCE** (`*_chk`), **Intel CET** (`IBT`, `SHSTK`), **AArch64 CFI** (`BTI`, `PAC`), insecure `RPATH`/`RUNPATH`, `TEXTREL`, and `RWX` segments with an overall `0–100` hardening score.
- **Entropy, Chi-Square & Overlay Scanner** (`elf_analyzer/entropy.py`)
  - Computes file-wide, per-section, and 64-window Shannon entropy (`0.0–8.0` bits/byte), Chi-square byte uniformity, Unicode sparkline profiles, packed section flagging (`>= 7.0` bits/byte), and trailing overlay detection.
- **Strings, IOC Extractor & Hexdump** (`elf_analyzer/strings.py`)
  - Extracts ASCII and UTF-16LE strings mapped to ELF sections and virtual addresses.
  - Categorizes URLs, IPv4 addresses, Unix paths, shell commands, anti-debug/sensitive APIs (`ptrace`, `TracerPid`, `LD_PRELOAD`, `execve`), and packer markers (`UPX!`, `MPRESS`).
  - Provides colorized 16-byte hex + ASCII dumps by section, file offset, or virtual address.
- **Disassembler, Xrefs & Control-Flow Graphs** (`elf_analyzer/disasm.py`)
  - Uses `capstone` automatically when installed for multi-architecture disassembly (`x86`, `x86_64`, `ARM`, `AArch64`, `MIPS`), with a zero-dependency native x86/x86-64 decoder fallback.
  - Annotates `call`/`jmp`/`jcc` targets with symbol/PLT names and resolves RIP-relative string cross-references (`; "/bin/sh"`).
  - Builds basic-block CFGs via `networkx.DiGraph` with Graphviz **DOT** and **Mermaid** export.
- **Binary Patch & Variant Diffing** (`elf_analyzer/diff.py`)
  - Compares two ELF binaries across file size, entropy deltas, hardening score/mitigation changes, added/removed/modified sections, shared libraries, symbols, and IOCs.
- **Rich Terminal CLI, Interactive Shell & Exporters** (`elf_analyzer/cli.py`, `elf_analyzer/report.py`)
  - Colorized terminal tables and panels powered by `rich` and `click`, an interactive `rev>` REPL shell, plus structured JSON and Markdown report exports.

---

## Project Structure

```text
ELF-Binary-Analyzer/
├── analyze.py                 # Top-level CLI runner
├── pyproject.toml             # Package metadata and `elf-analyzer` script entry point
├── requirements.txt           # Python dependencies
├── elf_analyzer/
│   ├── __init__.py
│   ├── constants.py           # ELF enums, flags, dynamic tags, relocation & note IDs
│   ├── parser.py              # Pure-Python ELF32/ELF64 parser & anomaly detector
│   ├── checksec.py            # Mitigation & hardware CFI auditor
│   ├── entropy.py             # Shannon entropy, chi-square & overlay scanner
│   ├── strings.py             # VAddr-mapped ASCII/UTF-16LE strings, IOCs & hexdump
│   ├── disasm.py              # Disassembler, xrefs & basic-block CFG builder
│   ├── diff.py                # Binary patch & variant diffing engine
│   ├── report.py              # Unified report builder + JSON / Markdown exporters
│   └── cli.py                 # Click + Rich CLI commands and interactive RE shell
└── tests/
    ├── fixtures.py            # Programmatic ELF32/ELF64 (LSB/MSB) binary fixtures
    ├── test_parser.py         # Parser, relocation, note & anomaly tests
    └── test_analysis.py       # Checksec, entropy, disasm, CFG, diff & CLI tests
```

---

## Installation

### Prerequisites
- Python 3.10+

### Install dependencies
```bash
git clone https://github.com/DaivyaPatel/ELF-Binary-Analyzer.git
cd ELF-Binary-Analyzer
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows:     .venv\Scripts\activate
pip install -r requirements.txt
# Optional: install editable package + capstone for multi-arch disassembly
pip install -e ".[disasm]"
```

---

## CLI Usage

Run via `python analyze.py <command>` (or `elf-analyzer <command>` if installed via `pip install -e .`):

```bash
# Full static inspection overview
python analyze.py inspect ./target.elf

# Detailed ELF header, program headers, .dynamic tags, and GNU notes
python analyze.py headers ./target.elf

# Section table with permissions, addresses, sizes, and entropy
python analyze.py sections ./target.elf

# Exploit mitigations & hardening score
python analyze.py checksec ./target.elf

# Symbols, DT_NEEDED libraries, and relocations
python analyze.py symbols ./target.elf --filter main --relocs

# VAddr-mapped strings and categorized IOCs
python analyze.py strings ./target.elf --min-len 5 --iocs-only

# Hexdump of a section, offset, or virtual address
python analyze.py hexdump ./target.elf --section .rodata --length 256

# Disassembly with symbol & string xref annotations
python analyze.py disasm ./target.elf --symbol main --count 60

# Extract basic-block Control-Flow Graph (table, dot, or mermaid)
python analyze.py cfg ./target.elf --symbol main --format mermaid

# Diff two ELF binaries (patch / variant comparison)
python analyze.py diff ./v1.elf ./v2.elf

# Export structured JSON or Markdown report
python analyze.py export ./target.elf -o report.json -f json
python analyze.py export ./target.elf -o report.md -f md

# Launch interactive reverse-engineering REPL
python analyze.py shell ./target.elf
```

---

## Python API Usage

```python
from elf_analyzer import analyze_binary, parse_elf
from elf_analyzer.disasm import build_cfg, cfg_to_mermaid

report = analyze_binary("target.elf")
print("Architecture:", report["elfHeader"]["machine"])
print("Hardening Score:", report["mitigations"]["score"])
print("Overall Entropy:", report["entropy"]["overall"])

elf = parse_elf("target.elf")
cfg = build_cfg(elf, symbol_name="main")
print(cfg_to_mermaid(cfg))
```

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```
