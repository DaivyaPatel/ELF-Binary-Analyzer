"""Unit and CLI integration tests for checksec, entropy, strings, disasm, CFG, diff, and CLI."""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from click.testing import CliRunner

from elf_analyzer.checksec import analyze_mitigations
from elf_analyzer.cli import cli
from elf_analyzer.diff import diff_binaries
from elf_analyzer.disasm import build_cfg, cfg_to_dot, cfg_to_mermaid, disassemble_range
from elf_analyzer.entropy import analyze_entropy, chi_square_uniformity, shannon_entropy
from elf_analyzer.parser import parse_elf
from elf_analyzer.report import analyze_binary, report_to_json, report_to_markdown
from elf_analyzer.strings import analyze_strings, format_hexdump
from tests.fixtures import build_elf64_binary


class TestAnalysisModules(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.hardened_path = self._write(
            "hardened.elf",
            build_elf64_binary(
                nx_stack=True,
                with_relro=True,
                bind_now=True,
                with_canary=True,
                with_fortify=True,
                with_cet=True,
                high_entropy_blob=True,
                overlay=b"TRAILING_OVERLAY_PAYLOAD_DATA" * 4,
            ),
        )
        self.insecure_path = self._write(
            "insecure.elf",
            build_elf64_binary(
                e_type=2,
                nx_stack=False,
                with_relro=False,
                bind_now=False,
                with_canary=False,
                with_fortify=False,
                with_cet=False,
                with_symtab=False,
                with_rwx_segment=True,
                rpath="./libs:/tmp",
            ),
        )

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.tmpdir.name, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def test_checksec_hardened_vs_insecure(self) -> None:
        hard = analyze_mitigations(parse_elf(self.hardened_path))
        insec = analyze_mitigations(parse_elf(self.insecure_path))

        self.assertEqual(hard["score"], 100)
        self.assertTrue(hard["nx"]["enabled"])
        self.assertEqual(hard["pie"]["status"], "enabled")
        self.assertEqual(hard["relro"]["status"], "full")
        self.assertTrue(hard["canary"]["enabled"])
        self.assertTrue(hard["fortify"]["enabled"])
        self.assertTrue(hard["cet"]["ibt"])
        self.assertTrue(hard["cet"]["shstk"])

        self.assertEqual(insec["score"], 0)
        self.assertFalse(insec["nx"]["enabled"])
        self.assertEqual(insec["pie"]["status"], "disabled")
        self.assertEqual(insec["relro"]["status"], "none")
        self.assertTrue(insec["stripped"])
        self.assertTrue(insec["insecureRpath"])
        self.assertTrue(len(insec["rwxSegments"]) > 0)

    def test_entropy_and_overlay(self) -> None:
        self.assertEqual(shannon_entropy(b"\x00" * 512), 0.0)
        uniform = bytes(range(256)) * 4
        self.assertAlmostEqual(shannon_entropy(uniform), 8.0, places=3)
        self.assertEqual(chi_square_uniformity(uniform), 0.0)

        ent = analyze_entropy(parse_elf(self.hardened_path))
        self.assertTrue(ent["packingSuspected"])
        self.assertTrue(ent["overlay"]["present"])
        self.assertGreater(ent["overlay"]["size"], 64)
        self.assertTrue(len(ent["sparkline"]) > 0)

    def test_strings_iocs_and_hexdump(self) -> None:
        elf = parse_elf(self.hardened_path)
        res = analyze_strings(elf)
        cats = res["categories"]

        self.assertIn("https://c2.example.invalid/stage2", cats["urls"])
        self.assertIn("10.20.30.40", cats["ips"])
        self.assertTrue(any("/bin/sh" in c for c in cats["commands"]))
        self.assertIn("ptrace", cats["suspiciousApis"])
        self.assertTrue(any(s["encoding"] == "utf-16le" and "TracerPid" in s["value"] for s in res["strings"]))
        self.assertTrue(any(s["vaddr"] is not None for s in res["strings"]))

        rows = format_hexdump(elf.raw[:32], base_addr=0)
        self.assertEqual(len(rows), 2)
        self.assertIn("7f 45 4c 46", rows[0]["hex"])

    def test_disassembly_xrefs_and_cfg(self) -> None:
        elf = parse_elf(self.hardened_path)
        dis = disassemble_range(elf, symbol_name="main")
        comments = [i.comment for i in dis["instructions"] if i.comment]
        self.assertTrue(any('"/bin/sh"' in c for c in comments))
        self.assertTrue(any("<helper_fn>" in c for c in comments))

        cfg = build_cfg(elf, symbol_name="main")
        self.assertGreaterEqual(cfg["blockCount"], 3)
        self.assertGreaterEqual(cfg["edgeCount"], 2)
        self.assertIn("digraph CFG", cfg_to_dot(cfg))
        self.assertIn("flowchart TD", cfg_to_mermaid(cfg))

    def test_diff_and_report_exports(self) -> None:
        delta = diff_binaries(self.insecure_path, self.hardened_path)
        self.assertEqual(delta["mitigations"]["scoreDelta"], 100)
        self.assertTrue(len(delta["mitigations"]["changes"]) >= 4)
        self.assertIn("__stack_chk_fail", delta["symbols"]["importsAdded"])
        self.assertIn("__printf_chk", delta["symbols"]["importsAdded"])

        report = analyze_binary(self.hardened_path)
        parsed_json = json.loads(report_to_json(report))
        self.assertEqual(parsed_json["elfHeader"]["machine"], "EM_X86_64")
        md = report_to_markdown(report)
        self.assertIn("# ELF Static Analysis Report", md)
        self.assertIn("Hardening Score", md)

    def test_cli_commands_end_to_end(self) -> None:
        runner = CliRunner()
        out_json = os.path.join(self.tmpdir.name, "out.json")
        out_md = os.path.join(self.tmpdir.name, "out.md")

        for args in [
            ["inspect", self.hardened_path],
            ["headers", self.hardened_path],
            ["sections", self.hardened_path],
            ["symbols", self.hardened_path, "--relocs"],
            ["checksec", self.hardened_path],
            ["strings", self.hardened_path, "--iocs-only"],
            ["hexdump", self.hardened_path, "--section", ".rodata", "--length", "64"],
            ["disasm", self.hardened_path, "--symbol", "main"],
            ["cfg", self.hardened_path, "--symbol", "main", "--format", "mermaid"],
            ["diff", self.insecure_path, self.hardened_path],
            ["export", self.hardened_path, "-o", out_json, "-f", "json"],
            ["export", self.hardened_path, "-o", out_md, "-f", "md"],
        ]:
            result = runner.invoke(cli, args)
            self.assertEqual(result.exit_code, 0, msg=f"CLI failed for {args}: {result.output}")

        self.assertTrue(os.path.isfile(out_json))
        self.assertTrue(os.path.isfile(out_md))

        # Test interactive shell EOF exit
        shell_res = runner.invoke(cli, ["shell", self.hardened_path], input="info\nchecksec\nquit\n")
        self.assertEqual(shell_res.exit_code, 0)
        self.assertIn("ELFCLASS64", shell_res.output)


if __name__ == "__main__":
    unittest.main()
