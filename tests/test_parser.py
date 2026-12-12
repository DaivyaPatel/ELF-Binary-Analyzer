"""Unit tests for pure-Python ELF32/ELF64 parser, relocations, notes, and anomalies."""

from __future__ import annotations

import os
import tempfile
import unittest

from elf_analyzer.parser import InvalidELFError, parse_elf
from tests.fixtures import build_elf32_binary, build_elf64_binary, build_sectionless_elf64


class TestELFParser(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.tmpdir.name, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def test_parse_elf64_lsb_full(self) -> None:
        path = self._write("sample64.elf", build_elf64_binary())
        elf = parse_elf(path)

        self.assertEqual(elf.header.elf_class, "ELFCLASS64")
        self.assertEqual(elf.header.data_encoding, "ELFDATA2LSB")
        self.assertEqual(elf.header.machine, "EM_X86_64")
        self.assertEqual(elf.header.elf_type, "ET_DYN")
        self.assertEqual(elf.interpreter, "/lib64/ld-linux-x86-64.so.2")

        self.assertIn("libc.so.6", elf.needed_libraries())
        self.assertIn("system", elf.imports())
        self.assertIn("main", elf.exports())

        self.assertEqual(len(elf.relocations), 1)
        self.assertEqual(elf.relocations[0].symbol, "system")
        self.assertEqual(elf.relocations[0].type_name, "R_X86_64_JUMP_SLOT")

        self.assertTrue(elf.gnu_properties.get("x86_ibt"))
        self.assertTrue(elf.gnu_properties.get("x86_shstk"))
        self.assertTrue(any(n.get("kind") == "NT_GNU_BUILD_ID" for n in elf.notes))

        # Bidirectional vaddr <-> offset mapping
        text_sec = elf.get_section(".text")
        self.assertIsNotNone(text_sec)
        self.assertEqual(elf.vaddr_to_offset(text_sec.addr), text_sec.offset)
        self.assertEqual(elf.offset_to_vaddr(text_sec.offset), text_sec.addr)

    def test_parse_elf64_big_endian(self) -> None:
        path = self._write("sample64_msb.elf", build_elf64_binary(endian=">", with_cet=False))
        elf = parse_elf(path)

        self.assertEqual(elf.header.data_encoding, "ELFDATA2MSB")
        self.assertEqual(elf.header.endian, ">")
        self.assertIn("libc.so.6", elf.needed_libraries())

    def test_parse_elf32_lsb(self) -> None:
        path = self._write("sample32.elf", build_elf32_binary())
        elf = parse_elf(path)

        self.assertEqual(elf.header.elf_class, "ELFCLASS32")
        self.assertEqual(elf.header.bits, 32)
        self.assertEqual(elf.header.machine, "EM_386")
        self.assertEqual(elf.header.elf_type, "ET_EXEC")
        self.assertIsNotNone(elf.get_section(".text"))

    def test_sectionless_elf_fallback(self) -> None:
        path = self._write("sectionless.elf", build_sectionless_elf64())
        elf = parse_elf(path)

        self.assertEqual(len(elf.sections), 0)
        self.assertIn("libcurl.so.4", elf.needed_libraries())
        self.assertTrue(any("Section header table is absent" in a for a in elf.anomalies))

    def test_rwx_anomaly_and_invalid_elf(self) -> None:
        rwx_path = self._write("rwx.elf", build_elf64_binary(with_rwx_segment=True))
        elf = parse_elf(rwx_path)
        self.assertTrue(any("RWX" in a for a in elf.anomalies))

        bad_path = self._write("bad.bin", b"MZ\x90\x00" + b"\x00" * 64)
        with self.assertRaises(InvalidELFError):
            parse_elf(bad_path)


if __name__ == "__main__":
    unittest.main()
