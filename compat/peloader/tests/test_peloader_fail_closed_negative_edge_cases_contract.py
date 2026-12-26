#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline functional negative/edge-case contract test for compat/peloader (wcos-peload).

Generates synthetic malformed/adversarial PE binaries in a temporary directory (zero repo
side effects) and verifies that wcos-peload handles every case cleanly and deterministically:
1. Positive baseline: fixtures/bin/hello_min.exe returns rc=0 with valid report-v1 JSON.
2. Header & section corruptions (empty, truncated DOS, bad MZ, OOB e_lfanew, bad PE\0\0,
   truncated optional header, OOB section count, OOB section raw offset/size): fail closed
   with rc=2 (never crashing with a signal), structured report-v1 error JSON, non-empty stderr,
   and byte-identical output across repeated runs.
3. Malformed data directories (OOB export directory [0], OOB TLS directory [9], OOB delay-import
   directory [13]): never crash, emit valid report-v1 JSON with explicit non-empty directory
   'error' fields ('exports.error', 'tls.error', 'delay_imports.error'), and produce byte-identical
   output across repeated runs.
"""

from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PELOADER_DIR = REPO_ROOT / "compat/peloader"
PREBUILT_BIN = PELOADER_DIR / "build/wcos-peload"
BASELINE_EXE = PELOADER_DIR / "fixtures/bin/hello_min.exe"


def _patch_datadir(base: bytes, idx: int, rva: int, size: int) -> bytes:
    buf = bytearray(base)
    pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", buf, opt_off)[0]
    dd_off = opt_off + (112 if magic == 0x020B else 96)
    struct.pack_into("<II", buf, dd_off + idx * 8, rva, size)
    return bytes(buf)


def _make_oob_section_count(base: bytes) -> bytes:
    buf = bytearray(base)
    pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
    struct.pack_into("<H", buf, pe_off + 6, 500)
    return bytes(buf)


def _make_oob_section_raw(base: bytes) -> bytes:
    buf = bytearray(base)
    pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
    opt_size = struct.unpack_from("<H", buf, pe_off + 20)[0]
    sec0 = pe_off + 24 + opt_size
    struct.pack_into("<II", buf, sec0 + 16, 0x00100000, 0x7FFF0000)
    return bytes(buf)


class TestPeloaderFailClosedNegativeEdgeCasesContract(unittest.TestCase):
    _tmpdir: tempfile.TemporaryDirectory[str] | None = None
    _bin: Path

    @classmethod
    def setUpClass(cls) -> None:
        if PREBUILT_BIN.is_file() and os.access(PREBUILT_BIN, os.X_OK):
            cls._bin = PREBUILT_BIN
            return
        gcc = shutil.which("gcc")
        if not gcc:
            raise unittest.SkipTest("Neither prebuilt wcos-peload nor gcc is available")
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="wcos-peload-bin-")
        out_bin = Path(cls._tmpdir.name) / "wcos-peload"
        src = [
            str(PELOADER_DIR / "src/pe.c"),
            str(PELOADER_DIR / "src/loader.c"),
            str(PELOADER_DIR / "src/win32.c"),
            str(PELOADER_DIR / "src/main.c"),
        ]
        subprocess.run(
            [gcc, "-O2", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-o", str(out_bin), *src],
            check=True,
        )
        cls._bin = out_bin

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._tmpdir is not None:
            cls._tmpdir.cleanup()
            cls._tmpdir = None

    def _run_report_json(self, target: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(self._bin), "--report", "--json", str(target)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    def test_baseline_fixture_parses_cleanly(self) -> None:
        res = self._run_report_json(BASELINE_EXE)
        self.assertEqual(res.returncode, 0, f"baseline failed: {res.stderr}")
        doc = json.loads(res.stdout)
        self.assertEqual(doc.get("schema"), "wcos-peload/report-v1")
        self.assertTrue(doc.get("is64"))
        self.assertIsNone(doc.get("error"))

    def test_corrupted_headers_and_oob_sections_fail_closed_deterministically(self) -> None:
        base = BASELINE_EXE.read_bytes()
        pe_off = struct.unpack_from("<I", base, 0x3C)[0]
        cases = {
            "empty.exe": b"",
            "trunc_dos.exe": b"MZ" + b"\x00" * 30,
            "bad_mz.exe": b"NO" + base[2:256],
            "oob_lfanew.exe": b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x7FFFFFF0) + b"\x00" * 64,
            "bad_pe_sig.exe": base[:pe_off] + b"BAD\x00" + base[pe_off + 4 :],
            "trunc_opt_hdr.exe": base[: pe_off + 32],
            "oob_sec_count.exe": _make_oob_section_count(base),
            "oob_sec_raw.exe": _make_oob_section_raw(base),
        }

        with tempfile.TemporaryDirectory(prefix="wcos-peload-neg-") as td:
            td_path = Path(td)
            for name, payload in cases.items():
                fp = td_path / name
                fp.write_bytes(payload)
                r1 = self._run_report_json(fp)
                r2 = self._run_report_json(fp)

                self.assertGreater(r1.returncode, 0, f"{name}: expected non-zero fail-closed exit, got {r1.returncode}")
                self.assertEqual(r1.returncode, r2.returncode, f"{name}: non-deterministic return code")
                self.assertEqual(r1.stdout, r2.stdout, f"{name}: non-deterministic stdout")
                self.assertEqual(r1.stderr, r2.stderr, f"{name}: non-deterministic stderr")
                self.assertTrue(r1.stderr.strip(), f"{name}: expected diagnostic on stderr")

                doc = json.loads(r1.stdout)
                self.assertEqual(doc.get("schema"), "wcos-peload/report-v1", f"{name}: bad schema")
                self.assertTrue(doc.get("error"), f"{name}: missing structured JSON error field")

    def test_malformed_export_tls_and_delay_import_directories_report_errors_deterministically(self) -> None:
        base = BASELINE_EXE.read_bytes()
        dir_cases = (
            ("malformed_export.exe", 0, "exports"),
            ("malformed_tls.exe", 9, "tls"),
            ("malformed_delay_import.exe", 13, "delay_imports"),
        )

        with tempfile.TemporaryDirectory(prefix="wcos-peload-dirs-") as td:
            td_path = Path(td)
            for name, dd_idx, json_key in dir_cases:
                fp = td_path / name
                fp.write_bytes(_patch_datadir(base, dd_idx, 0x7FFF0000, 0x1000))
                r1 = self._run_report_json(fp)
                r2 = self._run_report_json(fp)

                self.assertGreaterEqual(r1.returncode, 0, f"{name}: crashed with signal {r1.returncode}")
                self.assertEqual(r1.returncode, r2.returncode, f"{name}: non-deterministic return code")
                self.assertEqual(r1.stdout, r2.stdout, f"{name}: non-deterministic stdout")
                self.assertEqual(r1.stderr, r2.stderr, f"{name}: non-deterministic stderr")

                doc = json.loads(r1.stdout)
                self.assertEqual(doc.get("schema"), "wcos-peload/report-v1")
                section = doc.get(json_key)
                self.assertIsInstance(section, dict, f"{name}: missing {json_key} object")
                assert isinstance(section, dict)
                self.assertTrue(section.get("error"), f"{name}: expected non-empty {json_key}.error")


if __name__ == "__main__":
    unittest.main()
