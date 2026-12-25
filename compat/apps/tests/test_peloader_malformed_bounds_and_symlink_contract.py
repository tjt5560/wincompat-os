#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only clean-room PE loader malformed-header, bounds & symlink fail-closed contract test.

Verifies `compat/peloader/` (`src/main.c`, `src/pe.c`, `src/loader.c`, `src/win32.c`,
`tools/corpus_coverage.py`):
  1. Fail-closed rejection of zero-byte, truncated, malformed DOS/PE/optional headers,
     section-table count overflow, section RVA/raw-offset overflow, and >1 GiB oversized files.
  2. Fail-closed rejection of symlinks, directories, FIFOs (non-blocking), and raw or
     `..`-traversed `/dev|/proc|/sys` paths.
  3. Deterministic offline `--coverage --json` output (`wcos-peload/report-v1`) on
     committed clean-room fixtures.
  4. Strict `MPL-2.0` SPDX headers and zero-network invariants across C and Python sources.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PELOADER_DIR = REPO_ROOT / "compat/peloader"
PELOADER_SRCS = (
    PELOADER_DIR / "src/pe.c",
    PELOADER_DIR / "src/loader.c",
    PELOADER_DIR / "src/win32.c",
    PELOADER_DIR / "src/main.c",
)
PELOADER_HDRS = (
    PELOADER_DIR / "src/pe.h",
    PELOADER_DIR / "src/win32.h",
)
CORPUS_COVERAGE = PELOADER_DIR / "tools/corpus_coverage.py"
FIXTURE_HELLO_MIN = PELOADER_DIR / "fixtures/bin/hello_min.exe"
FIXTURE_HELLO_CRT = PELOADER_DIR / "fixtures/bin/hello_crt.exe"

FORBIDDEN_C_NET_RE = re.compile(
    r"#\s*include\s*[<\"](sys/socket\.h|netdb\.h|netinet/in\.h|arpa/inet\.h|curl/curl\.h)[>\"]"
)
FORBIDDEN_PY_NET_MODULES = frozenset(
    {
        "urllib",
        "http",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "requests",
        "httpx",
        "aiohttp",
        "xmlrpc",
    }
)


def _build_minimal_pe64(
    *,
    e_lfanew: int = 0x80,
    pe_sig: bytes = b"PE\x00\x00",
    num_sections: int = 1,
    opt_magic: int = 0x20B,
    sec_rva: int = 0x1000,
    sec_vsize: int = 0x200,
    sec_raw_size: int = 0x200,
    sec_raw_ptr: int = 0x200,
) -> bytes:
    buf = bytearray(0x400)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    if e_lfanew + 4 <= len(buf):
        buf[e_lfanew : e_lfanew + 4] = pe_sig
    coff = e_lfanew + 4
    if coff + 20 <= len(buf):
        # Machine=AMD64, NumberOfSections, TimeDateStamp=0, SymTab=0, NumSyms=0, SizeOfOptHdr=0xF0, Chars=0x22
        struct.pack_into("<HHIIIHH", buf, coff, 0x8664, num_sections, 0, 0, 0, 0xF0, 0x0022)
    opt = coff + 20
    if opt + 0xF0 <= len(buf):
        struct.pack_into("<H", buf, opt, opt_magic)
        struct.pack_into("<I", buf, opt + 16, 0x1000)  # AddressOfEntryPoint
        struct.pack_into("<Q", buf, opt + 24, 0x140000000)  # ImageBase
        struct.pack_into("<II", buf, opt + 32, 0x1000, 0x200)  # SectionAlignment, FileAlignment
        struct.pack_into("<I", buf, opt + 56, 0x3000)  # SizeOfImage
        struct.pack_into("<I", buf, opt + 60, 0x200)  # SizeOfHeaders
        struct.pack_into("<H", buf, opt + 68, 3)  # Subsystem CUI
        struct.pack_into("<I", buf, opt + 108, 16)  # NumberOfRvaAndSizes
    sec = opt + 0xF0
    if sec + 40 <= len(buf):
        buf[sec : sec + 8] = b".text\x00\x00\x00"
        struct.pack_into(
            "<IIIIIIHHI",
            buf,
            sec + 8,
            sec_vsize,
            sec_rva,
            sec_raw_size,
            sec_raw_ptr,
            0,
            0,
            0,
            0,
            0x60000020,
        )
    return bytes(buf)


class TestPeloaderMalformedBoundsAndSymlinkContract(unittest.TestCase):
    _tmpdir: tempfile.TemporaryDirectory[str]
    _peload_bin: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="wcos-peload-contract-")
        out_bin = Path(cls._tmpdir.name) / "wcos-peload"
        cc = shutil.which("gcc") or shutil.which("cc")
        if cc:
            cmd = [
                cc,
                "-O2",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Wno-unused-parameter",
                "-o",
                str(out_bin),
                *(str(s) for s in PELOADER_SRCS),
            ]
            res = subprocess.run(cmd, cwd=str(REPO_ROOT), text=True, capture_output=True, check=False)
            if res.returncode != 0:
                raise RuntimeError(f"Failed to compile wcos-peload:\n{res.stderr}")
            cls._peload_bin = out_bin
        else:
            built = PELOADER_DIR / "build/wcos-peload"
            if not built.is_file():
                raise RuntimeError("Neither gcc nor compat/peloader/build/wcos-peload is available")
            cls._peload_bin = built

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmpdir.cleanup()

    def _run_peload(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(self._peload_bin), *args],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )

    def test_01_truncated_zero_byte_and_malformed_header_refusal(self) -> None:
        """Zero-byte, truncated, malformed headers, section/RVA overflows, and >1 GiB files fail closed."""
        with tempfile.TemporaryDirectory(prefix="wcos-pe-mal-") as td:
            root = Path(td)
            cases: dict[str, bytes] = {
                "empty.exe": b"",
                "tiny_mz.exe": b"MZ" + b"\x00" * 30,
                "bad_lfanew.exe": _build_minimal_pe64(e_lfanew=0x7FFFFFF0),
                "bad_sig.exe": _build_minimal_pe64(pe_sig=b"PX\x00\x00"),
                "bad_opt_magic.exe": _build_minimal_pe64(opt_magic=0x9999),
                "sec_count_overflow.exe": _build_minimal_pe64(num_sections=65535),
                "sec_raw_overflow.exe": _build_minimal_pe64(sec_raw_ptr=0xFFFFF000, sec_raw_size=0x2000),
                "sec_rva_overflow.exe": _build_minimal_pe64(sec_rva=0xFFFFF000, sec_vsize=0x2000),
            }
            for name, payload in cases.items():
                fp = root / name
                fp.write_bytes(payload)
                res = self._run_peload("--report", "--json", str(fp))
                self.assertNotEqual(res.returncode, 0, f"Expected fail-closed exit for {name}, got 0: {res.stdout}")

            # Sparse >1 GiB file rejected by EFBIG without allocating 1 GiB of RAM
            oversized = root / "oversized_sparse.exe"
            with open(oversized, "wb") as f:
                f.truncate((1 << 30) + 4096)
            res_big = self._run_peload("--report", "--json", str(oversized))
            self.assertNotEqual(res_big.returncode, 0, "Expected fail-closed EFBIG for >1 GiB file")

    def test_02_symlink_fifo_directory_and_system_path_traversal_refusal(self) -> None:
        """Symlinks, directories, FIFOs, and raw/traversed /dev|/proc|/sys paths are refused fail-closed."""
        with tempfile.TemporaryDirectory(prefix="wcos-pe-sym-") as td:
            root = Path(td)
            sym = root / "link_hello.exe"
            sym.symlink_to(FIXTURE_HELLO_MIN)

            fifo = root / "pipe.exe"
            os.mkfifo(fifo)

            trav_sys = str(root / "a" / "b" / ".." / ".." / ".." / ".." / ".." / ".." / "sys" / "kernel" / "notes")
            trav_dev = str(root / "a" / "b" / ".." / ".." / ".." / ".." / ".." / ".." / "dev" / "null")

            for target in (
                str(sym),
                str(root),
                str(fifo),
                "/dev/null",
                "/proc/version",
                "/sys/kernel/notes",
                trav_sys,
                trav_dev,
            ):
                res = self._run_peload("--report", "--json", target)
                self.assertNotEqual(res.returncode, 0, f"wcos-peload should refuse {target}")

    def test_03_deterministic_offline_json_report_on_committed_fixtures(self) -> None:
        """Committed clean-room PE fixtures produce valid, byte-identical JSON reports."""
        for fixture in (FIXTURE_HELLO_MIN, FIXTURE_HELLO_CRT):
            self.assertTrue(fixture.is_file(), f"Missing fixture {fixture}")
            r1 = self._run_peload("--coverage", "--json", str(fixture))
            r2 = self._run_peload("--coverage", "--json", str(fixture))
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(r1.stdout, r2.stdout)
            data = json.loads(r1.stdout)
            self.assertEqual(data.get("schema"), "wcos-peload/report-v1")
            self.assertIn("imports", data)

    def test_04_hygiene_spdx_and_zero_network_invariants(self) -> None:
        """All peloader C/H and Python sources carry strict MPL-2.0 SPDX and zero network code."""
        for cpath in (*PELOADER_SRCS, *PELOADER_HDRS):
            src = cpath.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:256], f"Missing SPDX in {cpath}")
            self.assertIsNone(FORBIDDEN_C_NET_RE.search(src), f"Forbidden network header in {cpath}")

        for pypath in (CORPUS_COVERAGE, Path(__file__).resolve()):
            src = pypath.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:256], f"Missing SPDX in {pypath}")
            tree = ast.parse(src, filename=str(pypath))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_PY_NET_MODULES, f"Forbidden import {top} in {pypath}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_PY_NET_MODULES, f"Forbidden import-from {top} in {pypath}")


if __name__ == "__main__":
    unittest.main()
