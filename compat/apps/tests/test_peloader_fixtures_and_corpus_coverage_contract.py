#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for compat/peloader fixtures and corpus_coverage.py.

Covers:
  - compat/peloader/fixtures/{Makefile,src/{hello_crt.c,hello_min.c,msgbox.c,unimpl.c}}
  - compat/peloader/fixtures/bin/{hello_crt.exe,hello_crt32.exe,hello_min.exe,msgbox.exe,unimpl.exe}
  - compat/peloader/tools/corpus_coverage.py

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import py_compile
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[3]
FIXTURES_DIR = REPO / "compat" / "peloader" / "fixtures"
FIXTURES_MAKEFILE = FIXTURES_DIR / "Makefile"
FIXTURES_SRC = FIXTURES_DIR / "src"
FIXTURES_BIN = FIXTURES_DIR / "bin"
CORPUS_COVERAGE_PY = REPO / "compat" / "peloader" / "tools" / "corpus_coverage.py"
SECRET_AUDIT_PY = REPO / "security" / "scanner-proto" / "secret_leak_audit.py"

SRC_FILES = (
    FIXTURES_SRC / "hello_crt.c",
    FIXTURES_SRC / "hello_min.c",
    FIXTURES_SRC / "msgbox.c",
    FIXTURES_SRC / "unimpl.c",
)

# (filename, expected COFF machine, expected optional header magic, expected subsystem)
BIN_SPECS = (
    ("hello_crt.exe", 0x8664, 0x020B, 3),
    ("hello_crt32.exe", 0x014C, 0x010B, 3),
    ("hello_min.exe", 0x8664, 0x020B, 3),
    ("msgbox.exe", 0x8664, 0x020B, 2),
    ("unimpl.exe", 0x8664, 0x020B, 3),
)

FORBIDDEN_WIN_NET_INCLUDES = ("<winsock2.h>", "<ws2tcpip.h>", "<wininet.h>", "<winhttp.h>")
FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket",
        "urllib",
        "urllib3",
        "http",
        "requests",
        "ftplib",
        "smtplib",
        "ssl",
        "aiohttp",
        "httpx",
        "xmlrpc",
        "asyncio",
    }
)
EICAR_PREFIX = "".join(("X5O!P%@", "AP[4\\PZX54(P^)", "7CC)7}$EICAR"))


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestPeloaderFixturesAndCorpusCoverageContract(unittest.TestCase):
    def test_peloader_fixture_sources_and_makefile_cleanroom_spdx(self) -> None:
        self.assertTrue(FIXTURES_MAKEFILE.is_file())
        makefile = FIXTURES_MAKEFILE.read_text(encoding="utf-8")
        for tok in (
            "x86_64-w64-mingw32-gcc",
            "i686-w64-mingw32-gcc",
            "--dynamicbase,--high-entropy-va",
            "bin/hello_min.exe",
            "bin/msgbox.exe",
            "bin/unimpl.exe",
            "bin/hello_crt.exe",
            "bin/hello_crt32.exe",
        ):
            self.assertIn(tok, makefile, f"fixtures/Makefile missing {tok!r}")

        expected_syms = {
            "hello_crt.c": ("printf(",),
            "hello_min.c": ("WriteFile(", "ExitProcess("),
            "msgbox.c": ("MessageBoxA(", "ExitProcess("),
            "unimpl.c": ("Beep(", "ExitProcess("),
        }
        for path in SRC_FILES:
            self.assertTrue(path.is_file(), f"missing {path}")
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:200], f"{path.name} missing MPL-2.0 SPDX")
            for inc in FORBIDDEN_WIN_NET_INCLUDES:
                self.assertNotIn(inc, text, f"{path.name} includes forbidden network header {inc}")
            for sym in expected_syms[path.name]:
                self.assertIn(sym, text, f"{path.name} missing expected symbol {sym!r}")

    def test_peloader_fixture_pe_binaries_valid_mz_pe_headers_and_arch(self) -> None:
        for name, exp_machine, exp_opt_magic, exp_subsys in BIN_SPECS:
            bpath = FIXTURES_BIN / name
            self.assertTrue(bpath.is_file() and not bpath.is_symlink(), f"missing binary {bpath}")
            data = bpath.read_bytes()
            self.assertGreater(len(data), 0x100, f"{name} too small")
            self.assertLess(len(data), 256 * 1024, f"{name} unexpectedly large ({len(data)} bytes)")
            self.assertEqual(data[:2], b"MZ", f"{name} missing MZ DOS header")

            (pe_off,) = struct.unpack_from("<I", data, 0x3C)
            self.assertLess(pe_off + 24 + 70, len(data), f"{name} e_lfanew out of bounds")
            self.assertEqual(data[pe_off : pe_off + 4], b"PE\x00\x00", f"{name} missing PE\\0\\0 signature")

            (machine,) = struct.unpack_from("<H", data, pe_off + 4)
            self.assertEqual(machine, exp_machine, f"{name} machine mismatch")

            opt_off = pe_off + 24
            (opt_magic,) = struct.unpack_from("<H", data, opt_off)
            self.assertEqual(opt_magic, exp_opt_magic, f"{name} optional header magic mismatch")

            (subsys,) = struct.unpack_from("<H", data, opt_off + 68)
            self.assertEqual(subsys, exp_subsys, f"{name} subsystem mismatch")

    def test_corpus_coverage_py_compile_cli_help_and_fail_closed(self) -> None:
        self.assertTrue(CORPUS_COVERAGE_PY.is_file())
        self.assertTrue(os.access(CORPUS_COVERAGE_PY, os.X_OK), "corpus_coverage.py must be executable")
        head = CORPUS_COVERAGE_PY.read_text(encoding="utf-8")[:300]
        self.assertTrue(head.startswith("#!/usr/bin/env python3"), "missing python3 shebang")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", head)
        py_compile.compile(str(CORPUS_COVERAGE_PY), doraise=True)

        help_res = subprocess.run(
            [sys.executable, str(CORPUS_COVERAGE_PY), "--help"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        for flag in ("--peload", "--work", "--corpus", "--json", "--report", "--write", "--check", "--out", "--all-images"):
            self.assertIn(flag, help_res.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            bad_peload = subprocess.run(
                [sys.executable, str(CORPUS_COVERAGE_PY), "--peload", "/nonexistent/wcos-peload", "--work", tmp, "--json"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(bad_peload.returncode, 0, "missing --peload must fail closed")

            skip_res = subprocess.run(
                [sys.executable, str(CORPUS_COVERAGE_PY), "--peload", os.path.realpath("/bin/true"), "--work", tmp, "--check"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(skip_res.returncode, 77, f"expected 77 SKIP with empty work dir, got {skip_res.returncode}: {skip_res.stderr}")

    def test_zero_secrets_personal_paths_and_spdx(self) -> None:
        self.assertIn("SPDX-License-Identifier: MPL-2.0", Path(__file__).read_text(encoding="utf-8")[:300])
        secret_audit = _load_module("wcos_secret_audit_peloader_fixtures", SECRET_AUDIT_PY)
        for path in (FIXTURES_MAKEFILE, CORPUS_COVERAGE_PY) + SRC_FILES:
            text = path.read_text(encoding="utf-8")
            findings = secret_audit.scan_text_for_secrets(str(path.relative_to(REPO)), text)
            self.assertEqual(findings, [], f"{path.relative_to(REPO)} secret_leak_audit hits: {findings}")
            for bad in ("/home/box", "/Users/", "C:\\Users\\", "BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", EICAR_PREFIX):
                self.assertNotIn(bad, text, f"{path.relative_to(REPO)} contains forbidden string {bad!r}")

    def test_zero_network_ast_invariants(self) -> None:
        for py_path in (CORPUS_COVERAGE_PY, Path(__file__)):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(root, FORBIDDEN_NET_MODULES, f"{py_path.name} imports {root!r}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(root, FORBIDDEN_NET_MODULES, f"{py_path.name} imports from {root!r}")


if __name__ == "__main__":
    unittest.main()
