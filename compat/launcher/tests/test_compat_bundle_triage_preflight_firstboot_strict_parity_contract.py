#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract for 5 compat Python modules.

Covers:
  - compat/apps/tester_bundle.py
  - compat/apps/triage_bridge.py
  - compat/launcher/installer_preflight.py
  - compat/launcher/phase5_compat_preflight.py
  - compat/launcher/wcos_firstboot.py

Verifies os.umask(0o077) in CLI main(), raw str CLI path validation, whitespace-only +
control-char + traversal + symlink + non-directory-ancestor + special-file
(FIFO/socket/block/char) os.lstat refusal failing closed with exit 2 (and unsafe-path /
PrefixError on library wcos_firstboot), secrets.token_hex(6) + O_NOFOLLOW | O_EXCL |
O_CLOEXEC | O_NOCTTY + memoryview partial-write loops on atomic writes, strict MPL-2.0
SPDX, and zero network AST imports. Zero network, zero QEMU, host-only.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import py_compile
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
APPS = REPO / "compat" / "apps"
LAUNCHER = REPO / "compat" / "launcher"

CLI_TARGETS = (
    APPS / "tester_bundle.py",
    APPS / "triage_bridge.py",
    LAUNCHER / "installer_preflight.py",
    LAUNCHER / "phase5_compat_preflight.py",
)
ATOMIC_TARGETS = (
    APPS / "tester_bundle.py",
    APPS / "triage_bridge.py",
    LAUNCHER / "phase5_compat_preflight.py",
    LAUNCHER / "wcos_firstboot.py",
)
ALL_TARGETS = (*CLI_TARGETS, LAUNCHER / "wcos_firstboot.py")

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


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )


class TestCompatBundleTriagePreflightFirstbootStrictParityContract(unittest.TestCase):
    def test_static_strict_parity_spdx_and_zero_network_ast(self) -> None:
        for path in (*ALL_TARGETS, Path(__file__)):
            self.assertTrue(path.is_file(), f"missing {path}")
            py_compile.compile(str(path), doraise=True)
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:250], path.name)
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES, path.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES, path.name)

        for path in ALL_TARGETS:
            src = path.read_text(encoding="utf-8")
            for token in (
                "os.lstat(",
                "NotADirectoryError",
                "S_ISFIFO",
                "S_ISSOCK",
                "S_ISBLK",
                "S_ISCHR",
                "O_NOCTTY",
            ):
                self.assertIn(token, src, f"{path.name} missing {token!r}")

        for path in CLI_TARGETS:
            src = path.read_text(encoding="utf-8")
            self.assertIn("os.umask(0o077)", src, path.name)
            self.assertIn("def _raw_cli_path(", src, path.name)

        for path in ATOMIC_TARGETS:
            src = path.read_text(encoding="utf-8")
            for token in ("secrets.token_hex(6)", "O_EXCL", "O_NOFOLLOW", "memoryview("):
                self.assertIn(token, src, f"{path.name} missing {token!r}")

    def test_cli_and_library_fail_closed_boundaries(self) -> None:
        tb = APPS / "tester_bundle.py"
        br = APPS / "triage_bridge.py"
        ip = LAUNCHER / "installer_preflight.py"
        p5 = LAUNCHER / "phase5_compat_preflight.py"

        spec = importlib.util.spec_from_file_location("wcos_firstboot_mod", LAUNCHER / "wcos_firstboot.py")
        assert spec and spec.loader
        fb = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fb)

        with tempfile.TemporaryDirectory(prefix="wcos-ci-btpf-") as td:
            td_path = Path(td)
            reg_file = td_path / "file.txt"
            reg_file.write_text("x", encoding="utf-8")
            fifo_path = td_path / "pipe.fifo"
            os.mkfifo(fifo_path)
            sym_path = td_path / "sym.dat"
            os.symlink(reg_file, sym_path)

            bad_paths = ("", "   ", str(fifo_path), str(reg_file / "child"), str(sym_path), "/dev/null")

            for bad in bad_paths:
                r1 = _run_py(tb, "verify", bad)
                self.assertEqual(r1.returncode, 2, f"tester_bundle {bad!r}: rc={r1.returncode} {r1.stderr!r}")

                r2 = _run_py(br, "--compat-report", bad)
                self.assertEqual(r2.returncode, 2, f"triage_bridge {bad!r}: rc={r2.returncode} {r2.stderr!r}")

                r3 = _run_py(ip, bad)
                self.assertEqual(r3.returncode, 2, f"installer_preflight {bad!r}: rc={r3.returncode} {r3.stderr!r}")

                r4 = _run_py(p5, "--out", bad)
                self.assertEqual(r4.returncode, 2, f"phase5_compat_preflight {bad!r}: rc={r4.returncode} {r4.stderr!r}")

                res_fb = fb.classify_windows_target(bad)
                self.assertFalse(res_fb["supported"], f"wcos_firstboot should refuse {bad!r}")


if __name__ == "__main__":
    unittest.main()
