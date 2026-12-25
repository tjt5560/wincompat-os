#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only strict boundary-parity contract for the final 5 kernel CLI modules + 100% kernel/**/*.py CLI inventory guard."""

from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
TARGETS = (
    REPO / "kernel" / "systemd-image" / "wcos_display_caps.py",
    REPO / "kernel" / "systemd-image" / "wcos_file_history.py",
    REPO / "kernel" / "systemd-image" / "wcos_hw_report.py",
    REPO / "kernel" / "systemd-image" / "wcos_live_persistence.py",
    REPO / "kernel" / "systemd-image" / "wcos_sleep_check.py",
)

FORBIDDEN_NET_MODULES = {
    "urllib",
    "urllib.request",
    "http",
    "http.client",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "xmlrpc",
}


class TestFinalKernelCliUmaskAndInventoryStrictParity(unittest.TestCase):
    def test_spdx_umask_nondir_ancestor_no_type_path_and_zero_network_ast(self) -> None:
        for path in TARGETS:
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", src, str(path))
            self.assertIn("os.umask(0o077)", src, str(path))
            self.assertIn("non-directory ancestor refused", src, str(path))
            self.assertIn("O_NOFOLLOW", src, str(path))
            self.assertIn("O_NOCTTY", src, str(path))
            self.assertIn("allow_nan=False", src, str(path))
            self.assertIsNone(re.search(r"type=(?:pathlib\.)?Path\b", src), str(path))
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name, FORBIDDEN_NET_MODULES, str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module, FORBIDDEN_NET_MODULES, str(path))

    def test_hundred_percent_kernel_python_cli_inventory_umask_and_offline_guard(self) -> None:
        tracked = subprocess.check_output(
            ["git", "ls-files", "kernel/*.py", "kernel/**/*.py"],
            cwd=REPO,
            text=True,
        ).splitlines()
        cli_files: list[Path] = []
        for rel in sorted(tracked):
            p = REPO / rel
            if "/tests/" in rel or p.name.startswith("test_"):
                continue
            src = p.read_text(encoding="utf-8")
            if "def main(" in src:
                cli_files.append(p)
                self.assertIn("os.umask(0o077)", src, f"missing os.umask(0o077) in {rel}")
                tree = ast.parse(src, filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            self.assertNotIn(alias.name, FORBIDDEN_NET_MODULES, rel)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        self.assertNotIn(node.module, FORBIDDEN_NET_MODULES, rel)
        self.assertGreaterEqual(len(cli_files), 22)

    def test_fail_closed_cli_on_empty_whitespace_nondir_ancestor_and_fifo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            notadir = root / "notadir"
            notadir.write_text("x", encoding="utf-8")
            nondir_child = str(notadir / "child")
            fifo = root / "pipe.fifo"
            os.mkfifo(fifo)

            exit2_empty_cases = [
                [sys.executable, str(TARGETS[0]), "--drm-root", "", "probe"],
                [sys.executable, str(TARGETS[0]), "get-profile", "--profile-file", "   "],
                [sys.executable, str(TARGETS[1]), "--backup-root", "", "timeline"],
                [sys.executable, str(TARGETS[1]), "--backup-root", "   ", "timeline"],
                [sys.executable, str(TARGETS[2]), "--out", ""],
                [sys.executable, str(TARGETS[2]), "--out", "   "],
                [sys.executable, str(TARGETS[2]), "--out", nondir_child],
                [sys.executable, str(TARGETS[2]), "--out", str(fifo)],
                [sys.executable, str(TARGETS[3]), "--persist-root", "", "status"],
                [sys.executable, str(TARGETS[3]), "--persist-root", "   ", "status"],
                [sys.executable, str(TARGETS[4]), "--sysfs-root", "", "probe"],
                [sys.executable, str(TARGETS[4]), "--sysfs-root", "   ", "probe"],
            ]
            for cmd in exit2_empty_cases:
                res = subprocess.run(cmd, capture_output=True, text=True, check=False)
                self.assertEqual(
                    res.returncode,
                    2,
                    f"expected exit 2 for {cmd!r}, got {res.returncode} stderr={res.stderr!r}",
                )

            nonzero_unsafe_cases = [
                [sys.executable, str(TARGETS[0]), "get-profile", "--profile-file", nondir_child],
                [sys.executable, str(TARGETS[0]), "get-profile", "--profile-file", str(fifo)],
                [sys.executable, str(TARGETS[1]), "--backup-root", nondir_child, "timeline"],
                [sys.executable, str(TARGETS[1]), "--backup-root", str(fifo), "timeline"],
                [sys.executable, str(TARGETS[3]), "--persist-root", nondir_child, "status"],
                [sys.executable, str(TARGETS[3]), "--persist-root", str(fifo), "status"],
                [sys.executable, str(TARGETS[4]), "--sysfs-root", nondir_child, "probe"],
                [sys.executable, str(TARGETS[4]), "--sysfs-root", str(fifo), "probe"],
            ]
            for cmd in nonzero_unsafe_cases:
                res = subprocess.run(cmd, capture_output=True, text=True, check=False)
                self.assertNotEqual(res.returncode, 0, f"expected fail-closed for {cmd!r}")


if __name__ == "__main__":
    unittest.main()
