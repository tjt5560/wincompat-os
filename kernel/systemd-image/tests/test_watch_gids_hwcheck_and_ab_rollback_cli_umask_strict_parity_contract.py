#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only strict boundary-parity contract for host-watch, set_status_gids, stall-watch, wcos-hwcheck, and wcos_ab_rollback."""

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
    REPO / "kernel" / "systemd-image" / "host-watch.py",
    REPO / "kernel" / "systemd-image" / "set_status_gids.py",
    REPO / "kernel" / "systemd-image" / "stall-watch.py",
    REPO / "kernel" / "systemd-image" / "wcos-hwcheck.py",
    REPO / "kernel" / "systemd-image" / "wcos_ab_rollback.py",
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


class TestWatchGidsHwcheckAndAbRollbackCliUmaskStrictParity(unittest.TestCase):
    def test_spdx_umask_nondir_ancestor_no_type_path_and_zero_network_ast(self) -> None:
        for path in TARGETS:
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", src, str(path))
            self.assertIn("os.umask(0o077)", src, str(path))
            self.assertIn("non-directory ancestor refused", src, str(path))
            self.assertIn("O_NOFOLLOW", src, str(path))
            self.assertIn("O_NOCTTY", src, str(path))
            self.assertIsNone(re.search(r"type=(?:pathlib\.)?Path\b", src), str(path))
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name, FORBIDDEN_NET_MODULES, str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module, FORBIDDEN_NET_MODULES, str(path))

    def test_fail_closed_cli_on_empty_whitespace_nondir_ancestor_and_fifo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            notadir = root / "notadir"
            notadir.write_text("x", encoding="utf-8")
            nondir_child = str(notadir / "child")
            fifo = root / "pipe.fifo"
            os.mkfifo(fifo)
            ok_log = str(root / "ok.log")
            ok_out = str(root / "ok.out")

            exit2_cases = [
                # host-watch.py
                [sys.executable, str(TARGETS[0]), "READY", "", ok_out],
                [sys.executable, str(TARGETS[0]), "READY", nondir_child, ok_out],
                [sys.executable, str(TARGETS[0]), "READY", str(fifo), ok_out],
                # stall-watch.py
                [sys.executable, str(TARGETS[2]), "", ok_log, "1", "2", ok_out],
                [sys.executable, str(TARGETS[2]), nondir_child, ok_log, "1", "2", ok_out],
                [sys.executable, str(TARGETS[2]), str(fifo), ok_log, "1", "2", ok_out],
                # wcos-hwcheck.py
                [sys.executable, str(TARGETS[3]), "--sysfs", ""],
                [sys.executable, str(TARGETS[3]), "--sysfs", "   "],
                [sys.executable, str(TARGETS[3]), "--sysfs", nondir_child],
                [sys.executable, str(TARGETS[3]), "--sysfs", str(fifo)],
                # wcos_ab_rollback.py
                [sys.executable, str(TARGETS[4]), "--esp-dir", "", "status"],
                [sys.executable, str(TARGETS[4]), "--esp-dir", "   ", "status"],
                [sys.executable, str(TARGETS[4]), "--esp-dir", nondir_child, "status"],
                [sys.executable, str(TARGETS[4]), "--esp-dir", str(fifo), "status"],
            ]
            for cmd in exit2_cases:
                res = subprocess.run(cmd, capture_output=True, text=True, check=False)
                self.assertEqual(
                    res.returncode,
                    2,
                    f"expected exit 2 for {cmd!r}, got {res.returncode} stderr={res.stderr!r}",
                )

            # set_status_gids.py preserves exit 1 on unsafe rootfs paths
            for bad in ("", "   ", nondir_child, str(fifo)):
                res = subprocess.run(
                    [sys.executable, str(TARGETS[1]), bad],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 1, f"expected exit 1 for {bad!r}, got {res.returncode}")


if __name__ == "__main__":
    unittest.main()
