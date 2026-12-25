#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only strict boundary-parity contract for merge_hardware_config, gpu-sysext, build_manifest, and gpu_timing_probe."""

from __future__ import annotations

import ast
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
TARGETS = (
    REPO / "kernel" / "config" / "merge_hardware_config.py",
    REPO / "kernel" / "sysext" / "build-gpu-sysext.py",
    REPO / "kernel" / "sysext" / "verify-gpu-sysext.py",
    REPO / "kernel" / "systemd-image" / "build_manifest.py",
    REPO / "kernel" / "systemd-image" / "gpu_timing_probe.py",
)

FORBIDDEN_NET_MODULES = {
    "urllib",
    "urllib.request",
    "http",
    "http.client",
    "socket",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "xmlrpc",
}


class TestSysextManifestAndGpuProbeCliUmaskStrictParity(unittest.TestCase):
    def test_spdx_umask_nondir_ancestor_and_zero_network_ast(self) -> None:
        for path in TARGETS:
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", src, str(path))
            self.assertIn("os.umask(0o077)", src, str(path))
            self.assertIn("non-directory ancestor refused", src, str(path))
            self.assertIn("O_NOFOLLOW", src, str(path))
            self.assertIn("O_NOCTTY", src, str(path))
            self.assertIn("allow_nan=False", src, str(path))
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name, FORBIDDEN_NET_MODULES, str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module, FORBIDDEN_NET_MODULES, str(path))

    def test_atomic_writers_use_secrets_o_excl_and_no_mkstemp(self) -> None:
        for rel in (
            "kernel/config/merge_hardware_config.py",
            "kernel/sysext/build-gpu-sysext.py",
        ):
            src = (REPO / rel).read_text(encoding="utf-8")
            self.assertIn("secrets.token_hex(6)", src, rel)
            self.assertIn("os.O_EXCL", src, rel)
            self.assertNotIn("tempfile.mkstemp", src, rel)

    def test_fail_closed_exit_2_on_empty_whitespace_nondir_ancestor_and_fifo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            notadir = root / "notadir"
            notadir.write_text("x", encoding="utf-8")
            nondir_child = str(notadir / "child")
            fifo = root / "pipe.fifo"
            os.mkfifo(fifo)

            cases = [
                # merge_hardware_config.py
                [sys.executable, str(TARGETS[0]), "--check", "--base", ""],
                [sys.executable, str(TARGETS[0]), "--check", "--base", "   "],
                [sys.executable, str(TARGETS[0]), "--check", "--base", nondir_child],
                [sys.executable, str(TARGETS[0]), "--check", "--base", str(fifo)],
                # build-gpu-sysext.py
                [sys.executable, str(TARGETS[1]), "--branch", "580", "--kernel-version", "7.3.9-wcos", "--modules-dir", "", "--userspace-dir", str(root), "--out-dir", str(root)],
                [sys.executable, str(TARGETS[1]), "--branch", "580", "--kernel-version", "7.3.9-wcos", "--modules-dir", nondir_child, "--userspace-dir", str(root), "--out-dir", str(root)],
                # verify-gpu-sysext.py
                [sys.executable, str(TARGETS[2]), ""],
                [sys.executable, str(TARGETS[2]), "   "],
                [sys.executable, str(TARGETS[2]), nondir_child],
                [sys.executable, str(TARGETS[2]), str(fifo)],
                # build_manifest.py
                [sys.executable, str(TARGETS[3]), "--verify", ""],
                [sys.executable, str(TARGETS[3]), "--verify", "   "],
                [sys.executable, str(TARGETS[3]), "--verify", nondir_child],
                [sys.executable, str(TARGETS[3]), "--verify", str(fifo)],
                # gpu_timing_probe.py
                [sys.executable, str(TARGETS[4]), "--out", ""],
                [sys.executable, str(TARGETS[4]), "--out", "   "],
                [sys.executable, str(TARGETS[4]), "--out", nondir_child],
                [sys.executable, str(TARGETS[4]), "--out", str(fifo)],
            ]
            for cmd in cases:
                res = subprocess.run(cmd, capture_output=True, text=True, check=False)
                self.assertEqual(
                    res.returncode,
                    2,
                    f"expected exit 2 for {cmd!r}, got {res.returncode} stderr={res.stderr!r}",
                )

    def test_positive_merge_hardware_config_atomic_output_mode_0600(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "merged.config"
            res = subprocess.run(
                [sys.executable, str(TARGETS[0]), "--merge", "--out", str(out)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(os.stat(out).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
