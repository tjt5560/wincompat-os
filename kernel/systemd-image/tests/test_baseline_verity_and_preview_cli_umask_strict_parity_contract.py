#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only strict boundary-parity contract for baseline, verity-sig, and preview CLI tools."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
TARGETS = (
    REPO / "kernel" / "baseline" / "compare-baselines.py",
    REPO / "kernel" / "baseline" / "measure-hardware-baseline.py",
    REPO / "kernel" / "baseline" / "phase6_constrained_tuning.py",
    REPO / "kernel" / "config" / "check_verity_sig.py",
    REPO / "kernel" / "preview" / "check_test_only.py",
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


class TestBaselineVerityAndPreviewCliUmaskStrictParity(unittest.TestCase):
    def test_spdx_umask_non_dir_ancestor_and_zero_network_ast(self) -> None:
        for path in TARGETS:
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src, str(path))
            self.assertIn("os.umask(0o077)", src, str(path))
            self.assertIn("non-directory ancestor refused", src, str(path))
            self.assertIn("O_NOFOLLOW", src, str(path))
            self.assertIn("O_NOCTTY", src, str(path))
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name, FORBIDDEN_NET_MODULES, str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module, FORBIDDEN_NET_MODULES, str(path))

    def test_atomic_writers_use_secrets_o_excl_o_nofollow_and_no_nan(self) -> None:
        for rel in (
            "kernel/baseline/compare-baselines.py",
            "kernel/baseline/measure-hardware-baseline.py",
            "kernel/baseline/phase6_constrained_tuning.py",
        ):
            src = (REPO / rel).read_text(encoding="utf-8")
            self.assertIn("secrets.token_hex(6)", src, rel)
            self.assertIn("os.O_EXCL", src, rel)
            self.assertIn("os.fsync(fd)", src, rel)
            if rel != "kernel/baseline/compare-baselines.py":
                self.assertIn("allow_nan=False", src, rel)

    def test_fail_closed_exit_2_on_empty_whitespace_traversal_and_nondir_ancestor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            reg_file = root / "notadir"
            reg_file.write_text("x", encoding="utf-8")
            nondir_child = str(reg_file / "child")
            fifo = root / "pipe.fifo"
            os.mkfifo(fifo)

            cases = [
                # compare-baselines.py
                ([sys.executable, str(TARGETS[0]), ""],),
                ([sys.executable, str(TARGETS[0]), "   "],),
                ([sys.executable, str(TARGETS[0]), nondir_child],),
                ([sys.executable, str(TARGETS[0]), str(fifo)],),
                # measure-hardware-baseline.py
                ([sys.executable, str(TARGETS[1]), "--from-log", ""],),
                ([sys.executable, str(TARGETS[1]), "--from-log", "   "],),
                ([sys.executable, str(TARGETS[1]), "--from-log", nondir_child],),
                ([sys.executable, str(TARGETS[1]), "--from-log", str(fifo)],),
                # phase6_constrained_tuning.py
                ([sys.executable, str(TARGETS[2]), "--baseline-dir", ""],),
                ([sys.executable, str(TARGETS[2]), "--baseline-dir", "   "],),
                ([sys.executable, str(TARGETS[2]), "--baseline-dir", nondir_child],),
                ([sys.executable, str(TARGETS[2]), "--baseline-dir", str(fifo)],),
                # check_verity_sig.py
                ([sys.executable, str(TARGETS[3]), ""],),
                ([sys.executable, str(TARGETS[3]), "   "],),
                ([sys.executable, str(TARGETS[3]), nondir_child],),
                ([sys.executable, str(TARGETS[3]), str(fifo)],),
                # check_test_only.py
                ([sys.executable, str(TARGETS[4]), ""],),
                ([sys.executable, str(TARGETS[4]), "   "],),
                ([sys.executable, str(TARGETS[4]), nondir_child],),
                ([sys.executable, str(TARGETS[4]), str(fifo)],),
            ]
            for (cmd,) in cases:
                res = subprocess.run(cmd, capture_output=True, text=True, check=False)
                self.assertEqual(
                    res.returncode,
                    2,
                    f"expected exit 2 for {cmd!r}, got {res.returncode} stderr={res.stderr!r}",
                )

    def test_positive_offline_cli_runs_and_0600_atomic_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. measure-hardware-baseline.py --from-log -> --json-out + --summary-out
            log_path = root / "boot.log"
            log_path.write_text(
                "[    1.200000] WCOS-SELFTEST: kernel=7.3.9-wcos\n"
                "[    2.500000] WCOS-SELFTEST: multi-user.target=active\n"
                "[    2.900000] WCOS-SELFTEST: boot-assessment bless=good\n"
                "[    3.000000] WCOS-BASELINE: mem_total_kb=2097152 mem_available_kb=1835008 mem_used_kb=262144\n"
                "[    3.100000] WCOS-SYSTEMD-OK\n",
                encoding="utf-8",
            )
            json_out = root / "baseline.json"
            sum_out = root / "baseline.txt"
            r1 = subprocess.run(
                [
                    sys.executable,
                    str(TARGETS[1]),
                    "--from-log",
                    str(log_path),
                    "--accel",
                    "kvm",
                    "--json-out",
                    str(json_out),
                    "--summary-out",
                    str(sum_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(os.stat(json_out).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(sum_out).st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(json_out.read_text(encoding="utf-8"))["overall_status"], "pass")

            # 2. compare-baselines.py --out
            md_out = root / "report.md"
            r2 = subprocess.run(
                [sys.executable, str(TARGETS[0]), str(json_out), "--out", str(md_out)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(os.stat(md_out).st_mode & 0o777, 0o600)

            # 3. check_verity_sig.py (not requested -> exit 0)
            frag = root / "frag.config"
            frag.write_text("CONFIG_DM_VERITY=y\n", encoding="utf-8")
            r3 = subprocess.run(
                [sys.executable, str(TARGETS[3]), str(frag)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r3.returncode, 0, r3.stderr)

            # 4. check_test_only.py (small stand-in without GPT -> exit 0)
            standin = root / "standin.img"
            standin.write_bytes(b"\x00" * 4096)
            r4 = subprocess.run(
                [sys.executable, str(TARGETS[4]), str(standin)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r4.returncode, 0, r4.stderr)


if __name__ == "__main__":
    unittest.main()
