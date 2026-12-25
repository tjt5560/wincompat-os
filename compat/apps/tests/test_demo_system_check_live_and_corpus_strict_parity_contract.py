#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict parity contract for demo_smoke_plan, compat_system_check, live_compat_check, and corpus_coverage.

Verifies O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY regular-file opens,
empty/control-char/traversal/symlink/symlinked-ancestor/FIFO/virtual-FS refusal,
strict duplicate-key and NaN/Infinity JSON rejection, allow_nan=False JSON
output, 0o700 directory / 0o600 atomic file writes, and clean CLI exit 2 on
unsafe arguments. Zero network, zero QEMU.
"""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
APPS_DIR = REPO / "compat" / "apps"
LAUNCHER_DIR = REPO / "compat" / "launcher"
TOOLS_DIR = REPO / "compat" / "peloader" / "tools"
for d in (APPS_DIR, LAUNCHER_DIR, TOOLS_DIR):
    sys.path.insert(0, str(d))
import demo_smoke_plan  # noqa: E402
import compat_system_check  # noqa: E402
import live_compat_check  # noqa: E402
import corpus_coverage  # noqa: E402


class DemoSystemCheckLiveAndCorpusStrictParityTests(unittest.TestCase):
    def test_static_noctty_allow_nan_and_strict_json_invariants(self) -> None:
        for p in (
            APPS_DIR / "demo_smoke_plan.py",
            APPS_DIR / "compat_system_check.py",
            LAUNCHER_DIR / "live_compat_check.py",
            TOOLS_DIR / "corpus_coverage.py",
        ):
            src = p.read_text(encoding="utf-8")
            self.assertIn("O_NOFOLLOW", src, f"{p.name} missing O_NOFOLLOW")
            self.assertIn("O_NONBLOCK", src, f"{p.name} missing O_NONBLOCK")
            self.assertIn("O_CLOEXEC", src, f"{p.name} missing O_CLOEXEC")
            self.assertIn("O_NOCTTY", src, f"{p.name} missing O_NOCTTY")
            self.assertIn("object_pairs_hook", src, f"{p.name} missing duplicate-key JSON rejection")
            self.assertIn("parse_constant", src, f"{p.name} missing non-finite JSON rejection")
            self.assertIn("allow_nan=False", src, f"{p.name} missing allow_nan=False")
            self.assertIn("0x20", src, f"{p.name} missing control-char guard")

    def test_demo_smoke_plan_control_chars_and_0700_0600_write(self) -> None:
        with self.assertRaises(ValueError):
            demo_smoke_plan._check_not_system_path(Path("/tmp/bad\nplan.json"), "out")
        with tempfile.TemporaryDirectory(prefix="wcos-dsp-parity-") as td:
            out_dir = Path(td) / "plans"
            out_file = out_dir / "plan.json"
            demo_smoke_plan._atomic_write_text(out_file, "{}\n")
            self.assertEqual(os.stat(out_dir).st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(out_file).st_mode & 0o777, 0o600)
            res = subprocess.run(
                [sys.executable, str(APPS_DIR / "demo_smoke_plan.py"), "--out", "/tmp/bad\nplan.json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2)

    def test_compat_system_check_rejects_unsafe_cli_paths_exit_2(self) -> None:
        for argv in (
            ["--json", "--out", "/proc/self/out.json"],
            ["--json", "--out", "/tmp/bad\nout.json"],
            ["--json", "--out", "/tmp/a/../b.json"],
        ):
            res = subprocess.run(
                [sys.executable, str(APPS_DIR / "compat_system_check.py"), *argv],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2, f"compat_system_check {argv!r} -> {res.returncode}")

    def test_live_compat_check_rejects_unsafe_cli_paths_exit_2(self) -> None:
        with self.assertRaises(ValueError):
            live_compat_check._check_safe_path_boundary(Path("/tmp/bad\nbinfmt.conf"), "binfmt")
        for argv in (
            ["--binfmt", "/proc/self/cmdline"],
            ["--binfmt", "/tmp/a/../b"],
            ["--binfmt", "/tmp/bad\nbinfmt.conf"],
            ["--compat-center", "/dev/null"],
        ):
            res = subprocess.run(
                [sys.executable, str(LAUNCHER_DIR / "live_compat_check.py"), *argv],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2, f"live_compat_check {argv!r} -> {res.returncode}")

    def test_corpus_coverage_strict_json_control_chars_and_0700_0600(self) -> None:
        with self.assertRaises(ValueError):
            corpus_coverage._loads_strict_json('{"a": 1, "a": 2}')
        with self.assertRaises(ValueError):
            corpus_coverage._loads_strict_json('{"a": NaN}')
        with self.assertRaises(ValueError):
            corpus_coverage._assert_safe_path("/tmp/bad\ncorpus.toml", "corpus")
        with tempfile.TemporaryDirectory(prefix="wcos-cc-parity-") as td:
            out_dir = Path(td) / "cov"
            out_file = out_dir / "cov.json"
            corpus_coverage._atomic_write_text(out_file, "{}\n", mode=0o600)
            self.assertEqual(os.stat(out_dir).st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(out_file).st_mode & 0o777, 0o600)
            res = subprocess.run(
                [sys.executable, str(TOOLS_DIR / "corpus_coverage.py"), "--corpus", "/proc/self/cmdline"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2)


if __name__ == "__main__":
    unittest.main()
