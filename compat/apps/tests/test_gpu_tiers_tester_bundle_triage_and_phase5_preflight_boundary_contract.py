#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary contract for gpu_tiers, tester_bundle, triage_bridge, and phase5_compat_preflight.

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
sys.path.insert(0, str(APPS_DIR))
sys.path.insert(0, str(LAUNCHER_DIR))
import gpu_tiers  # noqa: E402
import tester_bundle  # noqa: E402
import triage_bridge  # noqa: E402
import phase5_compat_preflight  # noqa: E402


class GpuTiersTesterBundleTriagePhase5PreflightBoundaryTests(unittest.TestCase):
    def test_static_noctty_allow_nan_and_strict_json_invariants(self) -> None:
        for p in (APPS_DIR / "gpu_tiers.py", APPS_DIR / "tester_bundle.py", APPS_DIR / "triage_bridge.py"):
            src = p.read_text(encoding="utf-8")
            self.assertIn("O_NOFOLLOW", src, f"{p.name} missing O_NOFOLLOW")
            self.assertIn("O_NONBLOCK", src, f"{p.name} missing O_NONBLOCK")
            self.assertIn("O_CLOEXEC", src, f"{p.name} missing O_CLOEXEC")
            self.assertIn("O_NOCTTY", src, f"{p.name} missing O_NOCTTY")
            self.assertIn("object_pairs_hook", src, f"{p.name} missing duplicate-key JSON rejection")
            self.assertIn("parse_constant", src, f"{p.name} missing non-finite JSON rejection")
            self.assertIn("0x20", src, f"{p.name} missing control-char guard")
        for p in (APPS_DIR / "tester_bundle.py", APPS_DIR / "triage_bridge.py", LAUNCHER_DIR / "phase5_compat_preflight.py"):
            src = p.read_text(encoding="utf-8")
            self.assertIn("allow_nan=False", src, f"{p.name} missing allow_nan=False")
            self.assertIn("0o700", src, f"{p.name} missing 0o700 dir mode")
            self.assertIn("0x20", src, f"{p.name} missing control-char guard")

    def test_gpu_tiers_rejects_dup_json_nan_and_control_chars(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-gt-strict-") as td:
            tdp = Path(td)
            dup = tdp / "dup.json"
            dup.write_text('{"tier": "Full", "tier": "Full"}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                gpu_tiers.read_hwcheck_report(dup)
            nan_f = tdp / "nan.json"
            nan_f.write_text('{"tier": "Full", "score": NaN}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                gpu_tiers.read_hwcheck_report(nan_f)
            with self.assertRaises(ValueError):
                gpu_tiers.read_hwcheck_report(Path("/tmp/bad\nhwcheck.json"))

    def test_tester_bundle_cli_rejects_unsafe_paths_exit_2_and_strict_json(self) -> None:
        with self.assertRaises(ValueError):
            tester_bundle._check_safe_path_boundary(Path("/tmp/bad\nbundle"), "bundle_dir")
        for argv in (
            ["stage", "/proc/self/bundle"],
            ["verify", "/dev/null"],
            ["verify", "/tmp/a/../b"],
            ["verify", "/tmp/bad\nbundle"],
        ):
            res = subprocess.run(
                [sys.executable, str(APPS_DIR / "tester_bundle.py"), *argv],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2, f"tester_bundle {argv!r} -> {res.returncode}")

    def test_triage_bridge_rejects_dup_json_control_chars_and_writes_0700_0600(self) -> None:
        with self.assertRaises(triage_bridge.BridgeError):
            triage_bridge._check_not_system_path(Path("/tmp/bad\nreport.json"), "report")
        with tempfile.TemporaryDirectory(prefix="wcos-tb-strict-") as td:
            tdp = Path(td)
            dup = tdp / "dup.json"
            dup.write_text('{"app_id": "a", "app_id": "a"}\n', encoding="utf-8")
            with self.assertRaises(triage_bridge.BridgeError):
                triage_bridge._read_safe_regular_json(dup, max_bytes=65536, label="report")

            out_dir = tdp / "out"
            out_file = out_dir / "summary.json"
            triage_bridge._write_atomic_0600(out_file, "{}\n")
            self.assertEqual(os.stat(out_dir).st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(out_file).st_mode & 0o777, 0o600)

            res = subprocess.run(
                [sys.executable, str(APPS_DIR / "triage_bridge.py"), "/proc/self/cmdline"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2)

    def test_phase5_compat_preflight_rejects_unsafe_paths_exit_2_and_writes_0700_0600(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p5p-strict-") as td:
            tdp = Path(td)
            real_dir = tdp / "real"
            real_dir.mkdir()
            link_dir = tdp / "link"
            link_dir.symlink_to(real_dir)
            fifo = tdp / "out.fifo"
            os.mkfifo(fifo)

            for argv in (
                ["--out", "/proc/self/out.json"],
                ["--out", f"{real_dir}/../out.json"],
                ["--out", str(link_dir / "out.json")],
                ["--out", str(fifo)],
                ["--out", "/tmp/bad\nout.json"],
                ["--windows-profile", "/dev/null"],
                ["--bundle-dir", str(link_dir)],
            ):
                res = subprocess.run(
                    [sys.executable, str(LAUNCHER_DIR / "phase5_compat_preflight.py"), *argv],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 2, f"phase5_compat_preflight {argv!r} -> {res.returncode}")

            out_dir = tdp / "evidence"
            out_file = out_dir / "ev.json"
            phase5_compat_preflight.write_preflight_evidence({"ok": True}, out_file)
            self.assertEqual(os.stat(out_dir).st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(out_file).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
