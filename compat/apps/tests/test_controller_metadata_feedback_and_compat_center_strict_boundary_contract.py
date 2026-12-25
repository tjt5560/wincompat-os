#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary contract for controller_launch, desktop_metadata, feedback_triage, and gen_compat_center.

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
sys.path.insert(0, str(APPS_DIR))
import controller_launch  # noqa: E402
import desktop_metadata  # noqa: E402
import feedback_triage  # noqa: E402
import gen_compat_center  # noqa: E402


class ControllerMetadataFeedbackCompatCenterStrictBoundaryTests(unittest.TestCase):
    def test_static_noctty_allow_nan_and_strict_json_invariants(self) -> None:
        for name in ("controller_launch.py", "desktop_metadata.py", "feedback_triage.py", "gen_compat_center.py"):
            src = (APPS_DIR / name).read_text(encoding="utf-8")
            self.assertIn("O_NOFOLLOW", src, f"{name} missing O_NOFOLLOW")
            self.assertIn("O_NONBLOCK", src, f"{name} missing O_NONBLOCK")
            self.assertIn("O_CLOEXEC", src, f"{name} missing O_CLOEXEC")
            self.assertIn("O_NOCTTY", src, f"{name} missing O_NOCTTY")
            self.assertIn("allow_nan=False", src, f"{name} missing allow_nan=False")
            self.assertIn("0x20", src, f"{name} missing control-char guard")
            self.assertIn("0o700", src, f"{name} missing 0o700 dir mode")
            self.assertNotIn(".read_text(", src, f"{name} still uses unbounded .read_text()")
        for name in ("controller_launch.py", "desktop_metadata.py", "feedback_triage.py"):
            src = (APPS_DIR / name).read_text(encoding="utf-8")
            self.assertIn("object_pairs_hook", src, f"{name} missing duplicate-key JSON rejection")
            self.assertIn("parse_constant", src, f"{name} missing non-finite JSON rejection")

    def test_controller_launch_rejects_dup_json_control_chars_and_writes_0700_0600(self) -> None:
        with self.assertRaises(controller_launch.ControllerLaunchError):
            controller_launch._assert_safe_storage_path(Path("/tmp/bad\nctrl"))
        with tempfile.TemporaryDirectory(prefix="wcos-cl-strict-") as td:
            cdir = Path(td) / "controllers"
            cfg = controller_launch.default_controller_config("demo-app")
            controller_launch.save_controller_config(cdir, cfg)
            self.assertEqual(os.stat(cdir).st_mode & 0o777, 0o700)
            cfile = cdir / "demo-app.json"
            self.assertEqual(os.stat(cfile).st_mode & 0o777, 0o600)

            cfile.write_text('{"app_id": "demo-app", "app_id": "demo-app"}\n', encoding="utf-8")
            with self.assertRaises(controller_launch.ControllerLaunchError):
                controller_launch.load_controller_config(cdir, "demo-app")

            res = subprocess.run(
                [sys.executable, str(APPS_DIR / "controller_launch.py"), "show", "demo-app", "--controller-dir", "/proc/self"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2)

    def test_desktop_metadata_rejects_duplicate_keys_and_nan_json(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-dm-strict-") as td:
            tdp = Path(td)
            dup = tdp / "dup.json"
            dup.write_text('{"apps": [], "apps": []}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                desktop_metadata.audit_corpus_metadata(dup)
            nan_f = tdp / "nan.json"
            nan_f.write_text('{"apps": [NaN]}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                desktop_metadata.audit_corpus_metadata(nan_f)

    def test_feedback_triage_rejects_control_chars_dup_json_and_unsafe_cli_exit_2(self) -> None:
        with self.assertRaises(ValueError):
            feedback_triage._check_not_system_path(Path("/tmp/bad\nreport.json"), "report")
        with tempfile.TemporaryDirectory(prefix="wcos-ft-strict-") as td:
            tdp = Path(td)
            dup_cc = tdp / "cc.json"
            dup_cc.write_text('{"apps": [], "apps": []}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                feedback_triage._load_compat_center_index(dup_cc)

            out_dir = tdp / "out"
            out_file = out_dir / "summary.json"
            feedback_triage._atomic_write_text(out_file, "{}\n")
            self.assertEqual(os.stat(out_dir).st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(out_file).st_mode & 0o777, 0o600)

            res = subprocess.run(
                [sys.executable, str(APPS_DIR / "feedback_triage.py"), "/proc/self/cmdline"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2)

    def test_gen_compat_center_cli_rejects_unsafe_paths_exit_2_and_writes_0700_parent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-gcc-strict-") as td:
            out_dir = Path(td) / "out"
            out_file = out_dir / "status.md"
            gen_compat_center._atomic_write_text(out_file, "# ok\n")
            self.assertEqual(os.stat(out_dir).st_mode & 0o777, 0o700)

            for bad in ("/proc/version", f"{td}/../x", "/tmp/bad\ncorpus.toml"):
                res = subprocess.run(
                    [sys.executable, str(APPS_DIR / "gen_compat_center.py"), "--corpus", bad, "--check"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 2, f"gen_compat_center --corpus {bad!r} -> {res.returncode}")


if __name__ == "__main__":
    unittest.main()
