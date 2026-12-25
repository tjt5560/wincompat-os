#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary contract for compat_report, crash_explainer, prefix_undo, and setup_manifest.

Verifies O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY regular-file opens,
empty/control-char/traversal/symlink/symlinked-ancestor/FIFO/virtual-FS refusal,
strict duplicate-key and NaN/Infinity JSON rejection, allow_nan=False JSON
output, 0o700/0o600 directory and atomic file writes, and clean CLI exit 2 on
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
import compat_report  # noqa: E402
import crash_explainer  # noqa: E402
import prefix_undo  # noqa: E402
import setup_manifest  # noqa: E402


class ReportCrashUndoSetupManifestStrictBoundaryTests(unittest.TestCase):
    def test_static_noctty_allow_nan_and_strict_json_invariants(self) -> None:
        for name in ("compat_report.py", "crash_explainer.py", "prefix_undo.py", "setup_manifest.py"):
            src = (APPS_DIR / name).read_text(encoding="utf-8")
            self.assertIn("O_NOFOLLOW", src, f"{name} missing O_NOFOLLOW")
            self.assertIn("O_NONBLOCK", src, f"{name} missing O_NONBLOCK")
            self.assertIn("O_CLOEXEC", src, f"{name} missing O_CLOEXEC")
            self.assertIn("O_NOCTTY", src, f"{name} missing O_NOCTTY")
            self.assertIn("allow_nan=False", src, f"{name} missing allow_nan=False")
            self.assertIn("0x20", src, f"{name} missing control-char guard")
        for name in ("compat_report.py", "prefix_undo.py", "setup_manifest.py"):
            src = (APPS_DIR / name).read_text(encoding="utf-8")
            self.assertIn("object_pairs_hook", src, f"{name} missing duplicate-key JSON rejection")
            self.assertIn("parse_constant", src, f"{name} missing non-finite JSON rejection")
            self.assertIn("0o700", src, f"{name} missing 0o700 dir mode")
            self.assertIn("0o600", src, f"{name} missing 0o600 file mode")

    def test_compat_report_rejects_control_chars_and_writes_0700_0600(self) -> None:
        with self.assertRaises(ValueError):
            compat_report._check_safe_path_boundary(Path("/tmp/bad\nreport.json"))
        with self.assertRaises(ValueError):
            compat_report._check_safe_path_boundary(Path("/tmp/bad\x7freport.json"))

        with tempfile.TemporaryDirectory(prefix="wcos-cr-strict-") as td:
            out_dir = Path(td) / "reports"
            out_file = out_dir / "r.json"
            rep = compat_report.build_report_preview(app_id="demo-app", app_version="1.0", wcos_version="0.1.0", wine_version="9.0", observed_status="works")
            compat_report.export_opt_in_report(rep, out_file, opt_in=True)
            self.assertEqual(os.stat(out_dir).st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(out_file).st_mode & 0o777, 0o600)

            res = subprocess.run(
                [sys.executable, str(APPS_DIR / "compat_report.py"), "validate", "/proc/self/cmdline"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2)

    def test_crash_explainer_cli_rejects_unsafe_stderr_paths_exit_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ce-strict-") as td:
            tdp = Path(td)
            fifo = tdp / "stderr.fifo"
            os.mkfifo(fifo)
            for bad in ("/proc/version", f"{tdp}/../x", str(fifo), "/tmp/bad\nerr.log"):
                res = subprocess.run(
                    [sys.executable, str(APPS_DIR / "crash_explainer.py"), "--app-id", "demo", "--exit-code", "1", "--stderr-file", bad],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 2, f"crash_explainer --stderr-file {bad!r} -> {res.returncode}")

    def test_prefix_undo_cli_rejects_unsafe_state_root_exit_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-pu-strict-") as td:
            tdp = Path(td)
            real_dir = tdp / "real"
            real_dir.mkdir()
            link_dir = tdp / "link"
            link_dir.symlink_to(real_dir)
            for bad in ("/dev/null", f"{real_dir}/../real", str(link_dir), "/tmp/bad\nstate"):
                res = subprocess.run(
                    [sys.executable, str(APPS_DIR / "prefix_undo.py"), "list", "demo-app", "--state-root", bad],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 2, f"prefix_undo --state-root {bad!r} -> {res.returncode}")

    def test_setup_manifest_rejects_duplicate_json_keys_control_chars_and_unsafe_cli(self) -> None:
        with self.assertRaises(setup_manifest.ManifestError):
            setup_manifest._assert_safe_path(Path("/tmp/bad\nmanifest.json"), allow_missing=True)
        with tempfile.TemporaryDirectory(prefix="wcos-sm-strict-") as td:
            tdp = Path(td)
            dup = tdp / "dup.json"
            dup.write_text('{"schema": "wcos-setup-manifest-v1", "schema": "wcos-setup-manifest-v1"}\n', encoding="utf-8")
            with self.assertRaises(setup_manifest.ManifestError) as cm:
                setup_manifest.load_manifest(dup)
            self.assertIn("duplicate JSON key", str(cm.exception))

            out_dir = tdp / "out"
            out_file = out_dir / "m.json"
            setup_manifest._atomic_write_json(out_file, {"ok": True})
            self.assertEqual(os.stat(out_dir).st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(out_file).st_mode & 0o777, 0o600)

            res = subprocess.run(
                [sys.executable, str(APPS_DIR / "setup_manifest.py"), "validate", "/proc/self/cmdline"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2)


if __name__ == "__main__":
    unittest.main()
