#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary parity contract tests for 5 core compat/apps modules."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))

import app_installer  # noqa: E402
import compat_profile  # noqa: E402

APP_INSTALLER = REPO_ROOT / "compat" / "apps" / "app_installer.py"
COMPAT_CLI = REPO_ROOT / "compat" / "apps" / "compat_cli.py"
COMPAT_GATE = REPO_ROOT / "compat" / "apps" / "compat_gate.py"
COMPAT_PROFILE = REPO_ROOT / "compat" / "apps" / "compat_profile.py"
COMPAT_REPORT = REPO_ROOT / "compat" / "apps" / "compat_report.py"

ALL_MODS = (APP_INSTALLER, COMPAT_CLI, COMPAT_GATE, COMPAT_PROFILE, COMPAT_REPORT)


class CompatAppsCoreStrictParityTests(unittest.TestCase):
    def test_static_strict_parity_invariants_across_all_five_modules(self) -> None:
        for mod in ALL_MODS:
            src = mod.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src, mod.name)
            self.assertIn("def _raw_cli_path(", src, mod.name)
            self.assertIn("0x7F", src, mod.name)
            self.assertIn("O_NOFOLLOW", src, mod.name)
            self.assertIn("O_NONBLOCK", src, mod.name)
            self.assertIn("O_CLOEXEC", src, mod.name)
            self.assertIn("O_NOCTTY", src, mod.name)
            self.assertIn("object_pairs_hook", src, mod.name)
            self.assertIn("parse_constant", src, mod.name)
            self.assertIn("allow_nan=False", src, mod.name)
            self.assertNotIn("type=Path,", src, mod.name)
            self.assertNotIn("type=pathlib.Path", src, mod.name)

    def test_cli_empty_and_control_char_paths_exit_2_across_all_five_modules(self) -> None:
        cases = [
            (APP_INSTALLER, ["--state-root", "", "list"]),
            (APP_INSTALLER, ["--state-root", "/tmp/bad\x7froot", "list"]),
            (APP_INSTALLER, ["--desktop-dir", "", "list"]),
            (APP_INSTALLER, ["install", "--app-id", "demo", "--display-name", "Demo", "--source", ""]),
            (COMPAT_CLI, ["--compat-center", "", "search"]),
            (COMPAT_CLI, ["--compat-center", "/tmp/bad\n.json", "search"]),
            (COMPAT_CLI, ["check", ""]),
            (COMPAT_CLI, ["check", "/tmp/bad\x7f.exe"]),
            (COMPAT_GATE, ["--corpus", ""]),
            (COMPAT_GATE, ["--compat-center", ""]),
            (COMPAT_GATE, ["--status-doc", "/tmp/bad\x7f.md"]),
            (COMPAT_PROFILE, ["--profiles-dir", "", "list"]),
            (COMPAT_PROFILE, ["--profiles-dir", "/tmp/bad\nprof", "list"]),
            (COMPAT_REPORT, ["verify", ""]),
            (COMPAT_REPORT, ["verify", "/tmp/bad\x7f.json"]),
            (COMPAT_REPORT, ["preview", "--app-id", "demo", "--status", "works", "--opt-in", "--write", ""]),
        ]
        for mod, argv in cases:
            r = subprocess.run(
                [sys.executable, str(mod), *argv],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 2, f"{mod.name} {argv!r} -> rc={r.returncode} stderr={r.stderr!r}")

    def test_app_installer_and_compat_profile_del_and_fifo_refusal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-apps-core-strict-") as tmp:
            t = Path(tmp)
            with self.assertRaises(app_installer.InstallError):
                app_installer._assert_safe_path(t / "bad\x7f.exe", allow_missing=True)
            fifo = t / "target.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(app_installer.InstallError):
                app_installer._atomic_write_text(fifo, "hello\n", 0o600)

            with self.assertRaises(compat_profile.ProfileError):
                compat_profile._assert_safe_dir(t / "bad\x7fdir")
            prof = compat_profile.default_profile("demo-app")
            prof["offline_dll_overrides"] = "wininet=b\x7f"
            with self.assertRaises(compat_profile.ProfileError):
                compat_profile.validate_profile(prof)

            prof_ok = compat_profile.default_profile("demo-app")
            prof_fifo = compat_profile.profile_path(t, "demo-app")
            os.mkfifo(prof_fifo)
            with self.assertRaises(compat_profile.ProfileError):
                compat_profile.save_profile(t, prof_ok)


if __name__ == "__main__":
    unittest.main()
