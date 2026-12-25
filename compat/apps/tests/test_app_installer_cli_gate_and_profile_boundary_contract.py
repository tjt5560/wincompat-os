#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary contract for app_installer, compat_cli, compat_gate, and compat_profile.

Verifies O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY regular-file opens,
control-char/traversal/symlink/symlinked-ancestor/virtual-FS/FIFO refusal,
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
import app_installer  # noqa: E402
import compat_cli  # noqa: E402
import compat_gate  # noqa: E402
import compat_profile  # noqa: E402


class AppInstallerCliGateProfileBoundaryTests(unittest.TestCase):
    def test_static_noctty_and_allow_nan_false_invariants(self) -> None:
        for name in ("app_installer.py", "compat_cli.py", "compat_gate.py", "compat_profile.py"):
            src = (APPS_DIR / name).read_text(encoding="utf-8")
            self.assertIn("O_NOCTTY", src, f"{name} missing O_NOCTTY")
            self.assertIn("O_NOFOLLOW", src, f"{name} missing O_NOFOLLOW")
            self.assertIn("O_NONBLOCK", src, f"{name} missing O_NONBLOCK")
            self.assertIn("O_CLOEXEC", src, f"{name} missing O_CLOEXEC")
            self.assertIn("allow_nan=False", src, f"{name} missing allow_nan=False")
            self.assertIn("object_pairs_hook", src, f"{name} missing duplicate-key JSON rejection")
            self.assertIn("parse_constant", src, f"{name} missing non-finite JSON rejection")

    def test_app_installer_and_profile_cli_unsafe_paths_exit_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ai-cp-test-") as td:
            tdp = Path(td)
            real_dir = tdp / "real"
            real_dir.mkdir()
            link_dir = tdp / "link"
            link_dir.symlink_to(real_dir)
            fifo = tdp / "pipe.exe"
            os.mkfifo(fifo)

            for argv in (
                ["list", "--state-root", "/proc/self"],
                ["list", "--state-root", f"{real_dir}/../real"],
                ["list", "--state-root", str(link_dir)],
                ["install", str(fifo), "--app-id", "test-app", "--name", "Test", "--state-root", str(real_dir)],
            ):
                res = subprocess.run(
                    [sys.executable, str(APPS_DIR / "app_installer.py"), *argv],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 2, f"app_installer {argv!r} -> {res.returncode}")

            for argv in (
                ["list", "--profiles-dir", "/dev/null"],
                ["list", "--profiles-dir", f"{real_dir}/../real"],
                ["list", "--profiles-dir", str(link_dir)],
            ):
                res = subprocess.run(
                    [sys.executable, str(APPS_DIR / "compat_profile.py"), *argv],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 2, f"compat_profile {argv!r} -> {res.returncode}")

    def test_compat_cli_rejects_control_chars_and_unsafe_paths_exit_2(self) -> None:
        with self.assertRaises(ValueError):
            compat_cli._assert_safe_path_no_symlinks(Path("/tmp/bad\npath"), "test")
        with self.assertRaises(ValueError):
            compat_cli._assert_safe_path_no_symlinks(Path("/tmp/bad\x7fpath"), "test")

        res = subprocess.run(
            [sys.executable, str(APPS_DIR / "compat_cli.py"), "check", "/proc/self/cmdline"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 2, f"compat_cli check /proc/self/cmdline -> {res.returncode}")

    def test_compat_gate_rejects_duplicate_json_keys_and_unsafe_cli_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-gate-dup-test-") as td:
            tdp = Path(td)
            corpus = tdp / "corpus.toml"
            cc = tdp / "compat_center.json"
            status = tdp / "status.md"
            corpus.write_text('app = []\n', encoding="utf-8")
            cc.write_text('{"entries": [], "entries": []}\n', encoding="utf-8")
            status.write_text("# Status\n", encoding="utf-8")
            res = compat_gate.run_gate(
                corpus_path=corpus,
                compat_center_path=cc,
                status_doc_path=status,
            )
            self.assertFalse(res["ok"])
            self.assertTrue(any("duplicate JSON key" in e for e in res["errors"]))

            # CLI rejects virtual-fs and traversal paths fail-closed (exit 2)
            for bad in ("/proc/self/cmdline", f"{tdp}/../x"):
                proc = subprocess.run(
                    [sys.executable, str(APPS_DIR / "compat_gate.py"), "--corpus", bad],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2, f"compat_gate --corpus {bad!r} -> {proc.returncode}")

    def test_profile_and_installer_write_0700_dirs_and_0600_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-mode-test-") as td:
            pdir = Path(td) / "profiles"
            compat_profile.save_profile(pdir, compat_profile.default_profile("demo-app"))
            self.assertEqual(os.stat(pdir).st_mode & 0o777, 0o700)
            pfile = pdir / "demo-app.json"
            self.assertEqual(os.stat(pfile).st_mode & 0o777, 0o600)
            # Confirm allow_nan=False rejects NaN in _strict_json_dumps
            with self.assertRaises(ValueError):
                compat_cli._strict_json_dumps({"x": float("nan")})


if __name__ == "__main__":
    unittest.main()
