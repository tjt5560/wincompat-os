#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed strict-parity contract
for demo_smoke_plan, compat_system_check, app_installer, and crash_explainer.
"""

from __future__ import annotations

import ast
import errno
import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[3]
TARGET_FILES = (
    REPO / "compat/apps/demo_smoke_plan.py",
    REPO / "compat/apps/compat_system_check.py",
    REPO / "compat/apps/app_installer.py",
    REPO / "compat/apps/crash_explainer.py",
)
FORBIDDEN_NETWORK_IMPORTS = {
    "urllib",
    "http",
    "socket",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "ssl",
}


def _load_mod(path: pathlib.Path, name: str):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class CompatDemoSystemCheckInstallerCrashExplainerBaremetalContractTest(unittest.TestCase):
    def test_zero_network_imports_and_spdx_headers(self) -> None:
        for path in TARGET_FILES:
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", src, str(path))
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NETWORK_IMPORTS, f"{path}: {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NETWORK_IMPORTS, f"{path}: {node.module}")

    def test_demo_smoke_plan_readonly_dir_fat32_fchmod_symlink_fifo_and_pii(self) -> None:
        mod = _load_mod(REPO / "compat/apps/demo_smoke_plan.py", "_test_dsp_bm")
        with tempfile.TemporaryDirectory(prefix="wcos-dsp-bm-") as td:
            ro_dir = pathlib.Path(td) / "ro"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                out = ro_dir / "plan.json"
                with self.assertRaises(PermissionError):
                    mod._atomic_write_text(out, "{}\n", mode=0o600)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            rw_dir = pathlib.Path(td) / "fat32"
            rw_dir.mkdir(mode=0o700)
            out_fat = rw_dir / "plan.json"
            with mock.patch.object(os, "fchmod", side_effect=OSError(errno.EPERM, "FAT32")):
                mod._atomic_write_text(out_fat, "{}\n", mode=0o600)
            self.assertTrue(out_fat.is_file())

            fifo = pathlib.Path(td) / "in.fifo"
            os.mkfifo(str(fifo))
            proc_fifo = subprocess.run(
                [sys.executable, str(REPO / "compat/apps/demo_smoke_plan.py"), "--compat-center", str(fifo)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc_fifo.returncode, 2)
            self.assertNotIn("Traceback", proc_fifo.stderr)

        proc_pii = subprocess.run(
            [
                sys.executable,
                str(REPO / "compat/apps/demo_smoke_plan.py"),
                "--out-json",
                "/home/alice-demo/sub/../escape.json",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc_pii.returncode, 2)
        self.assertNotIn("Traceback", proc_pii.stderr)
        self.assertNotIn("alice-demo", proc_pii.stderr)

    def test_compat_system_check_readonly_dir_fat32_fchmod_and_pii(self) -> None:
        mod = _load_mod(REPO / "compat/apps/compat_system_check.py", "_test_csc_bm")
        with tempfile.TemporaryDirectory(prefix="wcos-csc-bm-") as td:
            ro_dir = pathlib.Path(td) / "ro"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                out = ro_dir / "report.json"
                with self.assertRaises(PermissionError):
                    mod.write_report_atomic(out, {"status": "pass"})
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            rw_dir = pathlib.Path(td) / "fat32"
            rw_dir.mkdir(mode=0o700)
            out_fat = rw_dir / "report.json"
            with mock.patch.object(os, "fchmod", side_effect=OSError(errno.EOPNOTSUPP, "exFAT")):
                mod.write_report_atomic(out_fat, {"status": "pass"})
            self.assertTrue(out_fat.is_file())

        proc_pii = subprocess.run(
            [
                sys.executable,
                str(REPO / "compat/apps/compat_system_check.py"),
                "--out",
                "/home/bob-demo/sub/../escape.json",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc_pii.returncode, 2)
        self.assertNotIn("Traceback", proc_pii.stderr)
        self.assertNotIn("bob-demo", proc_pii.stderr)

    def test_app_installer_readonly_dir_fat32_fchmod_replace_cleanup_and_pii(self) -> None:
        mod = _load_mod(REPO / "compat/apps/app_installer.py", "_test_ai_bm")
        with tempfile.TemporaryDirectory(prefix="wcos-ai-bm-") as td:
            ro_dir = pathlib.Path(td) / "ro"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                out = ro_dir / "app.desktop"
                with self.assertRaises(PermissionError):
                    mod._atomic_write_text(out, "x\n", 0o600)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            rw_dir = pathlib.Path(td) / "fat32"
            rw_dir.mkdir(mode=0o700)
            out_fat = rw_dir / "app.desktop"
            with mock.patch.object(os, "fchmod", side_effect=OSError(errno.EINVAL, "FAT32")):
                mod._atomic_write_text(out_fat, "x\n", 0o600)
            self.assertTrue(out_fat.is_file())

            clean_dir = pathlib.Path(td) / "replace_fail"
            clean_dir.mkdir(mode=0o700)
            out_fail = clean_dir / "app.desktop"
            with mock.patch.object(os, "replace", side_effect=OSError(errno.EROFS, "ro")):
                with self.assertRaises(OSError):
                    mod._atomic_write_text(out_fail, "x\n", 0o600)
            self.assertEqual(list(clean_dir.iterdir()), [])

        proc_pii = subprocess.run(
            [
                sys.executable,
                str(REPO / "compat/apps/app_installer.py"),
                "--state-root",
                "/home/carol-demo/sub/../escape",
                "inspect",
                "demo-app",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc_pii.returncode, 2)
        self.assertNotIn("Traceback", proc_pii.stderr)
        self.assertNotIn("carol-demo", proc_pii.stderr)

    def test_crash_explainer_fifo_symlink_unreadable_ancestor_and_pii(self) -> None:
        mod = _load_mod(REPO / "compat/apps/crash_explainer.py", "_test_ce_bm")
        with tempfile.TemporaryDirectory(prefix="wcos-ce-bm-") as td:
            fifo = pathlib.Path(td) / "err.fifo"
            os.mkfifo(str(fifo))
            proc_fifo = subprocess.run(
                [sys.executable, str(REPO / "compat/apps/crash_explainer.py"), "--app-id", "demo", "--exit-code", "1", "--stderr-file", str(fifo)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc_fifo.returncode, 2)
            self.assertNotIn("Traceback", proc_fifo.stderr)

            target = pathlib.Path(td) / "real.log"
            target.write_text("err\n", encoding="utf-8")
            link = pathlib.Path(td) / "link.log"
            os.symlink(str(target), str(link))
            proc_sym = subprocess.run(
                [sys.executable, str(REPO / "compat/apps/crash_explainer.py"), "--app-id", "demo", "--exit-code", "1", "--stderr-file", str(link)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc_sym.returncode, 2)
            self.assertNotIn("Traceback", proc_sym.stderr)

        with mock.patch.object(os, "lstat", side_effect=PermissionError(errno.EACCES, "denied")):
            rc = mod.main(["--app-id", "demo", "--exit-code", "1", "--stderr-file", "/tmp/wcos-unreadable/crash.log"])
        self.assertEqual(rc, 2)

        proc_pii = subprocess.run(
            [
                sys.executable,
                str(REPO / "compat/apps/crash_explainer.py"),
                "--app-id",
                "demo",
                "--exit-code",
                "1",
                "--stderr-file",
                "/home/dave-demo/sub/../crash.log",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc_pii.returncode, 2)
        self.assertNotIn("Traceback", proc_pii.stderr)
        self.assertNotIn("dave-demo", proc_pii.stderr)


if __name__ == "__main__":
    unittest.main()
