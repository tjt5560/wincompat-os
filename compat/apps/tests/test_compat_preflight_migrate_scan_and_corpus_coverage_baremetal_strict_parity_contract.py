#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed strict-parity contract
for installer_preflight, phase5_compat_preflight, firstboot_migrate, wcos_scan,
and peloader corpus_coverage.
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
    REPO / "compat/launcher/installer_preflight.py",
    REPO / "compat/launcher/phase5_compat_preflight.py",
    REPO / "compat/launcher/firstboot_migrate.py",
    REPO / "compat/launcher/wcos_scan.py",
    REPO / "compat/peloader/tools/corpus_coverage.py",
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


class CompatPreflightMigrateScanCorpusCoverageBaremetalContractTest(unittest.TestCase):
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

    def test_installer_preflight_unreadable_ancestor_and_cli_fail_closed(self) -> None:
        mod = _load_mod(REPO / "compat/launcher/installer_preflight.py", "_test_ip_bm")
        with mock.patch.object(os, "lstat", side_effect=PermissionError(errno.EACCES, "denied")):
            res = mod.classify_installer("/tmp/nonexistent-wcos-installer.exe")
        self.assertFalse(res["ok"])
        self.assertEqual(res["code"], "unsafe-path")

        proc = subprocess.run(
            [sys.executable, str(REPO / "compat/launcher/installer_preflight.py"), "/dev/null", "--json"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr)

    def test_phase5_compat_preflight_readonly_dir_and_fat32_fchmod_and_pii_scrub(self) -> None:
        mod = _load_mod(REPO / "compat/launcher/phase5_compat_preflight.py", "_test_p5_bm")
        with tempfile.TemporaryDirectory(prefix="wcos-p5-ro-") as td:
            ro_dir = pathlib.Path(td) / "ro"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                out = ro_dir / "evidence.json"
                with self.assertRaises(PermissionError):
                    mod.write_preflight_evidence({"ok": True}, out)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            rw_dir = pathlib.Path(td) / "fat32"
            rw_dir.mkdir(mode=0o700)
            out_fat = rw_dir / "evidence.json"
            with mock.patch.object(os, "fchmod", side_effect=OSError(errno.EPERM, "FAT32")):
                mod.write_preflight_evidence({"ok": True}, out_fat)
            self.assertTrue(out_fat.is_file())

        proc = subprocess.run(
            [
                sys.executable,
                str(REPO / "compat/launcher/phase5_compat_preflight.py"),
                "--out",
                "/home/alice-demo/sub/../escape.json",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertNotIn("alice-demo", proc.stderr)

    def test_firstboot_migrate_malformed_compat_center_readonly_dir_fat32_and_pii(self) -> None:
        mod = _load_mod(REPO / "compat/launcher/firstboot_migrate.py", "_test_fb_bm")
        with tempfile.TemporaryDirectory(prefix="wcos-fb-bm-") as td:
            bad_cc = pathlib.Path(td) / "compat_center.json"
            bad_cc.write_text("{truncated", encoding="utf-8")
            handoff = mod.build_firstboot_handoff(compat_center_path=bad_cc)
            self.assertFalse(handoff["ok"])
            self.assertTrue(any("invalid compat_center.json" in e for e in handoff["errors"]))

            arr_cc = pathlib.Path(td) / "compat_center_arr.json"
            arr_cc.write_text("[]\n", encoding="utf-8")
            handoff2 = mod.build_firstboot_handoff(compat_center_path=arr_cc)
            self.assertFalse(handoff2["ok"])

            ro_dir = pathlib.Path(td) / "ro"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                out = ro_dir / "handoff.json"
                with self.assertRaises(PermissionError):
                    mod.write_handoff_json({"ok": True}, out)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            rw_dir = pathlib.Path(td) / "fat32"
            rw_dir.mkdir(mode=0o700)
            out_fat = rw_dir / "handoff.json"
            with mock.patch.object(os, "fchmod", side_effect=OSError(errno.EOPNOTSUPP, "exFAT")):
                mod.write_handoff_json({"ok": True}, out_fat)
            self.assertTrue(out_fat.is_file())

        proc = subprocess.run(
            [
                sys.executable,
                str(REPO / "compat/launcher/firstboot_migrate.py"),
                "--out",
                "/home/bob-demo/sub/../escape.json",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertNotIn("bob-demo", proc.stderr)

    def test_wcos_scan_unreadable_ancestor_fails_closed_as_blocked(self) -> None:
        mod = _load_mod(REPO / "compat/launcher/wcos_scan.py", "_test_ws_bm")
        with mock.patch.object(os, "lstat", side_effect=PermissionError(errno.EACCES, "denied")):
            with self.assertRaises(mod.Blocked) as ctx:
                mod._check_safe_exe_path("/tmp/wcos-unreadable/app.exe")
        self.assertEqual(ctx.exception.reason, "scan failed")

    def test_corpus_coverage_readonly_dir_fat32_fchmod_malformed_toml_and_pii(self) -> None:
        mod = _load_mod(REPO / "compat/peloader/tools/corpus_coverage.py", "_test_cc_bm")
        with tempfile.TemporaryDirectory(prefix="wcos-cc-bm-") as td:
            ro_dir = pathlib.Path(td) / "ro"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                out = ro_dir / "report.md"
                with self.assertRaises(PermissionError):
                    mod._atomic_write_text(str(out), "hello\n", mode=0o600)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            rw_dir = pathlib.Path(td) / "fat32"
            rw_dir.mkdir(mode=0o700)
            out_fat = rw_dir / "report.md"
            with mock.patch.object(os, "fchmod", side_effect=OSError(errno.EINVAL, "FAT32")):
                mod._atomic_write_text(str(out_fat), "hello\n", mode=0o600)
            self.assertTrue(out_fat.is_file())

            bad_toml = pathlib.Path(td) / "corpus.toml"
            bad_toml.write_text("[[app]\n broken", encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPO / "compat/peloader/tools/corpus_coverage.py"),
                    "--corpus",
                    str(bad_toml),
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertNotIn("Traceback", proc.stderr)

        proc_pii = subprocess.run(
            [
                sys.executable,
                str(REPO / "compat/peloader/tools/corpus_coverage.py"),
                "--corpus",
                "/home/carol-demo/missing-corpus.toml",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc_pii.returncode, 2)
        self.assertNotIn("Traceback", proc_pii.stderr)
        self.assertNotIn("carol-demo", proc_pii.stderr)


if __name__ == "__main__":
    unittest.main()
