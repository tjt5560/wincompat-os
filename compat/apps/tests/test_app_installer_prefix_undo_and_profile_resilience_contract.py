#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only app-installer, prefix-undo & compat-profile resilience contract test.

Verifies offline byte-for-byte determinism, strict 0600/0700 state permissions,
atomic rollback on interrupted install and undo, fail-closed symlink and `..`
path-traversal refusal, strict MPL-2.0 SPDX headers, and zero network imports
across:
  - compat/apps/app_installer.py
  - compat/apps/prefix_undo.py
  - compat/apps/compat_profile.py
"""

from __future__ import annotations

import ast
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from compat.apps import app_installer, compat_profile, prefix_undo  # noqa: E402

APP_INSTALLER = REPO_ROOT / "compat/apps/app_installer.py"
PREFIX_UNDO = REPO_ROOT / "compat/apps/prefix_undo.py"
COMPAT_PROFILE = REPO_ROOT / "compat/apps/compat_profile.py"

COVERED_MODULES = (
    APP_INSTALLER,
    PREFIX_UNDO,
    COMPAT_PROFILE,
    Path(__file__).resolve(),
)

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "http",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "requests",
        "httpx",
        "aiohttp",
        "xmlrpc",
    }
)


def _write_minimal_pe(path: Path, *, machine: int = 0x8664, extra: bytes = b"WCOS-TEST-PE") -> Path:
    buf = bytearray(256)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x84, machine)
    buf[0xA0 : 0xA0 + len(extra)] = extra
    path.write_bytes(bytes(buf))
    return path


def _run(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO_ROOT),
        text=True,
        capture_output=True,
        check=False,
    )


class TestAppInstallerPrefixUndoAndProfileResilienceContract(unittest.TestCase):
    def test_01_offline_determinism_and_0600_0700_permissions(self) -> None:
        """Install, profile, and prefix-undo emit deterministic JSON and strict 0600/0700 modes."""
        with tempfile.TemporaryDirectory(prefix="wcos-resilience-det-") as td:
            root = Path(td)
            state_root = root / "state"
            desktop_dir = root / "applications"
            profiles_dir = root / "profiles"
            exe_path = _write_minimal_pe(root / "demo.exe")

            rec = app_installer.install_app(
                app_id="demo-app",
                display_name="Demo App",
                source_exe=exe_path,
                state_root=state_root,
                desktop_dir=desktop_dir,
            )
            self.assertEqual(rec["app_id"], "demo-app")
            meta_file = state_root / "metadata" / "demo-app.json"
            prefix_dir = state_root / "prefixes" / "demo-app"
            self.assertEqual(stat.S_IMODE(meta_file.lstat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(prefix_dir.lstat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((state_root / "metadata").lstat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((prefix_dir / ".wcos-offline").lstat().st_mode), 0o600)

            # Byte-identical CLI outputs for app_installer inspect/verify/list
            for subcmd in (("inspect", "demo-app"), ("verify", "demo-app"), ("list",)):
                r1 = _run(APP_INSTALLER, "--state-root", str(state_root), "--desktop-dir", str(desktop_dir), *subcmd)
                r2 = _run(APP_INSTALLER, "--state-root", str(state_root), "--desktop-dir", str(desktop_dir), *subcmd)
                self.assertEqual(r1.returncode, 0, r1.stderr)
                self.assertEqual(r1.stdout, r2.stdout)

            # compat_profile: 0700 dir + 0600 file + byte-identical show/env
            p_set = _run(
                COMPAT_PROFILE,
                "--profiles-dir",
                str(profiles_dir),
                "set",
                "demo-app",
                "--d3d-backend",
                "wined3d",
                "--windows-version",
                "win10",
                "--dpi-override",
                "144",
            )
            self.assertEqual(p_set.returncode, 0, p_set.stderr)
            self.assertEqual(stat.S_IMODE(profiles_dir.lstat().st_mode), 0o700)
            prof_file = profiles_dir / "demo-app.json"
            self.assertEqual(stat.S_IMODE(prof_file.lstat().st_mode), 0o600)

            for subcmd in (("show", "demo-app"), ("env", "demo-app", "--gpu-tier", "Basic")):
                r1 = _run(COMPAT_PROFILE, "--profiles-dir", str(profiles_dir), *subcmd)
                r2 = _run(COMPAT_PROFILE, "--profiles-dir", str(profiles_dir), *subcmd)
                self.assertEqual(r1.returncode, 0, r1.stderr)
                self.assertEqual(r1.stdout, r2.stdout)

            # prefix_undo: 0600 snapshot manifest + byte-identical list/verify
            (prefix_dir / "user.reg").write_text("REG_V1\n", encoding="utf-8")
            snap = prefix_undo.create_snapshot("demo-app", label="baseline", state_root=state_root)
            sid = snap["manifest"]["snapshot_id"]
            snap_manifest = state_root / "snapshots" / "demo-app" / sid / "manifest.json"
            self.assertEqual(stat.S_IMODE(snap_manifest.lstat().st_mode), 0o600)
            for subcmd in (("list", "demo-app"), ("verify", "demo-app", sid)):
                r1 = _run(PREFIX_UNDO, "--state-root", str(state_root), *subcmd)
                r2 = _run(PREFIX_UNDO, "--state-root", str(state_root), *subcmd)
                self.assertEqual(r1.returncode, 0, r1.stderr)
                self.assertEqual(r1.stdout, r2.stdout)

    def test_02_atomic_rollback_on_interrupted_install_and_undo(self) -> None:
        """Interrupted install leaves zero partial artifacts; interrupted undo restores prior prefix."""
        with tempfile.TemporaryDirectory(prefix="wcos-resilience-rb-") as td:
            root = Path(td)
            state_root = root / "state"
            desktop_dir = root / "applications"
            exe_path = _write_minimal_pe(root / "demo.exe")

            # Interrupted install via blocked scan hook leaves zero artifacts
            with self.assertRaises(app_installer.InstallError):
                app_installer.install_app(
                    app_id="blocked-app",
                    display_name="Blocked App",
                    source_exe=exe_path,
                    state_root=state_root,
                    desktop_dir=desktop_dir,
                    scan_hook=lambda _p: (False, "synthetic-test"),
                )
            self.assertFalse((state_root / "prefixes" / "blocked-app").exists())
            self.assertFalse((state_root / "metadata" / "blocked-app.json").exists())
            self.assertFalse((desktop_dir / "wcos-app-blocked-app.desktop").exists())

            # Install cleanly, snapshot v1, mutate to v2, then simulate interrupted undo rename
            app_installer.install_app(
                app_id="undo-app",
                display_name="Undo App",
                source_exe=exe_path,
                state_root=state_root,
                desktop_dir=desktop_dir,
            )
            prefix_dir = state_root / "prefixes" / "undo-app"
            reg_file = prefix_dir / "user.reg"
            reg_file.write_text("STATE_V1\n", encoding="utf-8")
            snap = prefix_undo.create_snapshot("undo-app", label="v1", state_root=state_root)
            sid = snap["manifest"]["snapshot_id"]
            reg_file.write_text("STATE_V2\n", encoding="utf-8")

            real_rename = os.rename
            calls = {"n": 0}

            def flaky_rename(src: os.PathLike[str] | str, dst: os.PathLike[str] | str) -> None:
                calls["n"] += 1
                # First rename moves live prefix -> backup; fail the second rename (staging -> live)
                if calls["n"] == 2:
                    raise OSError("simulated power loss during rename")
                real_rename(src, dst)

            with mock.patch("compat.apps.prefix_undo.os.rename", side_effect=flaky_rename):
                with self.assertRaises(OSError):
                    prefix_undo.restore_snapshot("undo-app", sid, state_root=state_root)

            # Live prefix must be rolled back to STATE_V2 with no leftover .restore-* dirs
            self.assertTrue(prefix_dir.is_dir())
            self.assertEqual(reg_file.read_text(encoding="utf-8"), "STATE_V2\n")
            leftovers = [p.name for p in (state_root / "prefixes").iterdir() if p.name.startswith(".restore-")]
            self.assertEqual(leftovers, [])

            # Clean restore now succeeds and reverts to STATE_V1
            res = prefix_undo.restore_snapshot("undo-app", sid, state_root=state_root)
            self.assertTrue(res["verified"])
            self.assertEqual(reg_file.read_text(encoding="utf-8"), "STATE_V1\n")

            # Tampered snapshot payload fails closed before touching live prefix
            payload_reg = state_root / "snapshots" / "undo-app" / sid / "payload" / "user.reg"
            payload_reg.write_text("TAMPERED\n", encoding="utf-8")
            with self.assertRaises(prefix_undo.UndoError):
                prefix_undo.restore_snapshot("undo-app", sid, state_root=state_root)
            self.assertEqual(reg_file.read_text(encoding="utf-8"), "STATE_V1\n")

    def test_03_symlink_and_path_traversal_refusal_parity(self) -> None:
        """All three CLIs refuse symlinks, /dev|/proc|/sys, and .. traversal with exit 2."""
        with tempfile.TemporaryDirectory(prefix="wcos-resilience-sec-") as td:
            root = Path(td)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP_SAFE\n", encoding="utf-8")
            sym_file = root / "link.exe"
            sym_file.symlink_to(sentinel)
            sym_dir = root / "link-dir"
            sym_dir.symlink_to(root)
            trav_dev_null = str(root / "a" / "b" / ".." / ".." / ".." / ".." / ".." / ".." / "dev" / "null")

            # app_installer.py
            for bad_state in (str(sym_dir), "/dev/null", "/proc/self", trav_dev_null):
                r = _run(APP_INSTALLER, "--state-root", bad_state, "list")
                self.assertEqual(r.returncode, 2, f"app_installer should refuse state-root {bad_state}")
            r_sym_src = _run(
                APP_INSTALLER,
                "--state-root",
                str(root / "st"),
                "--desktop-dir",
                str(root / "dt"),
                "install",
                str(sym_file),
                "--app-id",
                "demo-app",
                "--name",
                "Demo",
            )
            self.assertEqual(r_sym_src.returncode, 2)
            r_bad_id = _run(APP_INSTALLER, "--state-root", str(root / "st"), "inspect", "../escape")
            self.assertEqual(r_bad_id.returncode, 2)

            # prefix_undo.py
            for bad_state in (str(sym_dir), "/dev/null", "/sys/kernel", trav_dev_null):
                r = _run(PREFIX_UNDO, "--state-root", bad_state, "list", "demo-app")
                self.assertEqual(r.returncode, 2, f"prefix_undo should refuse state-root {bad_state}")
            r_pu_id = _run(PREFIX_UNDO, "--state-root", str(root / "st"), "list", "../escape")
            self.assertEqual(r_pu_id.returncode, 2)
            r_pu_sid = _run(PREFIX_UNDO, "--state-root", str(root / "st"), "verify", "demo-app", "../bad")
            self.assertEqual(r_pu_sid.returncode, 2)

            # compat_profile.py
            for bad_dir in (str(sym_dir), "/dev/null", "/proc/self", trav_dev_null):
                r = _run(COMPAT_PROFILE, "--profiles-dir", bad_dir, "show", "demo-app")
                self.assertEqual(r.returncode, 2, f"compat_profile should refuse profiles-dir {bad_dir}")
            r_cp_id = _run(COMPAT_PROFILE, "--profiles-dir", str(root / "pr"), "show", "../escape")
            self.assertEqual(r_cp_id.returncode, 2)

            # Symlink profile file refused fail-closed
            pr_dir = root / "pr-sym"
            pr_dir.mkdir(parents=True)
            (pr_dir / "demo-app.json").symlink_to(sentinel)
            r_cp_sym = _run(COMPAT_PROFILE, "--profiles-dir", str(pr_dir), "show", "demo-app")
            self.assertEqual(r_cp_sym.returncode, 2)

            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP_SAFE\n")

    def test_04_hygiene_spdx_and_zero_network_imports(self) -> None:
        """All three modules and this test carry MPL-2.0 SPDX and zero network imports."""
        for path in COVERED_MODULES:
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:256], f"Missing SPDX in {path}")
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"Forbidden import {top} in {path}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"Forbidden import-from {top} in {path}")


if __name__ == "__main__":
    unittest.main()
