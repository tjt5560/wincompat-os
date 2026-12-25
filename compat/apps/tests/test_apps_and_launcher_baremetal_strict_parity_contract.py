#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for
compat/apps/{app_installer,compat_cli,compat_gate,crash_explainer}.py and
compat/launcher/{live_compat_check,firstboot_migrate,wcos_firstboot,
phase5_compat_preflight,installer_preflight,wcos_d3d,profile_bridge}.py.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from typing import Any

REPO = pathlib.Path(__file__).resolve().parents[3]

HARDENED_MODULES = (
    REPO / "compat/apps/app_installer.py",
    REPO / "compat/apps/compat_cli.py",
    REPO / "compat/apps/compat_gate.py",
    REPO / "compat/apps/crash_explainer.py",
    REPO / "compat/launcher/live_compat_check.py",
    REPO / "compat/launcher/firstboot_migrate.py",
    REPO / "compat/launcher/wcos_firstboot.py",
    REPO / "compat/launcher/phase5_compat_preflight.py",
    REPO / "compat/launcher/installer_preflight.py",
    REPO / "compat/launcher/wcos_d3d.py",
    REPO / "compat/launcher/profile_bridge.py",
)

FORBIDDEN_NET_IMPORTS = frozenset({
    "urllib",
    "urllib.request",
    "http.client",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
})


def _load(name: str, path: pathlib.Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AppsAndLauncherBaremetalStrictParityContractTests(unittest.TestCase):
    def test_01_spdx_zero_network_and_static_parity_markers(self) -> None:
        for path in HARDENED_MODULES:
            self.assertTrue(path.is_file(), f"missing {path}")
            txt = path.read_text(encoding="utf-8")
            head = "\n".join(txt.splitlines()[:3])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, str(path))
            self.assertIn('replace("\\\\", "/")', txt, f"{path.name} missing backslash traversal normalization")
            tree = ast.parse(txt, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name, FORBIDDEN_NET_IMPORTS, f"{path.name} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module, FORBIDDEN_NET_IMPORTS, f"{path.name} imports {node.module}")

    def test_02_readonly_0555_nested_output_refusal_zero_residue(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("0o555 permission enforcement requires non-root")
        app_inst = _load("wcos_parity_app_inst", REPO / "compat/apps/app_installer.py")
        fb_mig = _load("wcos_parity_fb_mig", REPO / "compat/launcher/firstboot_migrate.py")
        p5_pre = _load("wcos_parity_p5_pre", REPO / "compat/launcher/phase5_compat_preflight.py")

        with tempfile.TemporaryDirectory(prefix="wcos-bm-ro-") as td:
            ro_dir = pathlib.Path(td) / "live_usb_ro"
            ro_dir.mkdir(mode=0o700)
            ro_dir.chmod(0o555)
            try:
                nested = ro_dir / "nested" / "sub" / "out.json"
                with self.assertRaises(PermissionError):
                    app_inst._atomic_write_text(nested, "{}\n", 0o600)
                with self.assertRaises(PermissionError):
                    fb_mig.write_handoff_json({"ok": True}, nested)
                with self.assertRaises(PermissionError):
                    p5_pre.write_preflight_evidence({"ok": True}, nested)
                self.assertEqual(list(ro_dir.iterdir()), [], "read-only dir must have zero created dirs or .tmp residue")
            finally:
                ro_dir.chmod(0o700)

    def test_03_unreadable_0000_file_refusal(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("0o000 permission enforcement requires non-root")
        compat_cli = _load("wcos_parity_compat_cli", REPO / "compat/apps/compat_cli.py")
        live_chk = _load("wcos_parity_live_chk", REPO / "compat/launcher/live_compat_check.py")
        fb_mig = _load("wcos_parity_fb_mig2", REPO / "compat/launcher/firstboot_migrate.py")
        wcos_fb = _load("wcos_parity_wcos_fb", REPO / "compat/launcher/wcos_firstboot.py")
        wcos_d3d = _load("wcos_parity_wcos_d3d", REPO / "compat/launcher/wcos_d3d.py")
        prof_br = _load("wcos_parity_prof_br", REPO / "compat/launcher/profile_bridge.py")

        with tempfile.TemporaryDirectory(prefix="wcos-bm-000-") as td:
            f0 = pathlib.Path(td) / "secret.json"
            f0.write_text('{"tier":"Full"}\n', encoding="utf-8")
            f0.chmod(0o000)
            try:
                with self.assertRaises((ValueError, PermissionError)):
                    compat_cli._check_safe_regular_file(f0, "input")
                with self.assertRaises((ValueError, PermissionError)):
                    live_chk._read_regular_text(f0, "conf")
                with self.assertRaises((ValueError, PermissionError, OSError)):
                    fb_mig._read_regular_text_bounded(f0, "cc")
                with self.assertRaises(wcos_fb.PrefixError):
                    wcos_fb._read_regular_text_bounded(f0, 4096, "reg")
                with self.assertRaises(wcos_d3d._HwcheckReadError):
                    wcos_d3d._read_regular_file_capped(f0)
                self.assertEqual(prof_br.read_hwcheck_tier(f0, fallback="Unsupported"), "Unsupported")

                # CLI refusal on 0o000 stderr file for crash_explainer.py
                r = subprocess.run(
                    [sys.executable, str(REPO / "compat/apps/crash_explainer.py"), "--stderr-file", str(f0)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertNotIn("Traceback", r.stderr)
            finally:
                f0.chmod(0o600)

    def test_04_backslash_traversal_and_pii_scrubbed_cli_exit_2(self) -> None:
        compat_cli = _load("wcos_parity_compat_cli2", REPO / "compat/apps/compat_cli.py")
        live_chk = _load("wcos_parity_live_chk2", REPO / "compat/launcher/live_compat_check.py")
        fb_mig = _load("wcos_parity_fb_mig3", REPO / "compat/launcher/firstboot_migrate.py")
        wcos_fb = _load("wcos_parity_wcos_fb2", REPO / "compat/launcher/wcos_firstboot.py")
        p5_pre = _load("wcos_parity_p5_pre2", REPO / "compat/launcher/phase5_compat_preflight.py")
        inst_pre = _load("wcos_parity_inst_pre", REPO / "compat/launcher/installer_preflight.py")
        wcos_d3d = _load("wcos_parity_wcos_d3d2", REPO / "compat/launcher/wcos_d3d.py")
        prof_br = _load("wcos_parity_prof_br2", REPO / "compat/launcher/profile_bridge.py")

        bs_path = "a\\..\\escape\\target.json"
        with self.assertRaises(ValueError):
            compat_cli._assert_safe_path_no_symlinks(pathlib.Path(bs_path), "p")
        with self.assertRaises(ValueError):
            live_chk._check_safe_path_boundary(bs_path, "p")
        with self.assertRaises(ValueError):
            fb_mig._check_not_system_path(bs_path, "p")
        with self.assertRaises(wcos_fb.PrefixError):
            wcos_fb._check_not_system_path(bs_path, "p")
        with self.assertRaises(ValueError):
            p5_pre._check_safe_path_boundary(bs_path, "p")
        self.assertIsNotNone(inst_pre._has_unsafe_path_boundary(bs_path))
        with self.assertRaises(wcos_d3d._HwcheckReadError):
            wcos_d3d._check_safe_path(bs_path)
        with self.assertRaises(prof_br.BridgeError):
            prof_br._assert_safe_path(bs_path)

        # Synthetic PII paths assembled at runtime only
        fake_user = "syn" + "user99"
        win_pii = "C:\\" + "Users\\" + fake_user + "\\..\\secret.exe"
        mac_pii = "/" + "Users/" + fake_user + "/../secret.json"
        for cmd in (
            [sys.executable, str(REPO / "compat/apps/crash_explainer.py"), "--stderr-file", win_pii],
            [sys.executable, str(REPO / "compat/launcher/live_compat_check.py"), "--binfmt", mac_pii],
            [sys.executable, str(REPO / "compat/launcher/firstboot_migrate.py"), "--out", mac_pii],
            [sys.executable, str(REPO / "compat/launcher/phase5_compat_preflight.py"), "--out", win_pii],
        ):
            r = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 2, f"{cmd} rc={r.returncode} stderr={r.stderr!r}")
            self.assertNotIn(fake_user, r.stderr, f"PII leaked in {cmd}: {r.stderr!r}")
            self.assertNotIn("Traceback", r.stderr)


if __name__ == "__main__":
    unittest.main()
