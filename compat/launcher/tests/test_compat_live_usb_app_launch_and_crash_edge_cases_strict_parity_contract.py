#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract for bare-metal Live USB app-launch & crash edge cases.

Covers compat/launcher/wcos-run, compat/launcher/installer_preflight.py,
compat/apps/app_installer.py, and compat/apps/crash_explainer.py under bare-metal
Live USB conditions:
  - .exe and .msi paths with spaces and non-ASCII UTF-8 characters on USB mounts
  - Launching and installing from read-only (0555/0444) ISO9660/FAT32 directories
  - Fail-closed exit 2 on read-only state-root in app_installer CLI
  - First-boot tmpfs/writable Wine prefix fallback & read-only/uninitialized prefix
    crash explanations
  - Zero /home/<user>, /run/media/<user>, /media/<user>, or C:\\Users\\<user> PII
    leakage in crash explanations and preflight results
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import pathlib
import stat
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
WCOS_RUN = REPO_ROOT / "compat" / "launcher" / "wcos-run"
PREFLIGHT = REPO_ROOT / "compat" / "launcher" / "installer_preflight.py"
FIRSTBOOT = REPO_ROOT / "compat" / "launcher" / "wcos_firstboot.py"
APP_INSTALLER = REPO_ROOT / "compat" / "apps" / "app_installer.py"
CRASH_EXPLAINER = REPO_ROOT / "compat" / "apps" / "crash_explainer.py"
SELF_PATH = pathlib.Path(__file__).resolve()

FORBIDDEN_NET_IMPORTS = frozenset(
    {"urllib", "urllib3", "http", "requests", "socket", "ftplib", "smtplib", "aiohttp", "httpx"}
)


def _load_mod(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_pe64(payload: bytes = b"") -> bytes:
    pe_off = 0x80
    buf = bytearray(pe_off + 64)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, pe_off + 4, 0x8664)  # AMD64
    struct.pack_into("<H", buf, pe_off + 24, 0x020B)  # PE32+
    return bytes(buf) + payload


class TestCompatLiveUsbAppLaunchAndCrashEdgeCasesStrictParityContract(unittest.TestCase):
    def setUp(self) -> None:
        self.preflight = _load_mod("_lu_preflight", PREFLIGHT)
        self.firstboot = _load_mod("_lu_firstboot", FIRSTBOOT)
        self.installer = _load_mod("_lu_installer", APP_INSTALLER)
        self.explainer = _load_mod("_lu_explainer", CRASH_EXPLAINER)

    def test_spaced_non_ascii_readonly_usb_launch_preflight_and_install(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-lu-usb-") as td:
            root = pathlib.Path(td)
            ro_usb = root / "WCOS Live USB — Été 2026"
            ro_usb.mkdir(parents=True)
            exe_path = ro_usb / "Mon Outil Portable (x64).exe"
            exe_path.write_bytes(_make_pe64(b"Inno Setup Setup Data"))
            msi_path = ro_usb / "Paquet Étranger.msi"
            msi_path.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64)

            # Simulate read-only ISO9660/FAT32 media (0444 file, 0555 dir)
            os.chmod(exe_path, 0o444)
            os.chmod(msi_path, 0o444)
            os.chmod(ro_usb, 0o555)
            try:
                # 1. installer_preflight reads strictly O_RDONLY and never leaks parent path
                pf_exe = self.preflight.classify_installer(str(exe_path))
                self.assertTrue(pf_exe["ok"])
                self.assertEqual(pf_exe["installer_kind"], "inno")
                self.assertEqual(pf_exe["arch"], "x64")
                self.assertEqual(pf_exe["try_anyway_via"], "wcos-run")
                self.assertEqual(pf_exe["file"], exe_path.name)
                self.assertNotIn(str(ro_usb), json.dumps(pf_exe))

                pf_msi = self.preflight.classify_installer(str(msi_path))
                self.assertTrue(pf_msi["ok"])
                self.assertEqual(pf_msi["code"], "msi-unsupported")
                self.assertFalse(pf_msi["supported"])
                self.assertFalse(pf_msi["can_try_anyway"])

                # 2. app_installer installs cleanly from 0444/0555 source into writable state_root
                state_root = root / "writable-state"
                desktop_dir = root / "writable-desktop"
                rec = self.installer.install_app(
                    app_id="mon-outil",
                    display_name="Mon Outil Portable",
                    source_exe=exe_path,
                    state_root=state_root,
                    desktop_dir=desktop_dir,
                )
                self.assertEqual(rec["arch"], "x86_64")
                installed_exe = pathlib.Path(rec["installed_exe"])
                self.assertTrue(installed_exe.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(installed_exe).st_mode), 0o755)
                desktop_txt = pathlib.Path(rec["desktop_file"]).read_text(encoding="utf-8")
                self.assertIn("/usr/bin/wcos-open start ", desktop_txt)
                self.assertIn("Mon Outil Portable (x64).exe", desktop_txt)
                ver = self.installer.verify_app("mon-outil", state_root=state_root, desktop_dir=desktop_dir)
                self.assertTrue(ver["ok"], ver)

                # 3. wcos-run --dry-run --json works from read-only CWD with spaced/non-ASCII exe
                cg_file = root / "cg-in-scope"
                cg_file.write_text("0::/wcos.slice/app-monoutil.scope\n", encoding="utf-8")
                env = dict(os.environ)
                env["WCOS_RUN_PROC_CGROUP"] = str(cg_file)
                proc = subprocess.run(
                    [sys.executable, str(WCOS_RUN), "--dry-run", "--json", str(exe_path), "--arg", "héllo"],
                    cwd=str(ro_usb),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                plan = json.loads(proc.stdout)
                self.assertTrue(plan["ok"])
                self.assertEqual(plan["mode"], "direct")
                self.assertEqual(plan["argv"][1], os.path.realpath(str(exe_path)))
                self.assertEqual(plan["argv"][2:], ["--arg", "héllo"])

                # 4. wcos-run rejects whitespace-only exe path fail-closed with exit 2
                bad_ws = subprocess.run(
                    [sys.executable, str(WCOS_RUN), "--dry-run", "   "],
                    cwd=str(ro_usb),
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(bad_ws.returncode, 2)
            finally:
                os.chmod(ro_usb, 0o755)
                os.chmod(exe_path, 0o644)
                os.chmod(msi_path, 0o644)

    def test_readonly_state_root_fails_closed_exit_2_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-lu-rostate-") as td:
            root = pathlib.Path(td)
            exe_path = root / "tool.exe"
            exe_path.write_bytes(_make_pe64())
            ro_state = root / "ro-state"
            ro_state.mkdir()
            os.chmod(ro_state, 0o555)
            try:
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(APP_INSTALLER),
                        "--state-root",
                        str(ro_state),
                        "--desktop-dir",
                        str(root / "desktop"),
                        "install",
                        "--app-id",
                        "ro-test",
                        "--display-name",
                        "RO Test",
                        "--source",
                        str(exe_path),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2)
                self.assertNotIn("Traceback", proc.stderr)
                self.assertIn("wcos-app-installer:", proc.stderr)
            finally:
                os.chmod(ro_state, 0o755)

    def test_firstboot_tmpfs_prefix_fallback_and_crash_explainer_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-lu-tmpfs-") as td:
            root = pathlib.Path(td)
            home = root / "live-session-home"
            prefix = home / ".wine"
            template = root / "ro-template"
            home.mkdir()
            template.mkdir()
            (template / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
            (template / "user.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
            (template / "drive_c").mkdir()

            res = self.firstboot.init_offline_prefix(
                home=str(home),
                prefix=str(prefix),
                template_dir=str(template),
                wine_bin=None,
            )
            self.assertTrue(res["offline"]["wrote_user_reg"])
            self.assertTrue((prefix / ".wcos-offline").is_file())

        # Crash explainer: read-only / uninitialized Wine prefix + strict PII redaction
        stderr = (
            "wine: WINEPREFIX cannot create /run/media/alice/WCOS USB/App.exe: "
            "Read-only file system (also checked /media/bob/USB, /home/carol/.wine, "
            "C:\\Users\\dave\\AppData, alice@example.com, 192.168.1.44)"
        )
        exp = self.explainer.explain_crash(
            app_id="live-app",
            exit_code=1,
            stderr_text=stderr,
            filename="App.exe",
        )
        self.assertEqual(exp["category"], "prefix-uninitialized-or-readonly")
        self.assertFalse(exp["telemetry_enabled"])
        blob = json.dumps(exp)
        for secret in ("alice", "bob", "carol", "dave", "example.com", "192.168.1.44"):
            self.assertNotIn(secret, blob)
        self.assertIn("/run/media/<user>", exp["redacted_excerpt"])
        self.assertIn("/media/<user>", exp["redacted_excerpt"])
        self.assertIn("/home/<user>", exp["redacted_excerpt"])

    def test_self_spdx_and_zero_network_ast(self) -> None:
        src = SELF_PATH.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]))
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
