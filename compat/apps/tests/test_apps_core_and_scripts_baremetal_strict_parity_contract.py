#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / clean-archive / fail-closed strict parity contract
for compat/apps/{app_installer.py,compat_cli.py,crash_explainer.py,demo_smoke_plan.py,fetch-apps.sh,overlay-boot.sh}.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]


def _load_module(name: str, path: pathlib.Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _win_user_samples() -> list[str]:
    bs = chr(92)
    return [
        f"C:{bs}Users{bs}sampleuser{bs}AppData{bs}app.exe",
        f"C:{bs}{bs}Users{bs}{bs}sampleuser{bs}{bs}AppData{bs}{bs}app.exe",
        "C:/Users/sampleuser/AppData/app.exe",
    ]


def _all_pii_samples() -> list[str]:
    return [
        "/home/sampleuser/wcos/app.exe",
        "/Users/sampleuser/Desktop/app.exe",
        "/run/media/sampleuser/WCOSUSB/app.exe",
        "/media/sampleuser/USB/app.exe",
        "/mnt/usbdrive/app.exe",
        *_win_user_samples(),
    ]


class AppsCoreAndScriptsBaremetalStrictParityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="wcos-apps-core-parity-")
        self.tmp = pathlib.Path(self._td.name)
        self.clean_env = dict(os.environ)
        self.clean_env["HOME"] = "/nonexistent"

        # Copy target scripts into a clean non-.git tree.
        self.archive = self.tmp / "clean-archive"
        for rel in (
            "compat/apps/app_installer.py",
            "compat/apps/compat_cli.py",
            "compat/apps/compat_profile.py",
            "compat/apps/crash_explainer.py",
            "compat/apps/demo_smoke_plan.py",
            "compat/apps/fetch-apps.sh",
            "compat/apps/overlay-boot.sh",
        ):
            src = REPO / rel
            dst = self.archive / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
        self.assertFalse((self.archive / ".git").exists())

    def tearDown(self) -> None:
        for root, dirs, files in os.walk(self.tmp, topdown=True):
            try:
                os.chmod(root, 0o700)
            except OSError:
                pass
            for d in dirs:
                try:
                    os.chmod(os.path.join(root, d), 0o700)
                except OSError:
                    pass
            for f in files:
                try:
                    os.chmod(os.path.join(root, f), 0o600)
                except OSError:
                    pass
        self._td.cleanup()

    def test_app_installer_and_compat_cli_scrub_traversal_and_virtual_fs(self) -> None:
        ai = _load_module("app_installer_clean", self.archive / "compat/apps/app_installer.py")
        cli = _load_module("compat_cli_clean", self.archive / "compat/apps/compat_cli.py")

        bs = chr(92)
        for mod in (ai, cli):
            for sample in _all_pii_samples():
                scrubbed = mod._scrub_user_path(f"err: {sample}")
                self.assertIn("/<user-dir>", scrubbed)
                self.assertNotIn("sampleuser", scrubbed)
                self.assertNotIn("usbdrive", scrubbed)

        with self.assertRaises(ai.InstallError) as ctx:
            ai._assert_safe_path(pathlib.Path(f"/mnt/usbdrive/a{bs}..{bs}b.exe"), allow_missing=True)
        self.assertNotIn("usbdrive", str(ctx.exception))
        with self.assertRaises(ai.InstallError):
            ai._assert_safe_path(pathlib.Path("///dev/null"), allow_missing=True)
        with self.assertRaises(ai.InstallError):
            ai._assert_safe_path(pathlib.Path("//proc/self/cmdline"), allow_missing=True)

        with self.assertRaises(ValueError) as ctx2:
            cli._assert_safe_path_no_symlinks(pathlib.Path(f"/home/sampleuser/a{bs}..{bs}b.exe"), "exe")
        self.assertNotIn("sampleuser", str(ctx2.exception))
        with self.assertRaises(ValueError):
            cli._assert_safe_path_no_symlinks(pathlib.Path("///dev/null"), "exe")
        with self.assertRaises(ValueError):
            cli._assert_safe_path_no_symlinks(pathlib.Path("//sys/kernel"), "exe")

    def test_crash_explainer_scrub_pii_and_cli_fail_closed(self) -> None:
        ce = _load_module("crash_explainer_clean", self.archive / "compat/apps/crash_explainer.py")
        for sample in _all_pii_samples():
            scrubbed = ce.scrub_pii(f"failed opening {sample}")
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("usbdrive", scrubbed)

        bs = chr(92)
        ce_path = self.archive / "compat/apps/crash_explainer.py"
        cp_trav = subprocess.run(
            [
                sys.executable,
                str(ce_path),
                "--app-id",
                "demo",
                "--exit-code",
                "1",
                "--stderr-file",
                f"/mnt/usbdrive/a{bs}..{bs}err.log",
            ],
            env=self.clean_env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(cp_trav.returncode, 2)
        self.assertNotIn("usbdrive", cp_trav.stderr)
        self.assertIn("/<user-dir>", cp_trav.stderr)

        cp_vfs = subprocess.run(
            [
                sys.executable,
                str(ce_path),
                "--app-id",
                "demo",
                "--exit-code",
                "1",
                "--stderr-file",
                "///proc/self/cmdline",
            ],
            env=self.clean_env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(cp_vfs.returncode, 2)

        unreadable = self.tmp / "unreadable.log"
        unreadable.write_text("err\n", encoding="utf-8")
        os.chmod(unreadable, 0o000)
        cp_unr = subprocess.run(
            [
                sys.executable,
                str(ce_path),
                "--app-id",
                "demo",
                "--exit-code",
                "1",
                "--stderr-file",
                str(unreadable),
            ],
            env=self.clean_env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(cp_unr.returncode, 2)

    def test_demo_smoke_plan_unreadable_traversal_virtual_fs_and_ro_usb(self) -> None:
        ds = _load_module("demo_smoke_plan_clean", self.archive / "compat/apps/demo_smoke_plan.py")
        for sample in _all_pii_samples():
            scrubbed = ds._scrub_user_path(f"path: {sample}")
            self.assertIn("/<user-dir>", scrubbed)
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("usbdrive", scrubbed)

        bs = chr(92)
        with self.assertRaises(ValueError) as ctx:
            ds._check_not_system_path(f"/home/sampleuser/a{bs}..{bs}out.json", "output")
        self.assertNotIn("sampleuser", str(ctx.exception))
        with self.assertRaises(ValueError):
            ds._check_not_system_path("///dev/null", "output")
        with self.assertRaises(ValueError):
            ds._check_not_system_path("//proc/cpuinfo", "output")

        unreadable = self.tmp / "unreadable.json"
        unreadable.write_text("{}\n", encoding="utf-8")
        os.chmod(unreadable, 0o000)
        with self.assertRaises(PermissionError):
            ds._read_regular_text_bounded(unreadable, "compat_center")

        ro_parent = self.tmp / "ro-usb"
        ro_parent.mkdir(mode=0o700)
        os.chmod(ro_parent, 0o555)
        with self.assertRaises(PermissionError):
            ds._atomic_write_text(ro_parent / "sub" / "plan.json", "{}\n")
        self.assertEqual(list(ro_parent.iterdir()), [], "ro-usb parent must have zero residue")

    def test_fetch_apps_and_overlay_boot_clean_archive_fail_closed(self) -> None:
        fetch_sh = self.archive / "compat/apps/fetch-apps.sh"
        overlay_sh = self.archive / "compat/apps/overlay-boot.sh"
        bs = chr(92)

        # fetch-apps.sh: traversal (scrubbed), repeated-slash virtual-fs, and 0o555 parent zero residue
        env_trav = dict(self.clean_env)
        env_trav["WCOS_APPS_DIR"] = f"/mnt/usbdrive/a{bs}..{bs}apps"
        cp_ft = subprocess.run(["bash", str(fetch_sh)], env=env_trav, capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(cp_ft.returncode, 2)
        self.assertNotIn("usbdrive", cp_ft.stderr)
        self.assertIn("/<user-dir>", cp_ft.stderr)

        env_vfs = dict(self.clean_env)
        env_vfs["WCOS_APPS_DIR"] = "///dev/null"
        cp_fv = subprocess.run(["bash", str(fetch_sh)], env=env_vfs, capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(cp_fv.returncode, 2)

        ro_parent = self.tmp / "ro-fetch"
        ro_parent.mkdir(mode=0o700)
        os.chmod(ro_parent, 0o555)
        env_ro = dict(self.clean_env)
        env_ro["WCOS_APPS_DIR"] = str(ro_parent / "sub" / "apps")
        env_ro["WCOS_APPS_CACHE"] = str(ro_parent / "sub" / "cache")
        cp_fro = subprocess.run(["bash", str(fetch_sh)], env=env_ro, capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(cp_fro.returncode, 2)
        self.assertEqual(list(ro_parent.iterdir()), [], "fetch-apps.sh must leave zero residue in ro-parent")

        # overlay-boot.sh: traversal (scrubbed), repeated-slash virtual-fs, 0o000 unreadable log, 0o555 out parent
        cp_ot = subprocess.run(
            ["bash", str(overlay_sh), "--judge", f"/mnt/usbdrive/a{bs}..{bs}console.log"],
            env=self.clean_env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(cp_ot.returncode, 2)
        self.assertNotIn("usbdrive", cp_ot.stdout + cp_ot.stderr)
        self.assertIn("/<user-dir>", cp_ot.stdout + cp_ot.stderr)

        cp_ov = subprocess.run(
            ["bash", str(overlay_sh), "--judge", "///proc/cpuinfo"],
            env=self.clean_env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(cp_ov.returncode, 2)

        unreadable_log = self.tmp / "unreadable-console.log"
        unreadable_log.write_text("WCOS-CPU avx2 1 of 1\n", encoding="utf-8")
        os.chmod(unreadable_log, 0o000)
        cp_ou = subprocess.run(
            ["bash", str(overlay_sh), "--judge", str(unreadable_log)],
            env=self.clean_env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(cp_ou.returncode, 2)


if __name__ == "__main__":
    unittest.main()
