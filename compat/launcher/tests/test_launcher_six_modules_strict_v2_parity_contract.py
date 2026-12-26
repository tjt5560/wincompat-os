#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict v2 bare-metal Live USB / clean-archive parity contract for
compat/launcher/{firstboot_migrate.py,live_compat_check.py,phase5_compat_preflight.py,
profile_bridge.py,wcos_d3d.py,wcos_firstboot.py}.
"""

from __future__ import annotations

import errno
import importlib.machinery
import importlib.util
import os
import pathlib
import shutil
import tempfile
import types
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[3]


def _load_module(name: str, path: pathlib.Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _all_pii_samples() -> list[str]:
    bs = chr(92)
    return [
        "/home/sampleuser/wcos/app.exe",
        "/Users/sampleuser/Desktop/app.exe",
        "/run/media/sampleuser/WCOSUSB/app.exe",
        "/media/sampleuser/USB/app.exe",
        "/mnt/usbdrive/app.exe",
        f"C:{bs}Users{bs}sampleuser{bs}AppData{bs}app.exe",
        f"C:{bs}{bs}Users{bs}{bs}sampleuser{bs}{bs}AppData{bs}{bs}app.exe",
        "C:/Users/sampleuser/AppData/app.exe",
    ]


class LauncherSixModulesStrictV2ParityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="wcos-launcher-v2-parity-")
        self.tmp = pathlib.Path(self._td.name)
        self.archive = self.tmp / "clean-archive"
        for rel in (
            "compat/launcher/firstboot_migrate.py",
            "compat/launcher/live_compat_check.py",
            "compat/launcher/phase5_compat_preflight.py",
            "compat/launcher/profile_bridge.py",
            "compat/launcher/wcos_d3d.py",
            "compat/launcher/wcos_firstboot.py",
        ):
            src = REPO / rel
            dst = self.archive / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
        self.assertFalse((self.archive / ".git").exists())

        self._orig_home = os.environ.get("HOME")
        os.environ["HOME"] = "/nonexistent"
        self.fbm = _load_module("fbm_v2", self.archive / "compat/launcher/firstboot_migrate.py")
        self.lcc = _load_module("lcc_v2", self.archive / "compat/launcher/live_compat_check.py")
        self.p5 = _load_module("p5_v2", self.archive / "compat/launcher/phase5_compat_preflight.py")
        self.pb = _load_module("pb_v2", self.archive / "compat/launcher/profile_bridge.py")
        self.d3d = _load_module("d3d_v2", self.archive / "compat/launcher/wcos_d3d.py")
        self.wfb = _load_module("wfb_v2", self.archive / "compat/launcher/wcos_firstboot.py")

    def tearDown(self) -> None:
        if self._orig_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = self._orig_home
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

    def test_unified_pii_scrubbing_across_all_six_modules(self) -> None:
        for mod in (self.fbm, self.lcc, self.p5, self.pb, self.d3d, self.wfb):
            for sample in _all_pii_samples():
                scrubbed = mod._scrub_user_path(f"err: {sample}")
                self.assertIn("/<user-dir>", scrubbed)
                self.assertNotIn("sampleuser", scrubbed)
                self.assertNotIn("usbdrive", scrubbed)

    def test_repeated_slash_virtual_fs_and_backslash_traversal_refused(self) -> None:
        bs = chr(92)
        trav = f"/mnt/usbdrive/a{bs}..{bs}b.json"

        with self.assertRaises(ValueError) as ctx:
            self.fbm._check_not_system_path(trav, "handoff")
        self.assertNotIn("usbdrive", str(ctx.exception))
        with self.assertRaises(ValueError):
            self.fbm._check_not_system_path("///dev/null", "handoff")

        with self.assertRaises(ValueError) as ctx2:
            self.lcc._check_safe_path_boundary(trav, "binfmt")
        self.assertNotIn("usbdrive", str(ctx2.exception))
        with self.assertRaises(ValueError):
            self.lcc._check_safe_path_boundary("//proc/self/cmdline", "binfmt")

        with self.assertRaises(ValueError) as ctx3:
            self.p5._check_safe_path_boundary(trav, "out")
        self.assertNotIn("usbdrive", str(ctx3.exception))
        with self.assertRaises(ValueError):
            self.p5._check_safe_path_boundary("///sys/kernel", "out")

        with self.assertRaises(self.pb.BridgeError) as ctx4:
            self.pb._assert_safe_path(trav)
        self.assertNotIn("usbdrive", str(ctx4.exception))
        with self.assertRaises(self.pb.BridgeError):
            self.pb._assert_safe_path("///dev/null")

        with self.assertRaises(self.d3d._HwcheckReadError):
            self.d3d._check_safe_path(trav)
        with self.assertRaises(self.d3d._HwcheckReadError):
            self.d3d._check_safe_path("//proc/cpuinfo")

        with self.assertRaises(self.wfb.PrefixError) as ctx6:
            self.wfb._check_not_system_path(trav, "prefix")
        self.assertNotIn("usbdrive", str(ctx6.exception))
        with self.assertRaises(self.wfb.PrefixError):
            self.wfb._check_not_system_path("///proc/self/exe", "prefix")

    def test_unreadable_0o000_files_refused(self) -> None:
        unr = self.tmp / "unreadable.json"
        unr.write_text("{}\n", encoding="utf-8")
        os.chmod(unr, 0o000)

        with self.assertRaises(PermissionError):
            self.fbm._read_regular_text_bounded(unr, "compat_center")
        with self.assertRaises(ValueError):
            self.lcc._read_regular_text(unr, "binfmt")

    def test_readonly_0o555_st_rdonly_and_fat32_chmod_parity(self) -> None:
        ro = self.tmp / "ro-usb"
        ro.mkdir(mode=0o700)
        os.chmod(ro, 0o555)

        with self.assertRaises(PermissionError):
            self.fbm.write_handoff_json({"ok": True}, ro / "sub" / "handoff.json")
        self.assertEqual(list(ro.iterdir()), [])

        with self.assertRaises(PermissionError):
            self.p5.write_preflight_evidence({"ok": True}, ro / "sub" / "evidence.json")
        self.assertEqual(list(ro.iterdir()), [])

        with self.assertRaises(self.wfb.PrefixError):
            self.wfb._atomic_write_text(ro / "sub" / "marker.txt", "ok\n")
        self.assertEqual(list(ro.iterdir()), [])

        # ST_RDONLY non-int f_flag must not raise TypeError; ST_RDONLY int flag must raise.
        rw = self.tmp / "rw-dir"
        rw.mkdir(mode=0o700)
        with mock.patch("os.statvfs", return_value=types.SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))):
            with self.assertRaises(PermissionError):
                self.fbm.write_handoff_json({"ok": True}, rw / "sub" / "handoff.json")
            with self.assertRaises(PermissionError):
                self.p5.write_preflight_evidence({"ok": True}, rw / "sub" / "evidence.json")
            with self.assertRaises(self.wfb.PrefixError):
                self.wfb._atomic_write_text(rw / "sub" / "marker.txt", "ok\n")
        self.assertEqual(list(rw.iterdir()), [])

        with mock.patch("os.statvfs", return_value=types.SimpleNamespace(f_flag=None)):
            self.fbm.write_handoff_json({"ok": True}, rw / "ok-handoff.json")
            self.assertTrue((rw / "ok-handoff.json").is_file())

        # FAT32-tolerant _safe_chmod ignores EOPNOTSUPP
        with mock.patch("os.chmod", side_effect=OSError(errno.EOPNOTSUPP, "fat32")):
            self.wfb._safe_chmod(rw / "ok-handoff.json", 0o600)


if __name__ == "__main__":
    unittest.main()
