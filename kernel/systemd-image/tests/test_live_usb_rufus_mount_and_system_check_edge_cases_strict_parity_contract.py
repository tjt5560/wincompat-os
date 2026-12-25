#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract test for bare-metal Live USB / Rufus mount edge cases and System Check staging parity."""

from __future__ import annotations

import ast
import errno
import importlib.util
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
WSC_PATH = REPO / "kernel/systemd-image/wcos_system_check.py"
WRAPPER_PATH = REPO / "kernel/systemd-image/wcos-system-check"
BUILD_IMAGE_PATH = REPO / "kernel/systemd-image/build-image.sh"
MAKE_LIVE_ISO_PATH = REPO / "installer/make_live_iso.sh"


def _load_wsc():
    spec = importlib.util.spec_from_file_location("wcos_system_check_rufus_test", WSC_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestLiveUsbRufusMountAndSystemCheckEdgeCases(unittest.TestCase):
    def test_zero_network_imports_and_spdx(self) -> None:
        for path in (Path(__file__), WSC_PATH, WRAPPER_PATH):
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src, f"missing SPDX in {path}")
        for py_path in (Path(__file__), WSC_PATH):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            forbidden = {"urllib", "urllib.request", "http", "http.client", "socket", "requests", "httpx"}
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name, forbidden)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module, forbidden)
        res = subprocess.run(["bash", "-n", str(BUILD_IMAGE_PATH)], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_rufus_readonly_iso9660_desktop_and_tmp_fallbacks_with_0600_perms(self) -> None:
        wsc = _load_wsc()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ro_iso = root / "iso9660_ro"
            ro_iso.mkdir(mode=0o555)
            desktop = root / "Desktop"
            desktop.mkdir(mode=0o700)
            tmp_dir = root / "tmp_fallback"
            tmp_dir.mkdir(mode=0o700)
            sysfs = root / "sys"
            proc = root / "proc"
            dev = root / "dev"
            for d in (sysfs, proc, dev):
                d.mkdir()

            try:
                res = wsc.run_system_check(
                    usb_mounts=(ro_iso,),
                    media_roots=(),
                    desktop_dir=desktop,
                    tmp_dir=tmp_dir,
                    timestamp_utc="20261225T102500Z",
                    sysfs_root=sysfs,
                    proc_root=proc,
                    dev_root=dev,
                    allow_live_dmesg=False,
                )
                self.assertEqual(res["persistence"], "desktop")
                bdir = Path(res["bundle_dir"])
                self.assertEqual(stat.S_IMODE(bdir.stat().st_mode), 0o700)
                for fname in ("report.json", "summary.txt"):
                    self.assertEqual(stat.S_IMODE((bdir / fname).stat().st_mode), 0o600)

                # Make Desktop read-only too -> must cleanly fall back to tmp_dir with 0600 perms
                desktop.chmod(0o555)
                res2 = wsc.run_system_check(
                    usb_mounts=(ro_iso,),
                    media_roots=(),
                    desktop_dir=desktop,
                    tmp_dir=tmp_dir,
                    timestamp_utc="20261225T102501Z",
                    sysfs_root=sysfs,
                    proc_root=proc,
                    dev_root=dev,
                    allow_live_dmesg=False,
                )
                self.assertEqual(res2["persistence"], "tmp")
                bdir2 = Path(res2["bundle_dir"])
                for fname in ("report.json", "summary.txt"):
                    self.assertEqual(stat.S_IMODE((bdir2 / fname).stat().st_mode), 0o600)
            finally:
                ro_iso.chmod(0o700)
                desktop.chmod(0o700)

    def test_rufus_media_discovery_spaces_multiple_drives_unreadable_and_symlink_traps(self) -> None:
        wsc = _load_wsc()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            run_media = root / "run" / "media"
            user_dir = run_media / "liveuser"
            user_dir.mkdir(parents=True)

            # 1. Permission-denied / unmounted entry (0o000)
            denied_dir = user_dir / "00_unmounted_denied"
            denied_dir.mkdir()
            denied_dir.chmod(0o000)

            # 2. Read-only ISO9660 USB drive
            ro_usb = user_dir / "01_WCOS LIVE ISO"
            ro_usb.mkdir()
            ro_usb.chmod(0o555)

            # 3. Symlink trap inside media root
            trap_target = root / "outside_target"
            trap_target.mkdir()
            (user_dir / "02_symlink_trap").symlink_to(trap_target)

            # 4. Writable Rufus USB reports partition with spaces in label
            rw_usb = user_dir / "03_WCOS USB REPORTS"
            rw_usb.mkdir(mode=0o700)

            desktop = root / "Desktop"
            desktop.mkdir(mode=0o700)
            tmp_dir = root / "tmp"
            tmp_dir.mkdir(mode=0o700)
            sysfs = root / "sys"
            proc = root / "proc"
            dev = root / "dev"
            for d in (sysfs, proc, dev):
                d.mkdir()

            try:
                res = wsc.run_system_check(
                    usb_mounts=(root / "missing_default_mount",),
                    media_roots=(run_media,),
                    desktop_dir=desktop,
                    tmp_dir=tmp_dir,
                    timestamp_utc="20261225T102600Z",
                    sysfs_root=sysfs,
                    proc_root=proc,
                    dev_root=dev,
                    allow_live_dmesg=False,
                )
                self.assertEqual(res["persistence"], "usb")
                self.assertTrue(Path(res["bundle_dir"]).is_relative_to(rw_usb))
                # Ensure /run/media/<user> is scrubbed in the report/summary
                self.assertNotIn("liveuser", res["bundle_dir_scrubbed"])
                summary_text = (Path(res["bundle_dir"]) / "summary.txt").read_text(encoding="utf-8")
                self.assertNotIn("liveuser", summary_text)
            finally:
                denied_dir.chmod(0o700)
                ro_usb.chmod(0o700)

    def test_rufus_fat32_non_posix_chmod_eperm_tolerated_on_usb_only(self) -> None:
        wsc = _load_wsc()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            usb = root / "fat32_usb"
            usb.mkdir(mode=0o700)
            desktop = root / "Desktop"
            desktop.mkdir(mode=0o700)
            tmp_dir = root / "tmp"
            tmp_dir.mkdir(mode=0o700)
            sysfs = root / "sys"
            proc = root / "proc"
            dev = root / "dev"
            for d in (sysfs, proc, dev):
                d.mkdir()

            with (
                mock.patch("os.chmod", side_effect=OSError(errno.EPERM, "Operation not permitted")),
                mock.patch("os.fchmod", side_effect=OSError(errno.EOPNOTSUPP, "Not supported")),
            ):
                res = wsc.run_system_check(
                    usb_mounts=(usb,),
                    media_roots=(),
                    desktop_dir=desktop,
                    tmp_dir=tmp_dir,
                    timestamp_utc="20261225T102700Z",
                    sysfs_root=sysfs,
                    proc_root=proc,
                    dev_root=dev,
                    allow_live_dmesg=False,
                )
                self.assertEqual(res["persistence"], "usb")
                bdir = Path(res["bundle_dir"])
                self.assertTrue((bdir / "report.json").is_file())
                self.assertTrue((bdir / "summary.txt").is_file())

    def test_build_image_stages_all_live_usb_system_check_and_trust_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rootfs = Path(td) / "rootfs"
            rootfs.mkdir()
            res = subprocess.run(
                ["bash", str(BUILD_IMAGE_PATH), "--stage-system-check-only", str(rootfs)],
                cwd=REPO,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)

            expected_exec = (
                rootfs / "usr/bin/wcos-system-check",
                rootfs / "usr/bin/wcos_system_check.py",
                rootfs / "usr/libexec/wcos/compat_system_check.py",
                rootfs / "usr/libexec/wcos/security_system_check.py",
                rootfs / "usr/libexec/wcos/live_usb_trust.py",
            )
            for p in expected_exec:
                self.assertTrue(p.is_file() and not p.is_symlink(), f"missing staged executable: {p}")
                self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o755, f"expected 0755 on {p}")

            expected_desktop = (
                rootfs / "usr/share/applications/org.wcos.SystemCheck.desktop",
                rootfs / "etc/skel/Desktop/org.wcos.SystemCheck.desktop",
            )
            for p in expected_desktop:
                self.assertTrue(p.is_file() and not p.is_symlink(), f"missing staged desktop entry: {p}")
                self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o644, f"expected 0644 on {p}")

            # Read-only parity check against installer/make_live_iso.sh manifest entries
            iso_src = MAKE_LIVE_ISO_PATH.read_text(encoding="utf-8")
            for token in (
                "/usr/bin/wcos-system-check",
                "/usr/bin/wcos_system_check.py",
                "/usr/share/applications/org.wcos.SystemCheck.desktop",
                "/etc/skel/Desktop/org.wcos.SystemCheck.desktop",
            ):
                self.assertIn(token, iso_src, f"missing {token} in installer/make_live_iso.sh")


if __name__ == "__main__":
    unittest.main()
