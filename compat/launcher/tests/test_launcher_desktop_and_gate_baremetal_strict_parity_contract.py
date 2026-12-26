#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / clean-archive / fail-closed parity contract
for compat/launcher/{wcos-gate,wcos-run,wcos-run-helper,wcos-scan-step},
compat/apps/desktop/{guest_npp.py,npp_desktop_test.py}, and
compat/apps/gate_installer/{guest_installer_gate.py,installer_gate_test.py}.
"""

from __future__ import annotations

import errno
import importlib.machinery
import importlib.util
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[3]


def _load_module_from_path(name: str, path: pathlib.Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _win_user_sample(double_bs: bool = False) -> str:
    bs = chr(92) * (2 if double_bs else 1)
    return f"C:{bs}Users{bs}sampleuser{bs}AppData{bs}app.exe"


def _scrub_samples() -> list[str]:
    return [
        "/home/sampleuser/wcos/app.exe",
        "/Users/sampleuser/Desktop/app.exe",
        "/run/media/sampleuser/WCOSUSB/app.exe",
        "/media/sampleuser/USB/app.exe",
        "/mnt/usbdrive/app.exe",
        _win_user_sample(double_bs=False),
        _win_user_sample(double_bs=True),
    ]


class LauncherDesktopAndGateBaremetalParityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="wcos-compat-parity-")
        self.tmp = pathlib.Path(self._td.name)
        self.clean_env = dict(os.environ)
        self.clean_env["HOME"] = "/nonexistent"

    def tearDown(self) -> None:
        # Restore permissions on any 0o555/0o000 fixtures before cleanup.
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

    def test_wcos_gate_fail_closed_traversal_virtual_fs_and_unreadable_fifo(self) -> None:
        gate = REPO / "compat/launcher/wcos-gate"
        fifo = self.tmp / "gate.fifo"
        os.mkfifo(fifo, 0o600)
        unreadable_fifo = self.tmp / "unreadable.fifo"
        os.mkfifo(unreadable_fifo, 0o000)
        link_fifo = self.tmp / "link.fifo"
        link_fifo.symlink_to(fifo)
        reg = self.tmp / "regular.txt"
        reg.write_text("x", encoding="utf-8")

        bs = chr(92)
        bad_fifos = [
            f"{self.tmp}/a{bs}..{bs}b",
            f"{self.tmp}/../gate.fifo",
            "//dev/null",
            "///proc/self/fd/0",
            "///sys/kernel/notes",
            str(link_fifo),
            str(reg),
            str(unreadable_fifo),
        ]
        for target in bad_fifos:
            cp = subprocess.run(
                ["sh", str(gate), target, "/bin/true"],
                env=self.clean_env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(cp.returncode, 126, f"wcos-gate must exit 126 for {target!r}")

    def test_wcos_run_and_scan_step_traversal_virtual_fs_and_scrub(self) -> None:
        wcos_run = _load_module_from_path("wcos_run_mod", REPO / "compat/launcher/wcos-run")
        wcos_scan_step = _load_module_from_path("wcos_scan_step_mod", REPO / "compat/launcher/wcos-scan-step")

        for mod in (wcos_run, wcos_scan_step):
            for sample in _scrub_samples():
                scrubbed = mod._scrub_user_path(f"err: {sample}")
                self.assertIn("/<user-dir>", scrubbed)
                self.assertNotIn("sampleuser", scrubbed)
                self.assertNotIn("usbdrive", scrubbed)
            self.assertTrue(mod._is_virtual_fs("//dev/null"))
            self.assertTrue(mod._is_virtual_fs("///proc/self/cgroup"))
            self.assertTrue(mod._is_virtual_fs("///sys/kernel"))

        bs = chr(92)
        cp_run = subprocess.run(
            [sys.executable, str(REPO / "compat/launcher/wcos-run"), f"/tmp/a{bs}..{bs}b.exe"],
            env=self.clean_env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(cp_run.returncode, 2)
        self.assertIn("parent traversal", cp_run.stderr)

        cp_step = subprocess.run(
            [
                sys.executable,
                str(REPO / "compat/launcher/wcos-scan-step"),
                f"/tmp/a{bs}..{bs}b.exe",
                "wcos-app-test.scope",
                "/bin/true",
            ],
            env=self.clean_env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(cp_step.returncode, 2)

    def test_wcos_run_helper_clean_archive_config_guards_and_fat32_chmod(self) -> None:
        helper_src = REPO / "compat/launcher/wcos-run-helper"
        helper_mod = _load_module_from_path("wcos_run_helper_mod", helper_src)

        for sample in _scrub_samples():
            scrubbed = helper_mod._scrub_user_path(f"path: {sample}")
            self.assertIn("/<user-dir>", scrubbed)
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("usbdrive", scrubbed)

        with mock.patch("os.chmod", side_effect=OSError(errno.EOPNOTSUPP, "fat32")):
            helper_mod._chmod_best_effort(str(self.tmp), 0o700)

        # Backslash-normalized traversal and 0o000 unreadable config must fail closed
        # with scrubbed stderr (no raw /home/... leak).
        bs = chr(92)
        bad_conf_trav = f"/home/sampleuser/a{bs}..{bs}launcher.conf"
        cp_trav = subprocess.run(
            [
                sys.executable,
                str(helper_src),
                "--plan",
                "--config",
                bad_conf_trav,
                "--exec",
                "/bin/true",
            ],
            env=self.clean_env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(cp_trav.returncode, 2)
        self.assertNotIn("sampleuser", cp_trav.stderr)
        self.assertIn("/<user-dir>", cp_trav.stderr)

        unreadable_conf = self.tmp / "unreadable.conf"
        unreadable_conf.write_text('run_as = "wcos-app"\n', encoding="utf-8")
        os.chmod(unreadable_conf, 0o000)
        cp_unr = subprocess.run(
            [
                sys.executable,
                str(helper_src),
                "--plan",
                "--config",
                str(unreadable_conf),
                "--exec",
                "/bin/true",
            ],
            env=self.clean_env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(cp_unr.returncode, 2)

        cp_vfs = subprocess.run(
            [
                sys.executable,
                str(helper_src),
                "--plan",
                "--config",
                "///dev/null",
                "--exec",
                "/bin/true",
            ],
            env=self.clean_env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(cp_vfs.returncode, 2)

    def test_desktop_and_gate_installer_clean_archive_ro_usb_and_mit_spdx(self) -> None:
        # Copy the 4 modules into a clean non-.git tree and verify fail-closed parity.
        archive_root = self.tmp / "clean-archive"
        for rel in (
            "compat/apps/desktop/guest_npp.py",
            "compat/apps/desktop/npp_desktop_test.py",
            "compat/apps/gate_installer/guest_installer_gate.py",
            "compat/apps/gate_installer/installer_gate_test.py",
        ):
            src = REPO / rel
            dst = archive_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            head = "\n".join(dst.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MIT", head, f"MIT SPDX must be preserved on {rel}")

        for dep in ("testing/smoke/desktop_screenshot.py", "testing/smoke/desktop/guest_desktop.py"):
            src = REPO / dep
            dst = archive_root / dep
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)

        self.assertFalse((archive_root / ".git").exists())

        guest_npp = _load_module_from_path(
            "guest_npp_clean", archive_root / "compat/apps/desktop/guest_npp.py"
        )
        npp_test = _load_module_from_path(
            "npp_desktop_test_clean", archive_root / "compat/apps/desktop/npp_desktop_test.py"
        )
        guest_gate = _load_module_from_path(
            "guest_installer_gate_clean", archive_root / "compat/apps/gate_installer/guest_installer_gate.py"
        )

        bs = chr(92)
        for mod in (guest_npp, npp_test, guest_gate):
            for sample in _scrub_samples():
                scrubbed = mod._scrub_user_paths(f"err: {sample}")
                self.assertIn("/<user-dir>", scrubbed)
                self.assertNotIn("sampleuser", scrubbed)
                self.assertNotIn("usbdrive", scrubbed)

            with self.assertRaises(ValueError):
                mod._assert_safe_path(f"/tmp/a{bs}..{bs}b")
            with self.assertRaises(ValueError):
                mod._assert_safe_path("///dev/null")
            with self.assertRaises(ValueError):
                mod._assert_safe_path("//proc/cpuinfo")

        # 0o000 unreadable file refusal
        unreadable = self.tmp / "unreadable.bin"
        unreadable.write_bytes(b"secret")
        os.chmod(unreadable, 0o000)
        with self.assertRaises(PermissionError):
            guest_npp._read_regular_bytes(unreadable, "test")
        with self.assertRaises(PermissionError):
            npp_test._read_regular_bytes(unreadable, "test")
        with self.assertRaises(PermissionError):
            guest_gate.sha256_file(unreadable)

        # 0o555 read-only Live USB parent: zero subdir and zero .tmp residue
        ro_parent = self.tmp / "ro-usb"
        ro_parent.mkdir(mode=0o700)
        os.chmod(ro_parent, 0o555)
        nested_target = ro_parent / "sub" / "out.json"
        with self.assertRaises(PermissionError):
            npp_test._atomic_write_bytes(nested_target, b"{}\n")
        with self.assertRaises(PermissionError):
            guest_gate._atomic_write_text(nested_target, "{}\n")
        self.assertEqual(list(ro_parent.iterdir()), [], "ro-usb parent must have zero residue")

        # FAT32-tolerant _safe_chmod
        with mock.patch("os.chmod", side_effect=OSError(errno.EOPNOTSUPP, "fat32")):
            npp_test._safe_chmod(self.tmp, 0o755)
            guest_gate._safe_chmod(self.tmp, 0o755)

        # Verify installer_gate_test CLI in clean archive with HOME=/nonexistent
        cp_igt = subprocess.run(
            [
                sys.executable,
                str(archive_root / "compat/apps/gate_installer/installer_gate_test.py"),
                "--image",
                str(unreadable),
                "--out-dir",
                str(ro_parent / "sub"),
                "--allow-non-data-image",
            ],
            env=self.clean_env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(cp_igt.returncode, 2)
        self.assertEqual(list(ro_parent.iterdir()), [], "installer_gate_test must leave zero residue in ro-usb")


if __name__ == "__main__":
    unittest.main()
