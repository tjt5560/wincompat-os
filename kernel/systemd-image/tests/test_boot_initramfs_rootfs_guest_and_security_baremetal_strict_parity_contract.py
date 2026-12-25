#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Bare-metal / read-only / fail-closed strict-parity contract tests for:
  - kernel/boot/build-initramfs.sh
  - kernel/boot/build-rootfs.sh
  - kernel/boot/install-guest.sh
  - kernel/boot/install-security.sh

Host-only, zero network, zero QEMU, zero sudo.
"""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
BOOT_DIR = REPO_ROOT / "kernel" / "boot"
BUILD_INITRAMFS = BOOT_DIR / "build-initramfs.sh"
BUILD_ROOTFS = BOOT_DIR / "build-rootfs.sh"
INSTALL_GUEST = BOOT_DIR / "install-guest.sh"
INSTALL_SECURITY = BOOT_DIR / "install-security.sh"

ALL_SCRIPTS = (BUILD_INITRAMFS, BUILD_ROOTFS, INSTALL_GUEST, INSTALL_SECURITY)


def _run(
    script: pathlib.Path,
    *args: str,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    merged = dict(os.environ)
    if env:
        merged.update(env)
    return subprocess.run(
        ["bash", str(script), *args],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
        env=merged,
    )


class TestBootScriptsBaremetalStrictParity(unittest.TestCase):
    def test_syntax_spdx_and_hardening_tokens(self) -> None:
        for script in ALL_SCRIPTS:
            with self.subTest(script=script.name):
                res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, timeout=10, check=False)
                self.assertEqual(res.returncode, 0, res.stderr)
                text = script.read_text(encoding="utf-8")
                for tok in (
                    "SPDX-License-Identifier: MPL-2.0",
                    "set -euo pipefail",
                    "IFS=$'\\n\\t'",
                    "umask 077",
                    "_scrub_path()",
                    "_reject_readonly_dir()",
                    "_reject_unreadable_file()",
                    "ST_RDONLY",
                    "refusing special file",
                ):
                    self.assertIn(tok, text, f"{script.name} missing {tok}")

    def test_build_initramfs_readonly_symlink_fifo_dir_and_unreadable_init_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            boot = root / "kernel" / "boot"
            work = boot / "work"
            work.mkdir(parents=True)
            script = boot / "build-initramfs.sh"
            shutil.copy2(BUILD_INITRAMFS, script)
            os.chmod(script, 0o755)
            init_f = boot / "init"
            init_f.write_text("#!/bin/sh\n", encoding="utf-8")
            os.chmod(init_f, 0o755)

            # 1) Read-only 0o555 work dir -> exit 2, zero partial stage/tmp files
            os.chmod(work, 0o555)
            try:
                r = _run(script)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("read-only", r.stderr)
                self.assertEqual(list(work.iterdir()), [])
            finally:
                os.chmod(work, 0o755)

            # 2) Symlink at work/initramfs.cpio.gz -> exit 2
            out_img = work / "initramfs.cpio.gz"
            out_img.symlink_to(init_f)
            r = _run(script)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("symlink", r.stderr)
            out_img.unlink()

            # 3) FIFO at work/initramfs.cpio.gz -> exit 2 without hanging
            os.mkfifo(out_img)
            r = _run(script)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("special file", r.stderr)
            out_img.unlink()

            # 4) Directory at work/initramfs.cpio.gz -> exit 2
            out_img.mkdir()
            r = _run(script)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("directory", r.stderr)
            out_img.rmdir()

            # 5) Unreadable 0o000 init script -> exit 2
            os.chmod(init_f, 0o000)
            try:
                r = _run(script)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("unreadable", r.stderr)
            finally:
                os.chmod(init_f, 0o755)

    def test_build_rootfs_readonly_env_pii_and_target_refusals(self) -> None:
        r = _run(BUILD_ROOTFS, env={"ROOTFS_HEADROOM_MB": "/home/alice/bad"})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)

        r = _run(BUILD_ROOTFS, env={"WCOS_SKIP_WINE_TEMPLATE": "2"})
        self.assertEqual(r.returncode, 2, r.stderr)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            boot = root / "kernel" / "boot"
            work = boot / "work"
            work.mkdir(parents=True)
            script = boot / "build-rootfs.sh"
            shutil.copy2(BUILD_ROOTFS, script)
            os.chmod(script, 0o755)

            # 1) Read-only 0o555 work dir -> exit 2, zero partial files
            os.chmod(work, 0o555)
            try:
                r = _run(script)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("read-only", r.stderr)
                self.assertEqual(list(work.iterdir()), [])
            finally:
                os.chmod(work, 0o755)

            # 2) Symlinked IMG target -> exit 2
            img = work / "rootfs-wine.ext4"
            img.symlink_to(script)
            r = _run(script)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("symlink", r.stderr)
            img.unlink()

            # 3) FIFO at IMG target -> exit 2
            os.mkfifo(img)
            r = _run(script)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("special file", r.stderr)
            img.unlink()

            # 4) Non-directory regular file at DIR target -> exit 2
            bad_dir = work / "rootfs-wine"
            bad_dir.write_text("not-a-dir", encoding="utf-8")
            r = _run(script)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("non-directory", r.stderr)

    def test_install_guest_readonly_symlink_etc_and_pii_scrub(self) -> None:
        r = _run(INSTALL_GUEST, "/home/alice/../rootfs")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # 1) Read-only 0o555 ROOTFS_DIR -> exit 2, zero partial files
            ro_rootfs = root / "ro_rootfs"
            (ro_rootfs / "etc").mkdir(parents=True)
            os.chmod(ro_rootfs, 0o555)
            try:
                r = _run(INSTALL_GUEST, str(ro_rootfs))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("read-only", r.stderr)
                self.assertEqual([p.name for p in ro_rootfs.iterdir()], ["etc"])
            finally:
                os.chmod(ro_rootfs, 0o755)

            # 2) Symlinked etc inside ROOTFS_DIR -> exit 2
            sym_rootfs = root / "sym_rootfs"
            sym_rootfs.mkdir()
            (sym_rootfs / "etc").symlink_to(root)
            r = _run(INSTALL_GUEST, str(sym_rootfs))
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("not a rootfs tree", r.stderr)

            # 3) Read-only 0o555 etc inside writable ROOTFS_DIR -> exit 2
            ro_etc_rootfs = root / "ro_etc_rootfs"
            (ro_etc_rootfs / "etc").mkdir(parents=True)
            os.chmod(ro_etc_rootfs / "etc", 0o555)
            try:
                r = _run(INSTALL_GUEST, str(ro_etc_rootfs))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("read-only", r.stderr)
            finally:
                os.chmod(ro_etc_rootfs / "etc", 0o755)

            # 4) FIFO WORK env -> exit 2
            fifo = root / "work.fifo"
            os.mkfifo(fifo)
            ok_rootfs = root / "ok_rootfs"
            (ok_rootfs / "etc").mkdir(parents=True)
            r = _run(INSTALL_GUEST, str(ok_rootfs), env={"WORK": str(fifo)})
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("special file", r.stderr)

    def test_install_security_readonly_pii_and_mods_array_splitting(self) -> None:
        text = INSTALL_SECURITY.read_text(encoding="utf-8")
        m = re.search(r'^MODS="([^"]+)"', text, re.M)
        self.assertIsNotNone(m, "MODS= line must remain parseable by test_broker_install.py")
        assert m is not None
        mods = m.group(1).split()
        self.assertGreaterEqual(len(mods), 10)
        self.assertIn("IFS=' ' read -r -a MODS_ARR", text)

        r = _run(INSTALL_SECURITY, "/home/alice/../rootfs")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # 1) Read-only 0o555 ROOTFS_DIR -> exit 2, zero partial files
            ro_rootfs = root / "ro_rootfs"
            ro_rootfs.mkdir()
            os.chmod(ro_rootfs, 0o555)
            try:
                r = _run(INSTALL_SECURITY, str(ro_rootfs))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("read-only", r.stderr)
                self.assertEqual(list(ro_rootfs.iterdir()), [])
            finally:
                os.chmod(ro_rootfs, 0o755)

            # 2) Stage isolated copy with missing security/scanner-proto to verify individual MODS splitting under IFS=$'\n\t'
            boot = root / "kernel" / "boot"
            boot.mkdir(parents=True)
            staged = boot / "install-security.sh"
            shutil.copy2(INSTALL_SECURITY, staged)
            os.chmod(staged, 0o755)
            target = root / "target_rootfs"
            target.mkdir()
            r = _run(staged, str(target))
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn("missing security/scanner-proto/wcos_dbus.py", r.stderr)
            self.assertIn("missing security/scanner-proto/amsi_stub.py", r.stderr)
            self.assertEqual(list(target.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
