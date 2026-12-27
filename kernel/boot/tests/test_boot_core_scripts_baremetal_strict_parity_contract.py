#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Bare-metal Live USB / offline fail-closed strict-parity contract for the 7 core
kernel/boot scripts: boot-test.sh, build-kernel.sh, build-rootfs.sh,
install-guest.sh, install-security.sh, run-qemu.sh, and verify-config.sh
(host-only, zero network, zero QEMU)."""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
BOOT = REPO / "kernel" / "boot"

CORE_SCRIPTS = (
    "boot-test.sh",
    "build-kernel.sh",
    "build-rootfs.sh",
    "install-guest.sh",
    "install-security.sh",
    "run-qemu.sh",
    "verify-config.sh",
)
WRITER_SCRIPTS = (
    "boot-test.sh",
    "build-kernel.sh",
    "build-rootfs.sh",
    "install-guest.sh",
    "install-security.sh",
)


def _run(
    script: Path,
    args: list[str],
    *,
    env_extra: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        ["bash", str(script), *args],
        text=True,
        capture_output=True,
        env=env,
        cwd=str(cwd) if cwd is not None else None,
        timeout=30,
        check=False,
    )


def _make_fake_bin(bin_dir: Path, names: tuple[str, ...]) -> None:
    bin_dir.mkdir(parents=True, exist_ok=True)
    for name in names:
        p = bin_dir / name
        p.write_text("#!/usr/bin/env bash\ncat >/dev/null 2>&1 || true\nexit 0\n", encoding="utf-8")
        p.chmod(0o755)


class TestBootCoreStaticParity(unittest.TestCase):
    def test_spdx_executable_strict_mode_and_unified_helpers(self) -> None:
        for name in CORE_SCRIPTS:
            p = BOOT / name
            with self.subTest(script=name):
                self.assertTrue(p.is_file(), f"missing {name}")
                st = p.stat()
                self.assertTrue(
                    bool(st.st_mode & 0o111), f"{name} must be executable"
                )
                text = p.read_text(encoding="utf-8")
                m = re.search(r"SPDX-License-Identifier:\s*(\S+)", text[:400])
                self.assertIsNotNone(m)
                assert m is not None
                self.assertEqual(m.group(1), "MPL-2.0")
                self.assertIn("set -euo pipefail", text[:2500])
                self.assertIn("IFS=$'\\n\\t'", text[:2500])
                self.assertIn("umask 077", text[:2500])
                self.assertIn('local p_norm="${p//\\\\//}"', text)
                self.assertIn('home|Users|run[/\\\\]media|media|mnt', text)
                self.assertIn("[A-Za-z]:[/\\\\]+Users", text)
                self.assertIn("8#444", text)
                if name in WRITER_SCRIPTS:
                    self.assertIn("_reject_readonly_dir()", text)
                    self.assertIn("8#222", text)
                    self.assertIn("ST_RDONLY", text)
                    self.assertNotIn('[ "$next_p" = "$probe" ] && break', text)
                res = subprocess.run(
                    ["bash", "-n", str(p)],
                    text=True,
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr)


class TestBootTestFailClosedParity(unittest.TestCase):
    def test_backslash_traversal_unreadable_symlink_fifo_readonly_and_pii(
        self,
    ) -> None:
        script = BOOT / "boot-test.sh"
        # Backslash traversal + Windows PII scrub
        res = _run(script, [r"C:\Users\alice\..\bzImage"])
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIn("..", res.stderr)
        self.assertNotIn("alice", res.stderr)
        self.assertIn("/<user-dir>", res.stderr)

        # POSIX /mnt PII scrub on QEMU_SMP
        res = _run(
            script,
            [],
            env_extra={"QEMU_SMP": "/mnt/bob_usb/bad"},
        )
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertNotIn("bob_usb", res.stderr)
        self.assertIn("/<user-dir>", res.stderr)

        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td)
            # 0o000 unreadable kernel
            unr = tpath / "bzImage-000"
            unr.write_bytes(b"fake")
            unr.chmod(0o000)
            try:
                res = _run(script, [str(unr)])
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("unreadable", res.stderr.lower())
            finally:
                unr.chmod(0o644)

            # Symlink & FIFO
            real_k = tpath / "real_k"
            real_k.write_bytes(b"fake")
            sym_k = tpath / "sym_k"
            sym_k.symlink_to(real_k)
            res = _run(script, [str(sym_k)])
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("symlink", res.stderr.lower())

            fifo_k = tpath / "fifo_k"
            os.mkfifo(fifo_k)
            res = _run(script, [str(fifo_k)])
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("special file", res.stderr.lower())

            # Deepest-ancestor 0o555 read-only WORK (work does not exist yet)
            ro_host = tpath / "ro_boot"
            ro_host.mkdir()
            copied = ro_host / "boot-test.sh"
            shutil.copy2(script, copied)
            ro_host.chmod(0o555)
            try:
                res = _run(copied, [])
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("read-only", res.stderr.lower())
                self.assertEqual([p.name for p in ro_host.iterdir()], ["boot-test.sh"])
            finally:
                ro_host.chmod(0o755)


class TestBuildKernelFailClosedParity(unittest.TestCase):
    def test_traversal_unreadable_symlink_fifo_readonly_and_pii(self) -> None:
        script = BOOT / "build-kernel.sh"
        # Backslash traversal on --config-fragment + Windows PII scrub
        res = _run(script, ["--dry-run", "--config-fragment", r"C:\Users\carol\..\frag.config"])
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIn("..", res.stderr)
        self.assertNotIn("carol", res.stderr)
        self.assertIn("/<user-dir>", res.stderr)

        # Backslash traversal on --modules-out + /run/media PII scrub
        res = _run(script, ["--dry-run", "--modules-out", r"/run/media/dave/..\mods"])
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIn("..", res.stderr)
        self.assertNotIn("dave", res.stderr)
        self.assertIn("/<user-dir>", res.stderr)

        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td)
            # 0o000 unreadable fragment
            unr = tpath / "frag.config"
            unr.write_text("CONFIG_FOO=y\n", encoding="utf-8")
            unr.chmod(0o000)
            try:
                res = _run(script, ["--dry-run", "--config-fragment", str(unr)])
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("unreadable", res.stderr.lower())
            finally:
                unr.chmod(0o644)

            # Symlink & FIFO fragment
            real_f = tpath / "real.config"
            real_f.write_text("CONFIG_FOO=y\n", encoding="utf-8")
            sym_f = tpath / "sym.config"
            sym_f.symlink_to(real_f)
            res = _run(script, ["--dry-run", "--config-fragment", str(sym_f)])
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("symlink", res.stderr.lower())

            fifo_f = tpath / "fifo.config"
            os.mkfifo(fifo_f)
            res = _run(script, ["--dry-run", "--config-fragment", str(fifo_f)])
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("special file", res.stderr.lower())

            # Deepest-ancestor 0o555 read-only --modules-out (non-existent nested child)
            # Fake host tools on PATH so build-kernel.sh reaches _reject_readonly_dir
            # without network or compiling.
            fake_bin = tpath / "fakebin"
            _make_fake_bin(
                fake_bin,
                (
                    "make",
                    "gcc",
                    "ld",
                    "flex",
                    "bison",
                    "bc",
                    "perl",
                    "tar",
                    "xz",
                    "curl",
                    "depmod",
                    "zstd",
                ),
            )
            ro_parent = tpath / "ro_mods_parent"
            ro_parent.mkdir()
            nested_out = ro_parent / "sub" / "mods"
            ro_parent.chmod(0o555)
            try:
                res = _run(
                    script,
                    ["--with-modules", "--modules-out", str(nested_out), "7.3.9"],
                    env_extra={"PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"},
                )
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("read-only", res.stderr.lower())
                self.assertEqual(list(ro_parent.iterdir()), [])
            finally:
                ro_parent.chmod(0o755)


class TestBuildRootfsFailClosedParity(unittest.TestCase):
    def test_readonly_work_and_pii_scrub(self) -> None:
        script = BOOT / "build-rootfs.sh"
        res = _run(
            script,
            [],
            env_extra={"ROOTFS_HEADROOM_MB": r"C:\Users\eve\bad"},
        )
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertNotIn("eve", res.stderr)
        self.assertIn("/<user-dir>", res.stderr)

        res = _run(
            script,
            [],
            env_extra={"ROOTFS_HEADROOM_MB": "/mnt/frank/bad"},
        )
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertNotIn("frank", res.stderr)
        self.assertIn("/<user-dir>", res.stderr)

        with tempfile.TemporaryDirectory() as td:
            ro_dir = Path(td) / "ro_boot"
            ro_dir.mkdir()
            copied = ro_dir / "build-rootfs.sh"
            shutil.copy2(script, copied)
            ro_dir.chmod(0o555)
            try:
                res = _run(copied, [])
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("read-only", res.stderr.lower())
                self.assertEqual([p.name for p in ro_dir.iterdir()], ["build-rootfs.sh"])
            finally:
                ro_dir.chmod(0o755)


class TestInstallGuestAndSecurityFailClosedParity(unittest.TestCase):
    def test_install_guest_traversal_readonly_symlink_fifo_and_pii(self) -> None:
        script = BOOT / "install-guest.sh"
        res = _run(script, [r"C:\Users\grace\..\rootfs"])
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIn("..", res.stderr)
        self.assertNotIn("grace", res.stderr)
        self.assertIn("/<user-dir>", res.stderr)

        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td)
            rootfs = tpath / "rootfs"
            (rootfs / "etc").mkdir(parents=True)

            # Backslash traversal in WORK env
            res = _run(
                script,
                [str(rootfs)],
                env_extra={"WORK": r"/mnt/heidi\..\work"},
            )
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("..", res.stderr)
            self.assertNotIn("heidi", res.stderr)
            self.assertIn("/<user-dir>", res.stderr)

            # Symlink & FIFO ROOTFS_DIR
            sym = tpath / "sym_rootfs"
            sym.symlink_to(rootfs)
            res = _run(script, [str(sym)])
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("symlink", res.stderr.lower())

            fifo = tpath / "fifo_rootfs"
            os.mkfifo(fifo)
            res = _run(script, [str(fifo)])
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("special file", res.stderr.lower())

            # Read-only 0o555 ROOTFS_DIR
            rootfs.chmod(0o555)
            try:
                res = _run(script, [str(rootfs)])
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("read-only", res.stderr.lower())
                self.assertEqual([p.name for p in rootfs.iterdir()], ["etc"])
            finally:
                rootfs.chmod(0o755)

            # Read-only 0o555 ROOTFS_DIR/etc
            (rootfs / "etc").chmod(0o555)
            try:
                res = _run(script, [str(rootfs)])
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("read-only", res.stderr.lower())
            finally:
                (rootfs / "etc").chmod(0o755)

    def test_install_security_traversal_readonly_symlink_fifo_and_pii(
        self,
    ) -> None:
        script = BOOT / "install-security.sh"
        res = _run(script, [r"D:\Users\ivan\..\rootfs"])
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIn("..", res.stderr)
        self.assertNotIn("ivan", res.stderr)
        self.assertIn("/<user-dir>", res.stderr)

        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td)
            rootfs = tpath / "rootfs"
            rootfs.mkdir()

            sym = tpath / "sym_rootfs"
            sym.symlink_to(rootfs)
            res = _run(script, [str(sym)])
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("symlink", res.stderr.lower())

            fifo = tpath / "fifo_rootfs"
            os.mkfifo(fifo)
            res = _run(script, [str(fifo)])
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("special file", res.stderr.lower())

            rootfs.chmod(0o555)
            try:
                res = _run(script, [str(rootfs)])
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("read-only", res.stderr.lower())
                self.assertEqual(list(rootfs.iterdir()), [])
            finally:
                rootfs.chmod(0o755)


class TestRunQemuAndVerifyConfigFailClosedParity(unittest.TestCase):
    def test_run_qemu_traversal_unreadable_symlink_fifo_and_pii(self) -> None:
        script = BOOT / "run-qemu.sh"
        res = _run(script, [r"C:\Users\judy\..\bzImage"])
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIn("..", res.stderr)
        self.assertNotIn("judy", res.stderr)
        self.assertIn("/<user-dir>", res.stderr)

        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td)
            kfile = tpath / "bzImage"
            kfile.write_bytes(b"fake")

            # Backslash traversal on INITRD + /mnt PII scrub
            res = _run(
                script,
                [str(kfile)],
                env_extra={"INITRD": r"/mnt/karl\..\initrd.cpio.gz"},
            )
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("..", res.stderr)
            self.assertNotIn("karl", res.stderr)
            self.assertIn("/<user-dir>", res.stderr)

            # 0o000 unreadable kernel
            kfile.chmod(0o000)
            try:
                res = _run(script, [str(kfile)])
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("unreadable", res.stderr.lower())
            finally:
                kfile.chmod(0o644)

            # 0o000 unreadable INITRD
            initrd = tpath / "initrd.cpio.gz"
            initrd.write_bytes(b"fake")
            initrd.chmod(0o000)
            try:
                res = _run(script, [str(kfile)], env_extra={"INITRD": str(initrd)})
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("unreadable", res.stderr.lower())
            finally:
                initrd.chmod(0o644)

            # Symlink & FIFO kernel
            sym_k = tpath / "sym_k"
            sym_k.symlink_to(kfile)
            res = _run(script, [str(sym_k)])
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("symlink", res.stderr.lower())

            fifo_k = tpath / "fifo_k"
            os.mkfifo(fifo_k)
            res = _run(script, [str(fifo_k)])
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("special file", res.stderr.lower())

    def test_verify_config_traversal_unreadable_symlink_fifo_and_pii(
        self,
    ) -> None:
        script = BOOT / "verify-config.sh"
        res = _run(script, [r"C:\Users\liam\..\.config"])
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIn("..", res.stderr)
        self.assertNotIn("liam", res.stderr)
        self.assertIn("/<user-dir>", res.stderr)

        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td)
            cfg = tpath / "dot.config"
            cfg.write_text("CONFIG_FOO=y\n", encoding="utf-8")
            frag = tpath / "frag.config"
            frag.write_text("CONFIG_FOO=y\n", encoding="utf-8")

            # Backslash traversal on fragment
            res = _run(script, [str(cfg), r"/media/mallory\..\frag.config"])
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("..", res.stderr)
            self.assertNotIn("mallory", res.stderr)
            self.assertIn("/<user-dir>", res.stderr)

            # 0o000 unreadable config
            cfg.chmod(0o000)
            try:
                res = _run(script, [str(cfg), str(frag)])
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("unreadable", res.stderr.lower())
            finally:
                cfg.chmod(0o644)

            # 0o000 unreadable fragment
            frag.chmod(0o000)
            try:
                res = _run(script, [str(cfg), str(frag)])
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("unreadable", res.stderr.lower())
            finally:
                frag.chmod(0o644)

            # Symlink & FIFO
            sym = tpath / "sym.config"
            sym.symlink_to(cfg)
            res = _run(script, [str(sym), str(frag)])
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("symlink", res.stderr.lower())

            fifo = tpath / "fifo.config"
            os.mkfifo(fifo)
            res = _run(script, [str(fifo), str(frag)])
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("special file", res.stderr.lower())

            # Missing CONFIG_LSM scrubs user path in stdout
            user_like = tpath / "home" / "nina"
            user_like.mkdir(parents=True)
            frag_no_lsm = user_like / "nolsm.config"
            frag_no_lsm.write_text("CONFIG_FOO=y\n", encoding="utf-8")
            res = _run(script, [str(cfg), str(frag_no_lsm)])
            self.assertNotEqual(res.returncode, 0)
            self.assertNotIn("nina", res.stdout)
            self.assertIn("/<user-dir>", res.stdout)


class TestNonGitArchiveParity(unittest.TestCase):
    def test_build_kernel_dry_run_and_verify_config_in_non_git_tree(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            export = Path(td) / "wcos-export"
            export.mkdir()
            # Copy kernel/boot and kernel/config without any .git directory
            shutil.copytree(
                REPO / "kernel" / "config",
                export / "kernel" / "config",
            )
            (export / "kernel" / "boot").mkdir(parents=True)
            for name in CORE_SCRIPTS:
                shutil.copy2(BOOT / name, export / "kernel" / "boot" / name)
            self.assertFalse((export / ".git").exists())

            # build-kernel.sh --dry-run --with-hardware-modules in non-.git tree
            res = _run(
                export / "kernel" / "boot" / "build-kernel.sh",
                ["--dry-run", "--with-hardware-modules", "7.3.9"],
                cwd=export,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("DRY-RUN: version=7.3.9", res.stdout)
            self.assertIn("DRY-RUN: with_hardware_modules=1", res.stdout)

            # verify-config.sh in non-.git tree against a synthetic matching .config
            wcos_cfg = export / "kernel" / "config" / "wcos.config"
            syn_cfg = Path(td) / "built.config"
            syn_cfg.write_text(
                wcos_cfg.read_text(encoding="utf-8")
                + "\nCONFIG_SECURITY_LANDLOCK=y\n"
                + "CONFIG_SECURITY_LOCKDOWN_LSM=y\n"
                + "CONFIG_SECURITY_YAMA=y\n"
                + "CONFIG_SECURITY_SAFESETID=y\n"
                + "CONFIG_SECURITY_LOADPIN=y\n"
                + "CONFIG_INTEGRITY=y\n"
                + "CONFIG_BPF_LSM=y\n",
                encoding="utf-8",
            )
            res = _run(
                export / "kernel" / "boot" / "verify-config.sh",
                [str(syn_cfg)],
                cwd=export,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("verify-config: 0 missing", res.stdout)
            self.assertIn("verify-config: 0 LSM problem(s)", res.stdout)


if __name__ == "__main__":
    unittest.main()
