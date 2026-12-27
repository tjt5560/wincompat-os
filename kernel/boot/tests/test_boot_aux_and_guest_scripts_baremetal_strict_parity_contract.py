#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Bare-metal Live USB / clean git-archive / offline fail-closed strict-parity
contract for the remaining kernel/boot host scripts (build-initramfs.sh,
build-wine-prefix-template.sh, ensure-pkgs.sh, fetch-distro-kernel.sh,
wine-boot-test.sh) and guest scripts (wcos-diag.sh, wcos-wine-tests.sh)
(host-only, zero network, zero QEMU)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
BOOT = REPO / "kernel" / "boot"
GUEST = BOOT / "guest"

HOST_AUX_SCRIPTS = (
    "build-initramfs.sh",
    "build-wine-prefix-template.sh",
    "ensure-pkgs.sh",
    "fetch-distro-kernel.sh",
    "wine-boot-test.sh",
)
GUEST_SCRIPTS = (
    "wcos-diag.sh",
    "wcos-wine-tests.sh",
)


def _run(
    shell: str,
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
        [shell, str(script), *args],
        text=True,
        capture_output=True,
        env=env,
        cwd=str(cwd) if cwd is not None else None,
        timeout=30,
        check=False,
    )


class TestBootAuxAndGuestStaticParity(unittest.TestCase):
    def test_spdx_executable_syntax_and_unified_helpers(self) -> None:
        all_targets = [
            ("bash", BOOT / name) for name in HOST_AUX_SCRIPTS
        ] + [("sh", GUEST / name) for name in GUEST_SCRIPTS]
        for shell, p in all_targets:
            with self.subTest(script=p.name):
                self.assertTrue(p.is_file(), f"missing {p}")
                self.assertTrue(bool(p.stat().st_mode & 0o111), f"{p.name} not +x")
                text = p.read_text(encoding="utf-8")
                m = re.search(r"SPDX-License-Identifier:\s*(\S+)", text[:400])
                self.assertIsNotNone(m)
                assert m is not None
                self.assertEqual(m.group(1), "MPL-2.0")
                self.assertIn("umask 077", text[:1000])
                self.assertIn('home|Users|run[/\\\\]media|media|mnt', text)
                self.assertIn("[A-Za-z]:[/\\\\]+Users", text)
                self.assertIn("/<user-dir>", text)
                self.assertIn("ST_RDONLY", text)
                self.assertIn("_reject_readonly_dir()", text)
                self.assertIn("_reject_unreadable_file()", text)
                self.assertIn("_reject_unsafe_path()", text)
                if shell == "bash":
                    self.assertIn("set -euo pipefail", text[:1000])
                    self.assertIn('local p_norm="${p//\\\\//}"', text)
                else:
                    self.assertIn("_rp_norm=", text)
                res = subprocess.run(
                    [shell, "-n", str(p)],
                    text=True,
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr)


class TestBuildInitramfsFailClosedParity(unittest.TestCase):
    def test_readonly_work_unreadable_symlink_and_fifo_init(self) -> None:
        script = BOOT / "build-initramfs.sh"
        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td)

            # Deepest-ancestor 0o555 read-only WORK (work does not exist yet)
            ro_dir = tpath / "ro_boot"
            ro_dir.mkdir()
            copied = ro_dir / "build-initramfs.sh"
            shutil.copy2(script, copied)
            ro_dir.chmod(0o555)
            try:
                res = _run("bash", copied, [])
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("read-only", res.stderr.lower())
                self.assertEqual([p.name for p in ro_dir.iterdir()], ["build-initramfs.sh"])
            finally:
                ro_dir.chmod(0o755)

            # 0o000 unreadable init
            wdir = tpath / "unr_boot"
            wdir.mkdir()
            c2 = wdir / "build-initramfs.sh"
            shutil.copy2(script, c2)
            init_f = wdir / "init"
            init_f.write_text("#!/bin/sh\n", encoding="utf-8")
            init_f.chmod(0o000)
            try:
                res = _run("bash", c2, [])
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("unreadable", res.stderr.lower())
            finally:
                init_f.chmod(0o644)

            # Symlink init
            init_f.unlink()
            real_init = tpath / "real_init"
            real_init.write_text("#!/bin/sh\n", encoding="utf-8")
            init_f.symlink_to(real_init)
            res = _run("bash", c2, [])
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("symlink", res.stderr.lower())

            # FIFO init
            init_f.unlink()
            os.mkfifo(init_f)
            res = _run("bash", c2, [])
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("special file", res.stderr.lower())


class TestBuildWineTemplateAndEnsurePkgsFailClosedParity(unittest.TestCase):
    def test_build_wine_template_traversal_readonly_symlink_fifo_and_pii(
        self,
    ) -> None:
        script = BOOT / "build-wine-prefix-template.sh"
        res = _run("bash", script, [r"C:\Users\alice\..\rootfs"])
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIn("..", res.stderr)
        self.assertNotIn("alice", res.stderr)
        self.assertIn("/<user-dir>", res.stderr)

        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td)
            rootfs = tpath / "rootfs"
            (rootfs / "etc").mkdir(parents=True)
            (rootfs / "usr").mkdir(parents=True)

            # Read-only 0o555 ROOTFS_DIR/usr
            (rootfs / "usr").chmod(0o555)
            try:
                res = _run("bash", script, [str(rootfs)])
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("read-only", res.stderr.lower())
            finally:
                (rootfs / "usr").chmod(0o755)

            # Symlink & FIFO
            sym = tpath / "sym_rootfs"
            sym.symlink_to(rootfs)
            res = _run("bash", script, [str(sym)])
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("symlink", res.stderr.lower())

            fifo = tpath / "fifo_rootfs"
            os.mkfifo(fifo)
            res = _run("bash", script, [str(fifo)])
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("special file", res.stderr.lower())

    def test_ensure_pkgs_traversal_readonly_bad_pkg_and_pii(self) -> None:
        script = BOOT / "ensure-pkgs.sh"
        res = _run("bash", script, [r"D:\Users\bob\..\rootfs", "coreutils"])
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIn("..", res.stderr)
        self.assertNotIn("bob", res.stderr)
        self.assertIn("/<user-dir>", res.stderr)

        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td)
            rootfs = tpath / "rootfs"
            rootfs.mkdir()

            res = _run("bash", script, [str(rootfs), "/mnt/carol/badpkg"])
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertNotIn("carol", res.stderr)
            self.assertIn("/<user-dir>", res.stderr)

            rootfs.chmod(0o555)
            try:
                res = _run("bash", script, [str(rootfs), "coreutils"])
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("read-only", res.stderr.lower())
                self.assertEqual(list(rootfs.iterdir()), [])
            finally:
                rootfs.chmod(0o755)


class TestFetchDistroAndWineBootTestFailClosedParity(unittest.TestCase):
    def test_fetch_distro_traversal_readonly_nested_and_pii(self) -> None:
        script = BOOT / "fetch-distro-kernel.sh"
        res = _run(
            "bash",
            script,
            [],
            env_extra={"OUT_DIR": r"C:\Users\dave\..\out"},
        )
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIn("..", res.stderr)
        self.assertNotIn("dave", res.stderr)
        self.assertIn("/<user-dir>", res.stderr)

        res = _run(
            "bash",
            script,
            [],
            env_extra={"WORK": r"/run/media/eve\..\work"},
        )
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIn("..", res.stderr)
        self.assertNotIn("eve", res.stderr)
        self.assertIn("/<user-dir>", res.stderr)

        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td)
            ro_parent = tpath / "ro_parent"
            ro_parent.mkdir()
            nested_out = ro_parent / "sub" / "out"
            ro_parent.chmod(0o555)
            try:
                res = _run(
                    "bash",
                    script,
                    [],
                    env_extra={"OUT_DIR": str(nested_out)},
                )
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("read-only", res.stderr.lower())
                self.assertEqual(list(ro_parent.iterdir()), [])
            finally:
                ro_parent.chmod(0o755)

            # FIFO vmlinuz-distro target
            out_d = tpath / "out"
            out_d.mkdir()
            os.mkfifo(out_d / "vmlinuz-distro")
            res = _run("bash", script, [], env_extra={"OUT_DIR": str(out_d)})
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("special file", res.stderr.lower())

    def test_wine_boot_test_traversal_unreadable_readonly_and_pii(self) -> None:
        script = BOOT / "wine-boot-test.sh"
        res = _run("bash", script, [r"C:\Users\frank\..\bzImage"])
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIn("..", res.stderr)
        self.assertNotIn("frank", res.stderr)
        self.assertIn("/<user-dir>", res.stderr)

        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td)
            kfile = tpath / "bzImage"
            kfile.write_bytes(b"fake")
            img = tpath / "rootfs.ext4"
            img.write_bytes(b"fake")

            # Backslash traversal on WINE_IMG + /mnt PII scrub
            res = _run(
                "bash",
                script,
                [str(kfile)],
                env_extra={"WINE_IMG": r"/mnt/grace\..\rootfs.ext4"},
            )
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("..", res.stderr)
            self.assertNotIn("grace", res.stderr)
            self.assertIn("/<user-dir>", res.stderr)

            # 0o000 unreadable kernel and WINE_IMG
            kfile.chmod(0o000)
            try:
                res = _run(
                    "bash",
                    script,
                    [str(kfile)],
                    env_extra={"WINE_IMG": str(img)},
                )
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("unreadable", res.stderr.lower())
            finally:
                kfile.chmod(0o644)

            img.chmod(0o000)
            try:
                res = _run(
                    "bash",
                    script,
                    [str(kfile)],
                    env_extra={"WINE_IMG": str(img)},
                )
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("unreadable", res.stderr.lower())
            finally:
                img.chmod(0o644)

            # Deepest-ancestor 0o555 read-only WORK (nested non-existent child)
            ro_parent = tpath / "ro_work"
            ro_parent.mkdir()
            nested_work = ro_parent / "sub" / "work"
            ro_parent.chmod(0o555)
            try:
                res = _run(
                    "bash",
                    script,
                    [str(kfile)],
                    env_extra={"WINE_IMG": str(img), "WORK": str(nested_work)},
                )
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("read-only", res.stderr.lower())
                self.assertEqual(list(ro_parent.iterdir()), [])
            finally:
                ro_parent.chmod(0o755)


class TestGuestScriptsAndNonGitArchiveParity(unittest.TestCase):
    def test_guest_scripts_in_non_git_export(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            export = Path(td) / "wcos-export"
            gdir = export / "kernel" / "boot" / "guest"
            gdir.mkdir(parents=True)
            for name in GUEST_SCRIPTS:
                shutil.copy2(GUEST / name, gdir / name)
            self.assertFalse((export / ".git").exists())

            diag = gdir / "wcos-diag.sh"
            res = _run("sh", diag, ["unexpected-arg"], cwd=export)
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("usage:", res.stderr)

            wt = gdir / "wcos-wine-tests.sh"
            # Windows backslash traversal + PII scrub -> /<user-dir>
            res = _run(
                "sh",
                wt,
                [],
                env_extra={"HOME": r"C:\Users\heidi\..\home"},
                cwd=export,
            )
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("..", res.stderr)
            self.assertNotIn("heidi", res.stderr)
            self.assertIn("/<user-dir>", res.stderr)

            # POSIX /mnt traversal + PII scrub -> /<user-dir>
            res = _run(
                "sh",
                wt,
                [],
                env_extra={"HOME": r"/mnt/ivan\..\home"},
                cwd=export,
            )
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("..", res.stderr)
            self.assertNotIn("ivan", res.stderr)
            self.assertIn("/<user-dir>", res.stderr)

            # Deepest-ancestor 0o555 read-only HOME (nested non-existent child)
            ro_parent = Path(td) / "ro_home_parent"
            ro_parent.mkdir()
            nested_home = ro_parent / "sub" / "home"
            ro_parent.chmod(0o555)
            try:
                res = _run(
                    "sh",
                    wt,
                    [],
                    env_extra={
                        "HOME": str(nested_home),
                        "WINEPREFIX": str(nested_home / ".wine"),
                    },
                    cwd=export,
                )
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("read-only", res.stderr.lower())
                self.assertEqual(list(ro_parent.iterdir()), [])
            finally:
                ro_parent.chmod(0o755)

            # 0o000 unreadable WCOS_WINE_TEMPLATE
            rw_home = Path(td) / "rw_home"
            rw_home.mkdir()
            unr_tpl = Path(td) / "tpl_000"
            unr_tpl.write_text("x", encoding="utf-8")
            unr_tpl.chmod(0o000)
            try:
                res = _run(
                    "sh",
                    wt,
                    [],
                    env_extra={
                        "HOME": str(rw_home),
                        "WINEPREFIX": str(rw_home / ".wine"),
                        "WCOS_WINE_TEMPLATE": str(unr_tpl),
                    },
                    cwd=export,
                )
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("unreadable", res.stderr.lower())
            finally:
                unr_tpl.chmod(0o644)

            # FIFO HOME refused
            fifo_h = Path(td) / "fifo_home"
            os.mkfifo(fifo_h)
            res = _run(
                "sh",
                wt,
                [],
                env_extra={"HOME": str(fifo_h)},
                cwd=export,
            )
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("special file", res.stderr.lower())


if __name__ == "__main__":
    unittest.main()
