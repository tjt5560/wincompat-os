#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
  - kernel/boot/build-initramfs.sh
  - kernel/boot/build-rootfs.sh
  - kernel/boot/install-guest.sh

Runs strictly offline under HOME=/nonexistent with zero QEMU, zero root/sudo,
zero network calls, and zero host/repo mutation (isolated temp dirs only).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
BUILD_INITRAMFS = REPO_ROOT / "kernel" / "boot" / "build-initramfs.sh"
BUILD_ROOTFS = REPO_ROOT / "kernel" / "boot" / "build-rootfs.sh"
INSTALL_GUEST = REPO_ROOT / "kernel" / "boot" / "install-guest.sh"
JSON_RS_SEC = REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs"
JSON_RS_SHELL = REPO_ROOT / "shell" / "native" / "src" / "json.rs"


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
    }
    if extra:
        env.update(extra)
    return env


def _run_bash(
    script: Path,
    args: list[str],
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [shutil.which("bash") or "/usr/bin/bash", str(script), *args],
        capture_output=True,
        text=True,
        env=_clean_env(extra_env),
        timeout=15,
        check=False,
    )


class TestBuildInitramfsBuildRootfsAndInstallGuestFailClosedNegativeContract(unittest.TestCase):
    def test_bash_syntax_spdx_strict_shell_safety_and_zero_network_tools(self) -> None:
        self.assertEqual(
            JSON_RS_SEC.read_bytes(),
            JSON_RS_SHELL.read_bytes(),
            "security/rust-verifier/src/json.rs and shell/native/src/json.rs must stay byte-identical",
        )
        for script in (BUILD_INITRAMFS, BUILD_ROOTFS, INSTALL_GUEST):
            with self.subTest(script=script.name):
                self.assertTrue(script.is_file(), f"missing {script}")
                syn = subprocess.run(
                    [shutil.which("bash") or "/usr/bin/bash", "-n", str(script)],
                    capture_output=True,
                    text=True,
                    env=_clean_env(),
                    timeout=10,
                    check=False,
                )
                self.assertEqual(syn.returncode, 0, f"bash -n failed for {script.name}: {syn.stderr}")
                src = script.read_text(encoding="utf-8")
                self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
                self.assertIn("set -euo pipefail", src)
                self.assertIn("IFS=$'\\n\\t'", src)
                self.assertIn("umask 077", src)
                for forbidden in ("curl ", "wget ", "nc ", "ncat ", "ssh ", "scp ", "qemu-system"):
                    self.assertNotIn(forbidden, src, f"{script.name} must not contain {forbidden!r}")
                if script in (BUILD_INITRAMFS, INSTALL_GUEST):
                    self.assertNotIn("http://", src)
                    self.assertNotIn("https://", src)

    def test_build_initramfs_fail_closed_negative_and_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-binitrd-neg-") as td_s:
            td = Path(td_s)
            boot_dir = td / "kernel" / "boot"
            boot_dir.mkdir(parents=True)
            script = boot_dir / "build-initramfs.sh"
            shutil.copy2(BUILD_INITRAMFS, script)

            # Unexpected positional arg -> exit 2.
            self.assertEqual(_run_bash(script, ["extra"]).returncode, 2)

            # Regular file at work/ -> exit 2, sentinel untouched.
            work = boot_dir / "work"
            work.write_text("KEEP\n", encoding="utf-8")
            self.assertEqual(_run_bash(script, []).returncode, 2)
            self.assertEqual(work.read_text(encoding="utf-8"), "KEEP\n")
            work.unlink()

            # Symlinked work/ -> exit 2, sentinel untouched.
            sentinel_dir = td / "sentinel_dir"
            sentinel_dir.mkdir()
            sentinel_f = sentinel_dir / "keep.txt"
            sentinel_f.write_text("KEEP\n", encoding="utf-8")
            work.symlink_to(sentinel_dir)
            self.assertEqual(_run_bash(script, []).returncode, 2)
            self.assertEqual(sentinel_f.read_text(encoding="utf-8"), "KEEP\n")
            work.unlink()

            # Read-only work/ -> exit 2.
            work.mkdir()
            os.chmod(work, 0o555)
            try:
                self.assertEqual(_run_bash(script, []).returncode, 2)
            finally:
                os.chmod(work, 0o700)

            # Symlinked or directory output initramfs.cpio.gz -> exit 2.
            out_img = work / "initramfs.cpio.gz"
            out_img.symlink_to(sentinel_f)
            self.assertEqual(_run_bash(script, []).returncode, 2)
            self.assertEqual(sentinel_f.read_text(encoding="utf-8"), "KEEP\n")
            out_img.unlink()

            out_img.mkdir()
            self.assertEqual(_run_bash(script, []).returncode, 2)
            out_img.rmdir()

            # Missing, symlinked, or unreadable init script -> exit 2.
            self.assertEqual(_run_bash(script, []).returncode, 2)
            init_p = boot_dir / "init"
            init_p.symlink_to(sentinel_f)
            self.assertEqual(_run_bash(script, []).returncode, 2)
            init_p.unlink()

            init_p.write_text("#!/bin/sh\n", encoding="utf-8")
            os.chmod(init_p, 0o000)
            try:
                self.assertEqual(_run_bash(script, []).returncode, 2)
            finally:
                os.chmod(init_p, 0o600)

    def test_build_rootfs_fail_closed_negative_and_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-brootfs-neg-") as td_s:
            td = Path(td_s)
            boot_dir = td / "kernel" / "boot"
            boot_dir.mkdir(parents=True)
            script = boot_dir / "build-rootfs.sh"
            shutil.copy2(BUILD_ROOTFS, script)

            # Unexpected positional arg -> exit 2.
            self.assertEqual(_run_bash(script, ["extra"]).returncode, 2)

            # Bad WCOS_SKIP_WINE_TEMPLATE -> exit 2.
            for bad_skip in ("2", "-1", "true", "yes"):
                with self.subTest(skip=bad_skip):
                    self.assertEqual(_run_bash(script, [], {"WCOS_SKIP_WINE_TEMPLATE": bad_skip}).returncode, 2)

            # Bad ROOTFS_HEADROOM_MB -> exit 2 and scrubs user path.
            for bad_hr in ("0", "-1", "65537", "abc", "1024;id"):
                with self.subTest(headroom=bad_hr):
                    self.assertEqual(_run_bash(script, [], {"ROOTFS_HEADROOM_MB": bad_hr}).returncode, 2)
            res_pii = _run_bash(script, [], {"ROOTFS_HEADROOM_MB": "/home/" + "alice/bad"})
            self.assertEqual(res_pii.returncode, 2)
            self.assertNotIn("alice", res_pii.stderr)
            self.assertIn("/<user-dir>", res_pii.stderr)

            # Regular file, symlink, or read-only work/ -> exit 2, sentinel untouched.
            work = boot_dir / "work"
            work.write_text("KEEP\n", encoding="utf-8")
            self.assertEqual(_run_bash(script, []).returncode, 2)
            self.assertEqual(work.read_text(encoding="utf-8"), "KEEP\n")
            work.unlink()

            sentinel_dir = td / "sentinel_dir"
            sentinel_dir.mkdir()
            sentinel_f = sentinel_dir / "keep.txt"
            sentinel_f.write_text("KEEP\n", encoding="utf-8")
            work.symlink_to(sentinel_dir)
            self.assertEqual(_run_bash(script, []).returncode, 2)
            self.assertEqual(sentinel_f.read_text(encoding="utf-8"), "KEEP\n")
            work.unlink()

            work.mkdir()
            os.chmod(work, 0o555)
            try:
                self.assertEqual(_run_bash(script, []).returncode, 2)
            finally:
                os.chmod(work, 0o700)

            # Non-directory DIR (rootfs-wine is a file or symlink) -> exit 2.
            rdir = work / "rootfs-wine"
            rdir.write_text("KEEP\n", encoding="utf-8")
            self.assertEqual(_run_bash(script, []).returncode, 2)
            self.assertEqual(rdir.read_text(encoding="utf-8"), "KEEP\n")
            rdir.unlink()

            rdir.symlink_to(sentinel_dir)
            self.assertEqual(_run_bash(script, []).returncode, 2)
            rdir.unlink()

            # Non-regular IMG (rootfs-wine.ext4 is symlink, dir, or FIFO) -> exit 2.
            img = work / "rootfs-wine.ext4"
            img.symlink_to(sentinel_f)
            self.assertEqual(_run_bash(script, []).returncode, 2)
            img.unlink()

            img.mkdir()
            self.assertEqual(_run_bash(script, []).returncode, 2)
            img.rmdir()

            os.mkfifo(img)
            self.assertEqual(_run_bash(script, []).returncode, 2)
            img.unlink()

    def test_install_guest_fail_closed_negative_and_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-iguest-neg-") as td_s:
            td = Path(td_s)
            boot_dir = td / "kernel" / "boot"
            boot_dir.mkdir(parents=True)
            script = boot_dir / "install-guest.sh"
            shutil.copy2(INSTALL_GUEST, script)
            work = td / "work"
            work.mkdir()
            rootfs = td / "rootfs"
            rootfs.mkdir()
            (rootfs / "etc").mkdir()

            # Wrong arity -> exit 2.
            self.assertEqual(_run_bash(script, [], {"WORK": str(work)}).returncode, 2)
            self.assertEqual(_run_bash(script, [str(rootfs), "extra"], {"WORK": str(work)}).returncode, 2)

            # Unsafe ROOTFS_DIR paths -> exit 2.
            sentinel_f = td / "keep.txt"
            sentinel_f.write_text("KEEP\n", encoding="utf-8")
            sym_rootfs = td / "sym_rootfs"
            sym_rootfs.symlink_to(rootfs)
            fifo_p = td / "pipe.fifo"
            os.mkfifo(fifo_p)
            ro_rootfs = td / "ro_rootfs"
            ro_rootfs.mkdir()
            (ro_rootfs / "etc").mkdir()
            os.chmod(ro_rootfs, 0o555)
            self.addCleanup(lambda d=ro_rootfs: os.chmod(d, 0o700) if d.exists() else None)
            no_etc_rootfs = td / "no_etc_rootfs"
            no_etc_rootfs.mkdir()

            for name, dp in (
                ("empty", ""),
                ("whitespace", "   "),
                ("ctrl", str(td / "bad\nrootfs")),
                ("traversal", str(td / ".." / "escape_rootfs")),
                ("root-slash", "/"),
                ("root-double-slash", "//"),
                ("root-dot", "/."),
                ("proc", "/proc"),
                ("dev", "/dev"),
                ("sys", "/sys"),
                ("missing", str(td / "missing_rootfs")),
                ("file", str(sentinel_f)),
                ("symlink", str(sym_rootfs)),
                ("fifo", str(fifo_p)),
                ("readonly", str(ro_rootfs)),
                ("no-etc", str(no_etc_rootfs)),
            ):
                with self.subTest(rootfs_case=name):
                    res = _run_bash(script, [dp], {"WORK": str(work)})
                    self.assertEqual(res.returncode, 2, f"rootfs/{name}: err={res.stderr!r}")

            # Symlinked or read-only ROOTFS_DIR/etc -> exit 2.
            bad_etc_rootfs = td / "bad_etc_rootfs"
            bad_etc_rootfs.mkdir()
            (bad_etc_rootfs / "etc").symlink_to(rootfs / "etc")
            self.assertEqual(_run_bash(script, [str(bad_etc_rootfs)], {"WORK": str(work)}).returncode, 2)

            ro_etc_rootfs = td / "ro_etc_rootfs"
            ro_etc_rootfs.mkdir()
            (ro_etc_rootfs / "etc").mkdir()
            os.chmod(ro_etc_rootfs / "etc", 0o555)
            try:
                self.assertEqual(_run_bash(script, [str(ro_etc_rootfs)], {"WORK": str(work)}).returncode, 2)
            finally:
                os.chmod(ro_etc_rootfs / "etc", 0o700)

            # Unsafe WORK env var -> exit 2 (including explicit empty string and regular file).
            for name, wp in (
                ("empty", ""),
                ("whitespace", "   "),
                ("ctrl", str(td / "bad\nwork")),
                ("traversal", str(td / ".." / "escape_work")),
                ("proc", "/proc/work"),
                ("dev", "/dev/null"),
                ("sys", "/sys/kernel"),
                ("symlink", str(sym_rootfs)),
                ("file", str(sentinel_f)),
                ("fifo", str(fifo_p)),
            ):
                with self.subTest(work_case=name):
                    res = _run_bash(script, [str(rootfs)], {"WORK": wp})
                    self.assertEqual(res.returncode, 2, f"work/{name}: err={res.stderr!r}")
            self.assertEqual(sentinel_f.read_text(encoding="utf-8"), "KEEP\n")

            # Missing guest source script in isolated mirror -> exit 1 (before any sudo call).
            res_missing_src = _run_bash(script, [str(rootfs)], {"WORK": str(work)})
            self.assertEqual(res_missing_src.returncode, 1)

            # PII scrubbing on stderr.
            res_pii = _run_bash(script, ["/home/" + "alice/missing_rootfs"], {"WORK": str(work)})
            self.assertEqual(res_pii.returncode, 2)
            self.assertNotIn("alice", res_pii.stderr)
            self.assertIn("/<user-dir>", res_pii.stderr)


if __name__ == "__main__":
    unittest.main()
