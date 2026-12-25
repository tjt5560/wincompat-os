#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract for kernel/boot build and smoke test scripts.

Covers fail-closed path/symlink/ancestor/traversal/FIFO/virtual-FS guards,
strict option/numeric/version validation, bounded reads, safe 0700/0600 temp
paths, and EXIT INT TERM cleanup traps across:
  - kernel/boot/boot-test.sh
  - kernel/boot/build-initramfs.sh
  - kernel/boot/build-kernel.sh
  - kernel/boot/build-rootfs.sh
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
BOOT_TEST = REPO / "kernel" / "boot" / "boot-test.sh"
BUILD_INITRAMFS = REPO / "kernel" / "boot" / "build-initramfs.sh"
BUILD_KERNEL = REPO / "kernel" / "boot" / "build-kernel.sh"
BUILD_ROOTFS = REPO / "kernel" / "boot" / "build-rootfs.sh"
ALL_SCRIPTS = (BOOT_TEST, BUILD_INITRAMFS, BUILD_KERNEL, BUILD_ROOTFS)


def _run(cmd: list[str], env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        cmd,
        cwd=str(REPO),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


class TestBootBuildAndTestScriptsBoundaryContract(unittest.TestCase):
    def test_bash_syntax_and_hardening_invariants(self) -> None:
        for script in ALL_SCRIPTS:
            with self.subTest(script=script.name):
                res = _run(["bash", "-n", str(script)])
                self.assertEqual(res.returncode, 0, res.stderr)
                src = script.read_text(encoding="utf-8")
                self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
                self.assertIn("_reject_unsafe_path()", src)
                self.assertIn("realpath -m", src)
                self.assertIn("EXIT INT TERM", src)

        bt_src = BOOT_TEST.read_text(encoding="utf-8")
        self.assertIn('chmod 600 "$CLEAN"', bt_src)
        self.assertIn('head -c 16777216 "$LOG"', bt_src)

        bi_src = BUILD_INITRAMFS.read_text(encoding="utf-8")
        self.assertIn('mktemp -d "$WORK/initramfs-root.XXXXXX"', bi_src)
        self.assertIn('chmod 700 "$STAGE"', bi_src)
        self.assertIn('head -c 4194304 "$WORK/binfmt_misc.ko"', bi_src)

        bk_src = BUILD_KERNEL.read_text(encoding="utf-8")
        self.assertIn('head -c 256 "$WORK/VERSION"', bk_src)

    def test_boot_test_rejects_bad_args_env_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            fifo_k = root / "k.fifo"
            os.mkfifo(fifo_k)
            k = root / "bzImage"
            k.write_bytes(b"k")
            sym_k = root / "sym-k"
            sym_k.symlink_to(k)

            cases: list[tuple[list[str], dict[str, str]]] = [
                ([str(k), "extra"], {}),
                ([str(k)], {"QEMU_SMP": "0"}),
                ([str(k)], {"QEMU_SMP": "256"}),
                ([str(sym_k)], {}),
                ([str(fifo_k)], {}),
                ([str(sym_dir / "bzImage")], {}),
                (["/dev/null"], {}),
                (["/proc/version"], {}),
                ([str(root / ".." / "escape")], {}),
            ]
            for args, env_extra in cases:
                with self.subTest(args=args, env=env_extra):
                    res = _run(["bash", str(BOOT_TEST), *args], env_extra=env_extra)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

    def test_build_initramfs_rejects_unexpected_args(self) -> None:
        res = _run(["bash", str(BUILD_INITRAMFS), "--unexpected"])
        self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

    def test_build_kernel_rejects_bad_flags_version_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            fifo_cfg = root / "frag.fifo"
            os.mkfifo(fifo_cfg)
            reg_cfg = root / "frag.config"
            reg_cfg.write_text("# empty\n", encoding="utf-8")
            sym_cfg = root / "sym.config"
            sym_cfg.symlink_to(reg_cfg)

            cases: list[list[str]] = [
                ["--unknown-flag"],
                ["--config-fragment"],
                ["--modules-out"],
                ["--config-fragment", str(fifo_cfg), "--dry-run"],
                ["--config-fragment", str(sym_cfg), "--dry-run"],
                ["--config-fragment", str(sym_dir / "frag.config"), "--dry-run"],
                ["--config-fragment", "/proc/cpuinfo", "--dry-run"],
                ["--config-fragment", str(root / ".." / "escape.config"), "--dry-run"],
                ["--modules-out", str(sym_dir), "--dry-run"],
                ["--modules-out", "/sys/kernel", "--dry-run"],
                ["--modules-out", str(fifo_cfg), "--dry-run"],
                ["--dry-run", "../7.3.9"],
                ["--dry-run", "7.3.9;id"],
            ]
            for args in cases:
                with self.subTest(args=args):
                    res = _run(["bash", str(BUILD_KERNEL), *args])
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

            ok_res = _run(["bash", str(BUILD_KERNEL), "--dry-run", "7.3.9"])
            self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
            self.assertIn("DRY-RUN: version=7.3.9", ok_res.stdout)

    def test_build_rootfs_rejects_bad_args_and_env(self) -> None:
        cases: list[tuple[list[str], dict[str, str]]] = [
            (["unexpected-arg"], {}),
            ([], {"WCOS_SKIP_WINE_TEMPLATE": "2"}),
            ([], {"ROOTFS_HEADROOM_MB": "0"}),
            ([], {"ROOTFS_HEADROOM_MB": "999999"}),
            ([], {"ROOTFS_HEADROOM_MB": "abc"}),
        ]
        for args, env_extra in cases:
            with self.subTest(args=args, env=env_extra):
                res = _run(["bash", str(BUILD_ROOTFS), *args], env_extra=env_extra)
                self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")


if __name__ == "__main__":
    unittest.main()
