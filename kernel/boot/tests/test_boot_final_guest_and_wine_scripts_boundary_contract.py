#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract for the final 4 kernel/boot scripts.

Covers fail-closed path/symlink/ancestor/traversal/FIFO/virtual-FS guards,
strict option/arg/package/env validation (exit 2), bounded reads, 0700/0600
temp paths, and EXIT INT TERM cleanup traps across:
  - kernel/boot/ensure-pkgs.sh
  - kernel/boot/wine-boot-test.sh
  - kernel/boot/guest/wcos-diag.sh
  - kernel/boot/guest/wcos-wine-tests.sh
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
ENSURE_PKGS = REPO / "kernel" / "boot" / "ensure-pkgs.sh"
WINE_BOOT = REPO / "kernel" / "boot" / "wine-boot-test.sh"
WCOS_DIAG = REPO / "kernel" / "boot" / "guest" / "wcos-diag.sh"
WCOS_WINE = REPO / "kernel" / "boot" / "guest" / "wcos-wine-tests.sh"
ALL_SCRIPTS = (ENSURE_PKGS, WINE_BOOT, WCOS_DIAG, WCOS_WINE)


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


class TestBootFinalGuestAndWineScriptsBoundaryContract(unittest.TestCase):
    def test_syntax_and_hardening_invariants(self) -> None:
        for script in ALL_SCRIPTS:
            with self.subTest(script=script.name):
                res = _run(["bash", "-n", str(script)])
                self.assertEqual(res.returncode, 0, res.stderr)
                src = script.read_text(encoding="utf-8")
                self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
                self.assertIn("_reject_unsafe_path()", src)
                self.assertIn("realpath -m", src)
                self.assertIn("EXIT INT TERM", src)

        for posix_script in (WCOS_DIAG, WCOS_WINE):
            with self.subTest(posix_script=posix_script.name):
                res = _run(["sh", "-n", str(posix_script)])
                self.assertEqual(res.returncode, 0, res.stderr)

        wb_src = WINE_BOOT.read_text(encoding="utf-8")
        self.assertIn('chmod 600 "$CLEAN"', wb_src)
        self.assertIn('head -c 16777216 "$LOG"', wb_src)

        diag_src = WCOS_DIAG.read_text(encoding="utf-8")
        self.assertIn("head -c 65536 /proc/cpuinfo", diag_src)
        self.assertIn("head -c 256 /proc/sys/vm/mmap_min_addr", diag_src)

        wt_src = WCOS_WINE.read_text(encoding="utf-8")
        self.assertIn("head -c 4096 /proc/cmdline", wt_src)
        self.assertIn('head -c 256 "$TPL/.wcos-template-version"', wt_src)
        self.assertIn('chmod 0700 "$WT_TMP"', wt_src)

    def test_ensure_pkgs_rejects_bad_args_paths_and_pkg_names(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "rootfs"
            real_dir.mkdir()
            sym_dir = root / "sym-rootfs"
            sym_dir.symlink_to(real_dir)
            fifo_p = root / "rootfs.fifo"
            os.mkfifo(fifo_p)

            cases: list[list[str]] = [
                [],
                [str(real_dir)],
                [str(real_dir), "mount", "extra"],
                ["/", "mount"],
                ["/dev", "mount"],
                ["/proc", "mount"],
                ["/sys", "mount"],
                [str(sym_dir), "mount"],
                [str(fifo_p), "mount"],
                [str(root / ".." / "escape"), "mount"],
                [str(real_dir), ""],
                [str(real_dir), "--bad-flag"],
                [str(real_dir), "mount;id"],
                [str(real_dir), "mount,../evil"],
            ]
            for args in cases:
                with self.subTest(args=args):
                    res = _run(["bash", str(ENSURE_PKGS), *args])
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

    def test_wine_boot_test_rejects_bad_args_paths_and_env(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            k = root / "bzImage"
            k.write_bytes(b"k")
            sym_k = root / "sym-k"
            sym_k.symlink_to(k)
            fifo_p = root / "k.fifo"
            os.mkfifo(fifo_p)

            cases: list[tuple[list[str], dict[str, str]]] = [
                ([str(k), "extra"], {}),
                ([str(sym_k)], {}),
                ([str(fifo_p)], {}),
                (["/dev/null"], {}),
                (["/proc/version"], {}),
                ([str(root / ".." / "escape")], {}),
                ([str(k)], {"WINE_IMG": str(sym_k)}),
                ([str(k)], {"WINE_IMG": str(fifo_p)}),
                ([str(k)], {"WINE_IMG": "/sys/kernel"}),
                ([str(k)], {"QEMU_TIMEOUT": "0"}),
                ([str(k)], {"QEMU_TIMEOUT": "999999"}),
                ([str(k)], {"QEMU_SMP": "0"}),
                ([str(k)], {"QEMU_SMP": "256"}),
                ([str(k)], {"QEMU_MEM": "0G"}),
                ([str(k)], {"QEMU_ACCEL": "hvf"}),
            ]
            for args, env_extra in cases:
                with self.subTest(args=args, env=env_extra):
                    res = _run(["bash", str(WINE_BOOT), *args], env_extra=env_extra)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

    def test_wcos_diag_rejects_unexpected_args(self) -> None:
        res = _run(["sh", str(WCOS_DIAG), "--unexpected"])
        self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

    def test_wcos_wine_tests_rejects_bad_args_and_env(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "tpl"
            real_dir.mkdir()
            sym_dir = root / "sym-tpl"
            sym_dir.symlink_to(real_dir)
            fifo_p = root / "tpl.fifo"
            os.mkfifo(fifo_p)

            cases: list[tuple[list[str], dict[str, str]]] = [
                (["unexpected"], {}),
                ([], {"WCOS_NO_WINE_TEMPLATE": "2"}),
                ([], {"HOME": "/proc/self"}),
                ([], {"HOME": str(root / ".." / "home")}),
                ([], {"WINEPREFIX": "/dev/shm/wine"}),
                ([], {"WINEPREFIX": str(sym_dir)}),
                ([], {"WCOS_WINE_TEMPLATE": str(sym_dir)}),
                ([], {"WCOS_WINE_TEMPLATE": str(fifo_p)}),
                ([], {"WCOS_WINE_TEMPLATE": "/sys/fs"}),
                ([], {"WCOS_WINE_TEMPLATE": str(root / ".." / "tpl")}),
            ]
            for args, env_extra in cases:
                with self.subTest(args=args, env=env_extra):
                    res = _run(["sh", str(WCOS_WINE), *args], env_extra=env_extra)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")


if __name__ == "__main__":
    unittest.main()
