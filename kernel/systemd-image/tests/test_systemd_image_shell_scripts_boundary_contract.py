#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract for systemd-image shell harnesses and builder.

Covers fail-closed path/symlink/ancestor/traversal/FIFO/virtual-FS guards,
strict numeric/flag validation, bounded reads, safe 0700/0600 temp files/dirs,
and EXIT INT TERM cleanup traps across:
  - kernel/systemd-image/run-uefi-qemu.sh
  - kernel/systemd-image/build-image.sh
  - kernel/systemd-image/systemd-boot-test.sh
  - kernel/systemd-image/ab-rollback-test.sh
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
RUN_UEFI = REPO / "kernel" / "systemd-image" / "run-uefi-qemu.sh"
BUILD_IMG = REPO / "kernel" / "systemd-image" / "build-image.sh"
BOOT_TEST = REPO / "kernel" / "systemd-image" / "systemd-boot-test.sh"
AB_TEST = REPO / "kernel" / "systemd-image" / "ab-rollback-test.sh"
ALL_SCRIPTS = (RUN_UEFI, BUILD_IMG, BOOT_TEST, AB_TEST)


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


class TestSystemdImageShellScriptsBoundaryContract(unittest.TestCase):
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

        run_src = RUN_UEFI.read_text(encoding="utf-8")
        self.assertIn('mktemp -d "$WORK/run-', run_src)
        self.assertIn('chmod 700 "$RUN"', run_src)

        build_src = BUILD_IMG.read_text(encoding="utf-8")
        self.assertIn("head -c 256", build_src)
        self.assertIn('stat -c %s "$abi_f"', build_src)

        for harness in (BOOT_TEST, AB_TEST):
            hsrc = harness.read_text(encoding="utf-8")
            self.assertIn('chmod 600 "$CLEAN"', hsrc)

    def test_run_uefi_qemu_rejects_bad_args_env_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            fifo_img = root / "img.fifo"
            os.mkfifo(fifo_img)
            img = root / "dummy.img"
            img.write_bytes(b"img")
            sym_img = root / "sym.img"
            sym_img.symlink_to(img)

            cases: list[tuple[list[str], dict[str, str]]] = [
                ([str(img), "extra"], {}),
                ([str(img)], {"QEMU_ACCEL": "hvf"}),
                ([str(img)], {"QEMU_SMP": "0"}),
                ([str(img)], {"QEMU_SMP": "999"}),
                ([str(img)], {"QEMU_TIMEOUT": "abc"}),
                ([str(img)], {"QEMU_MEM": "0G"}),
                ([str(img)], {"QEMU_STALL_SECS": "-1"}),
                ([str(img)], {"QEMU_STALL_MAX": "0"}),
                ([str(img)], {"QEMU_REBOOT": "2"}),
                (["--extra-units", str(sym_dir), str(img)], {}),
                (["--extra-units", "/proc", str(img)], {}),
                ([str(sym_img)], {}),
                ([str(fifo_img)], {}),
                (["/dev/null"], {}),
                ([str(root / ".." / "escape.img")], {}),
                ([str(img)], {"QEMU_LOG": str(sym_dir / "serial.log")}),
                ([str(img)], {"QEMU_LOG": str(fifo_img)}),
            ]
            for args, env_extra in cases:
                with self.subTest(args=args, env=env_extra):
                    res = _run(["bash", str(RUN_UEFI), *args], env_extra=env_extra)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

    def test_build_image_rejects_bad_flags_env_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            fifo_raw = root / "gpu.raw"
            os.mkfifo(fifo_raw)

            cases: list[tuple[list[str], dict[str, str]]] = [
                (["--unknown-flag"], {}),
                (["--gpu-sysext-abi-sha256", "not-64-hex"], {}),
                (["--with-gpu-sysext", str(fifo_raw), "--dry-run"], {}),
                (["--with-gpu-sysext", "/proc/cpuinfo", "--dry-run"], {}),
                (["--stage-hw-report-only", str(sym_dir)], {}),
                (["--stage-hw-report-only", str(sym_dir / "sub")], {}),
                (["--stage-hw-report-only", str(root / ".." / "escape")], {}),
                (["--stage-system-check-only", "/sys/kernel"], {}),
                (["--dry-run"], {"ESP_MB": "0"}),
                (["--dry-run"], {"ROOT_MB": "abc"}),
                (["--dry-run"], {"DATA_MB": "-5"}),
                (["--dry-run"], {"IMG_OUT": str(sym_dir / "out.img")}),
            ]
            for args, env_extra in cases:
                with self.subTest(args=args, env=env_extra):
                    res = _run(["bash", str(BUILD_IMG), *args], env_extra=env_extra)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

    def test_systemd_boot_test_rejects_bad_args_env_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            fifo_log = root / "boot.fifo"
            os.mkfifo(fifo_log)

            cases: list[tuple[list[str], dict[str, str]]] = [
                (["--bogus"], {}),
                (["--extra-units", str(real_dir), "extra"], {}),
                (["--extra-units", str(sym_dir)], {}),
                (["--extra-units", "/dev"], {}),
                ([], {"QEMU_SMP": "0"}),
                ([], {"QEMU_SMP": "256"}),
                ([], {"QEMU_LOG": str(sym_dir / "boot.log")}),
                ([], {"QEMU_LOG": str(fifo_log)}),
                ([], {"QEMU_LOG": "/proc/self/fd/1"}),
            ]
            for args, env_extra in cases:
                with self.subTest(args=args, env=env_extra):
                    res = _run(["bash", str(BOOT_TEST), *args], env_extra=env_extra)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

    def test_ab_rollback_test_rejects_bad_args_env_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            fifo_img = root / "ab.fifo"
            os.mkfifo(fifo_img)

            cases: list[tuple[list[str], dict[str, str]]] = [
                (["unexpected-arg"], {}),
                ([], {"MODE": "invalid"}),
                ([], {"AB_REBUILD": "2"}),
                ([], {"QEMU_TIMEOUT": "0"}),
                ([], {"QEMU_STALL_SECS": "-3"}),
                ([], {"ABTEST_IMG": str(fifo_img)}),
                ([], {"ABTEST_IMG": str(sym_dir / "ab.img")}),
                ([], {"ABTEST_IMG": "/dev/null"}),
                ([], {"OVMF_CODE": str(root / ".." / "ovmf.fd")}),
                ([], {"KERNEL": "/proc/version"}),
            ]
            for args, env_extra in cases:
                with self.subTest(args=args, env=env_extra):
                    res = _run(["bash", str(AB_TEST), *args], env_extra=env_extra)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")


if __name__ == "__main__":
    unittest.main()
