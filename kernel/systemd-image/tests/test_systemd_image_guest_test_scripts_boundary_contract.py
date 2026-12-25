#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract for systemd-image guest test shell harnesses.

Covers fail-closed path/symlink/ancestor/traversal/FIFO/virtual-FS guards,
strict numeric/flag validation, bounded reads, safe 0700/0600 temp files/dirs,
and EXIT INT TERM cleanup traps across:
  - kernel/systemd-image/hwcheck-test.sh
  - kernel/systemd-image/late-efi-test.sh
  - kernel/systemd-image/power-loss-test.sh
  - kernel/systemd-image/pstore-test.sh
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
HWCHECK = REPO / "kernel" / "systemd-image" / "hwcheck-test.sh"
LATE_EFI = REPO / "kernel" / "systemd-image" / "late-efi-test.sh"
POWER_LOSS = REPO / "kernel" / "systemd-image" / "power-loss-test.sh"
PSTORE = REPO / "kernel" / "systemd-image" / "pstore-test.sh"
ALL_SCRIPTS = (HWCHECK, LATE_EFI, POWER_LOSS, PSTORE)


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


class TestSystemdImageGuestTestScriptsBoundaryContract(unittest.TestCase):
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

        self.assertIn('chmod 700 "$TMP"', HWCHECK.read_text(encoding="utf-8"))
        self.assertIn('chmod 600 "$clean"', HWCHECK.read_text(encoding="utf-8"))
        self.assertIn('head -c "$MAX_LOG_BYTES"', HWCHECK.read_text(encoding="utf-8"))

        self.assertIn('chmod 700 "$T"', LATE_EFI.read_text(encoding="utf-8"))
        self.assertIn('head -c 16777216 "$LOG"', LATE_EFI.read_text(encoding="utf-8"))

        self.assertIn('chmod 700 "$TMP"', POWER_LOSS.read_text(encoding="utf-8"))
        self.assertIn("MAX_LOG_BYTES=16777216", POWER_LOSS.read_text(encoding="utf-8"))

        self.assertIn('chmod 600 "$FLAG" "$CLEAN"', PSTORE.read_text(encoding="utf-8"))
        self.assertIn('head -c 16777216 "$LOG"', PSTORE.read_text(encoding="utf-8"))

    def test_hwcheck_test_rejects_bad_args_env_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            fifo_file = root / "serial.fifo"
            os.mkfifo(fifo_file)
            reg_log = root / "serial.log"
            reg_log.write_text("dummy\n", encoding="utf-8")
            sym_log = root / "sym.log"
            sym_log.symlink_to(reg_log)

            cases: list[tuple[list[str], dict[str, str]]] = [
                (["--image"], {}),
                (["--check-logs"], {}),
                (["--accel", "bogus"], {}),
                (["--mem", "0"], {}),
                (["--smp", "0"], {}),
                (["--smp", "256"], {}),
                (["--timeout", "abc"], {}),
                (["--check-logs", str(fifo_file)], {}),
                (["--check-logs", str(sym_log)], {}),
                (["--check-logs", str(sym_dir / "serial.log")], {}),
                (["--check-logs", "/proc/cpuinfo"], {}),
                (["--check-logs", str(root / ".." / "escape.log")], {}),
                (["--log-dir", str(sym_dir)], {}),
                (["--image", str(fifo_file)], {}),
                (["--image", "/dev/null"], {}),
                ([], {"HWCHECK_FAIL_DIR": "/sys/kernel"}),
            ]
            for args, env_extra in cases:
                with self.subTest(args=args, env=env_extra):
                    res = _run(["bash", str(HWCHECK), *args], env_extra=env_extra)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

    def test_late_efi_test_rejects_bad_args_env_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            fifo_img = root / "efi.fifo"
            os.mkfifo(fifo_img)
            img = root / "disk.img"
            img.write_bytes(b"img")
            sym_img = root / "sym.img"
            sym_img.symlink_to(img)

            cases: list[tuple[list[str], dict[str, str]]] = [
                ([str(img), "extra"], {}),
                ([str(sym_img)], {}),
                ([str(fifo_img)], {}),
                ([str(sym_dir / "disk.img")], {}),
                (["/dev/null"], {}),
                ([str(root / ".." / "escape.img")], {}),
                ([str(img)], {"MODES": "late bogus"}),
                ([str(img)], {"QEMU_TIMEOUT": "0"}),
            ]
            for args, env_extra in cases:
                with self.subTest(args=args, env=env_extra):
                    res = _run(["bash", str(LATE_EFI), *args], env_extra=env_extra)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

    def test_power_loss_test_rejects_bad_args_env_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            fifo_log = root / "boot.fifo"
            os.mkfifo(fifo_log)
            b1 = root / "b1.log"
            b1.write_text("ok\n", encoding="utf-8")
            sym_b1 = root / "sym-b1.log"
            sym_b1.symlink_to(b1)

            cases: list[tuple[list[str], dict[str, str]]] = [
                (["--image"], {}),
                (["--check-logs", str(b1)], {}),
                (["--accel", "xen"], {}),
                (["--mem", "-1"], {}),
                (["--smp", "999"], {}),
                (["--timeout", "0"], {}),
                (["--check-logs", str(fifo_log), str(b1)], {}),
                (["--check-logs", str(b1), str(sym_b1)], {}),
                (["--check-logs", str(sym_dir / "b1.log"), str(b1)], {}),
                (["--check-logs", "/proc/version", str(b1)], {}),
                (["--check-logs", str(root / ".." / "x.log"), str(b1)], {}),
                (["--image", str(fifo_log)], {}),
                (["--image", "/dev/null"], {}),
                (["--log-dir", "/sys/fs"], {}),
                ([], {"OVMF_CODE": str(root / ".." / "ovmf.fd")}),
            ]
            for args, env_extra in cases:
                with self.subTest(args=args, env=env_extra):
                    res = _run(["bash", str(POWER_LOSS), *args], env_extra=env_extra)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

    def test_pstore_test_rejects_bad_args_env_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            fifo_log = root / "pstore.fifo"
            os.mkfifo(fifo_log)

            cases: list[tuple[list[str], dict[str, str]]] = [
                (["unexpected-arg"], {}),
                ([], {"QEMU_LOG": str(fifo_log)}),
                ([], {"QEMU_LOG": str(sym_dir / "pstore.log")}),
                ([], {"QEMU_LOG": "/proc/self/fd/1"}),
                ([], {"QEMU_LOG": str(root / ".." / "pstore.log")}),
            ]
            for args, env_extra in cases:
                with self.subTest(args=args, env=env_extra):
                    res = _run(["bash", str(PSTORE), *args], env_extra=env_extra)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")


if __name__ == "__main__":
    unittest.main()
