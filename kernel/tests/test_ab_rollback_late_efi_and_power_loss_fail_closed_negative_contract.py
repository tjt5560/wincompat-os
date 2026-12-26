#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
  - kernel/systemd-image/ab-rollback-test.sh
  - kernel/systemd-image/late-efi-test.sh
  - kernel/systemd-image/power-loss-test.sh
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
AB_ROLLBACK = REPO_ROOT / "kernel" / "systemd-image" / "ab-rollback-test.sh"
LATE_EFI = REPO_ROOT / "kernel" / "systemd-image" / "late-efi-test.sh"
POWER_LOSS = REPO_ROOT / "kernel" / "systemd-image" / "power-loss-test.sh"


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
        "LANG": "C",
    }
    if extra:
        env.update(extra)
    return env


def _run_sh(
    script: Path, *args: str, env_extra: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(script), *args],
        env=_clean_env(env_extra),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


class TestAbRollbackLateEfiAndPowerLossContract(unittest.TestCase):
    def setUp(self) -> None:
        self.assertNotEqual(os.geteuid(), 0, "Contract test must run non-root")

    def test_ab_rollback_fail_closed_and_scrubbed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ab-neg-") as td:
            root = Path(td)
            plain = root / "plain.txt"
            plain.write_text("x", encoding="utf-8")
            sym = root / "sym.img"
            sym.symlink_to(plain)
            fifo = root / "img.fifo"
            os.mkfifo(fifo)
            ro_dir = root / "ro_work"
            ro_dir.mkdir()
            ro_dir.chmod(0o500)
            no_read = root / "no_read.img"
            no_read.write_bytes(b"\x00" * 64)
            no_read.chmod(0o000)
            work_ok = root / "work_ok"
            work_ok.mkdir()

            try:
                self.assertEqual(_run_sh(AB_ROLLBACK, "extra-arg").returncode, 2)
                for bad_env in (
                    {"MODE": "bogus"},
                    {"AB_REBUILD": "2"},
                    {"QEMU_TIMEOUT": "0"},
                    {"QEMU_TIMEOUT": "999999"},
                    {"QEMU_STALL_SECS": "-1"},
                    {"QEMU_STALL_SECS": "999999"},
                    {"WORK": str(work_ok), "ABTEST_IMG": str(sym)},
                    {"WORK": str(work_ok), "ABTEST_IMG": str(fifo)},
                    {"WORK": str(work_ok), "ABTEST_IMG": str(root)},
                    {"WORK": str(work_ok), "ABTEST_IMG": str(plain / "disk.img")},
                    {"WORK": str(work_ok), "ABTEST_IMG": str(no_read)},
                    {"WORK": str(work_ok), "ABTEST_IMG": "/proc/self/cmdline"},
                    {"WORK": str(work_ok), "KERNEL": str(plain / "bzImage")},
                    {"WORK": str(work_ok), "OVMF_CODE": str(plain / "code.fd")},
                    {"WORK": str(plain)},
                    {"WORK": str(ro_dir)},
                ):
                    self.assertEqual(_run_sh(AB_ROLLBACK, env_extra=bad_env).returncode, 2, bad_env)

                scrub = _run_sh(
                    AB_ROLLBACK,
                    env_extra={"WORK": str(work_ok), "ABTEST_IMG": "/home/" + "alice/../evil.img"},
                )
                self.assertEqual(scrub.returncode, 2)
                self.assertNotIn("alice", scrub.stderr)
            finally:
                ro_dir.chmod(0o700)
                no_read.chmod(0o600)

    def test_late_efi_fail_closed_and_scrubbed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-lefi-neg-") as td:
            root = Path(td)
            plain = root / "plain.txt"
            plain.write_text("x", encoding="utf-8")
            img = root / "dummy.img"
            img.write_bytes(b"\x00" * 64)
            sym = root / "sym.img"
            sym.symlink_to(img)
            fifo = root / "img.fifo"
            os.mkfifo(fifo)
            ro_dir = root / "ro_work"
            ro_dir.mkdir()
            ro_dir.chmod(0o500)
            no_read = root / "no_read.img"
            no_read.write_bytes(b"\x00" * 64)
            no_read.chmod(0o000)
            work_ok = root / "work_ok"
            work_ok.mkdir()

            try:
                self.assertEqual(_run_sh(LATE_EFI, "--help").returncode, 0)
                self.assertEqual(_run_sh(LATE_EFI, "--bogus").returncode, 2)
                self.assertEqual(_run_sh(LATE_EFI, str(img), str(plain)).returncode, 2)
                self.assertEqual(_run_sh(LATE_EFI, str(sym), env_extra={"WORK": str(work_ok)}).returncode, 2)
                self.assertEqual(_run_sh(LATE_EFI, str(fifo), env_extra={"WORK": str(work_ok)}).returncode, 2)
                self.assertEqual(_run_sh(LATE_EFI, str(root), env_extra={"WORK": str(work_ok)}).returncode, 2)
                self.assertEqual(_run_sh(LATE_EFI, str(plain / "disk.img"), env_extra={"WORK": str(work_ok)}).returncode, 2)
                self.assertEqual(_run_sh(LATE_EFI, str(no_read), env_extra={"WORK": str(work_ok)}).returncode, 2)
                self.assertEqual(_run_sh(LATE_EFI, "/proc/self/cmdline", env_extra={"WORK": str(work_ok)}).returncode, 2)
                self.assertEqual(_run_sh(LATE_EFI, str(img), env_extra={"WORK": str(plain)}).returncode, 2)
                self.assertEqual(_run_sh(LATE_EFI, str(img), env_extra={"WORK": str(ro_dir)}).returncode, 2)
                self.assertEqual(_run_sh(LATE_EFI, str(img), env_extra={"WORK": str(work_ok), "QEMU_TIMEOUT": "0"}).returncode, 2)
                self.assertEqual(_run_sh(LATE_EFI, str(img), env_extra={"WORK": str(work_ok), "MODES": "bogus"}).returncode, 2)
                self.assertEqual(_run_sh(LATE_EFI, str(img), env_extra={"WORK": str(work_ok), "MODES": "   "}).returncode, 2)

                scrub = _run_sh(LATE_EFI, "/home/" + "alice/../evil.img", env_extra={"WORK": str(work_ok)})
                self.assertEqual(scrub.returncode, 2)
                self.assertNotIn("alice", scrub.stderr)
            finally:
                ro_dir.chmod(0o700)
                no_read.chmod(0o600)

    def test_power_loss_fail_closed_and_check_logs_contract(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-pl-neg-") as td:
            root = Path(td)
            plain = root / "plain.txt"
            plain.write_text("x", encoding="utf-8")
            sym = root / "sym.log"
            sym.symlink_to(plain)
            fifo = root / "b.fifo"
            os.mkfifo(fifo)
            ro_dir = root / "ro_logs"
            ro_dir.mkdir()
            ro_dir.chmod(0o500)
            no_read = root / "no_read.log"
            no_read.write_text("x", encoding="utf-8")
            no_read.chmod(0o000)

            boot1 = root / "boot1.log"
            boot1.write_text(
                "Finished wcos-firewall.service\n",
                encoding="utf-8",
            )
            boot2 = root / "boot2.log"
            boot2.write_text(
                "EXT4-fs (vda2): recovery complete\n"
                "WCOS-SELFTEST: multi-user.target=active\n"
                "WCOS-SELFTEST: failed-units=[]\n"
                "WCOS-SELFTEST: boot-assessment entry=wcos-a.conf boot-complete=active bless=good\n"
                "WCOS-SELFTEST: phase1-slot3 firewall=active policy=ok bless=good\n"
                "WCOS-SYSTEMD-OK\n"
                "reboot: Power down\n",
                encoding="utf-8",
            )
            boot2_bad = root / "boot2_bad.log"
            boot2_bad.write_text(boot2.read_text(encoding="utf-8") + "EXT4-fs error (device vda2)\n", encoding="utf-8")

            try:
                self.assertEqual(_run_sh(POWER_LOSS, "--help").returncode, 0)
                self.assertEqual(_run_sh(POWER_LOSS, "--bogus").returncode, 2)
                self.assertEqual(_run_sh(POWER_LOSS, "--image").returncode, 2)
                self.assertEqual(_run_sh(POWER_LOSS, "--check-logs", str(boot1)).returncode, 2)
                self.assertEqual(_run_sh(POWER_LOSS, "--accel", "bogus").returncode, 2)
                self.assertEqual(_run_sh(POWER_LOSS, "--mem", "0G").returncode, 2)
                self.assertEqual(_run_sh(POWER_LOSS, "--smp", "0").returncode, 2)
                self.assertEqual(_run_sh(POWER_LOSS, "--smp", "256").returncode, 2)
                self.assertEqual(_run_sh(POWER_LOSS, "--timeout", "0").returncode, 2)
                self.assertEqual(_run_sh(POWER_LOSS, "--timeout", "999999").returncode, 2)
                self.assertEqual(_run_sh(POWER_LOSS, "--log-dir", str(plain)).returncode, 2)
                self.assertEqual(_run_sh(POWER_LOSS, "--log-dir", str(ro_dir)).returncode, 2)
                self.assertEqual(_run_sh(POWER_LOSS, "--log-dir", str(plain / "sub")).returncode, 2)
                self.assertEqual(_run_sh(POWER_LOSS, "--image", str(plain / "disk.img")).returncode, 2)
                self.assertEqual(
                    _run_sh(POWER_LOSS, "--check-logs", str(boot1), str(boot2), env_extra={"POWER_LOSS_FAIL_DIR": str(plain)}).returncode,
                    2,
                )

                # Unsafe --check-logs inputs fail closed (rc=2)
                self.assertEqual(_run_sh(POWER_LOSS, "--check-logs", str(sym), str(boot2)).returncode, 2)
                self.assertEqual(_run_sh(POWER_LOSS, "--check-logs", str(fifo), str(boot2)).returncode, 2)
                self.assertEqual(_run_sh(POWER_LOSS, "--check-logs", str(root), str(boot2)).returncode, 2)
                self.assertEqual(_run_sh(POWER_LOSS, "--check-logs", str(no_read), str(boot2)).returncode, 2)
                self.assertEqual(_run_sh(POWER_LOSS, "--check-logs", str(plain / "b1"), str(boot2)).returncode, 2)
                self.assertEqual(_run_sh(POWER_LOSS, "--check-logs", "/proc/self/cmdline", str(boot2)).returncode, 2)

                # Positive --check-logs pass (rc=0) and bad ext4 error fail-closed (rc=1)
                ok = _run_sh(POWER_LOSS, "--check-logs", str(boot1), str(boot2))
                self.assertEqual(ok.returncode, 0, ok.stderr)
                self.assertEqual(_run_sh(POWER_LOSS, "--check-logs", str(boot1), str(boot2_bad)).returncode, 1)
            finally:
                ro_dir.chmod(0o700)
                no_read.chmod(0o600)


if __name__ == "__main__":
    unittest.main()
