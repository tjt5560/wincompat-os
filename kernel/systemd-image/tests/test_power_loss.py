#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Fast offline unit tests for kernel/systemd-image/power-loss-test.sh."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "power-loss-test.sh"

GOOD_BOOT1 = """\
[   11.900000] wcos-selftest[260]: WCOS-SELFTEST: kernel=7.3.9-wcos
[   12.385000] wcos-selftest[260]: WCOS-SELFTEST: multi-user.target=active
"""

GOOD_BOOT2 = """\
[    1.812345] EXT4-fs (vda2): recovery complete
[    1.815000] EXT4-fs (vda2): mounted filesystem 11111111-2222-3333-4444-555555555555 r/w with ordered data mode.
[   12.100000] wcos-selftest[260]: WCOS-SELFTEST: multi-user.target=active
[   12.150000] wcos-selftest[260]: WCOS-SELFTEST: failed-units=[]
[   14.200000] wcos-selftest[260]: WCOS-SELFTEST: boot-assessment entry=wcos-a.conf boot-complete=active bless=good firewall=policy
[   14.800000] wcos-selftest[260]: WCOS-SELFTEST: phase1-slot3 firewall=active rules-nft-j=ok wcos.slice=active bless=good warn=no
[   15.000000] WCOS-SYSTEMD-OK
[   16.200000] reboot: Power down
"""


class PowerLossTestHarnessTests(unittest.TestCase):
    def _run_check_logs(self, b1_text: str, b2_text: str) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(prefix="wcos-pl-unit-") as td:
            b1 = Path(td) / "boot1.log"
            b2 = Path(td) / "boot2.log"
            b1.write_text(b1_text, encoding="utf-8")
            b2.write_text(b2_text, encoding="utf-8")
            return subprocess.run(
                ["bash", str(SCRIPT), "--check-logs", str(b1), str(b2)],
                capture_output=True,
                text=True,
                check=False,
            )

    def test_bash_syntax_and_shellcheck(self) -> None:
        r = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, msg=r.stderr)
        if shutil.which("shellcheck"):
            sc = subprocess.run(["shellcheck", str(SCRIPT)], capture_output=True, text=True, check=False)
            self.assertEqual(sc.returncode, 0, msg=sc.stdout + sc.stderr)

    def test_missing_image_exits_77_skip(self) -> None:
        r = subprocess.run(
            ["bash", str(SCRIPT), "--image", "/nonexistent/wcos-systemd.img"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r.returncode, 77, msg=r.stdout + r.stderr)
        self.assertIn("SKIP:", r.stdout)

    def test_good_recovery_logs_pass(self) -> None:
        r = self._run_check_logs(GOOD_BOOT1, GOOD_BOOT2)
        self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
        self.assertIn("power-loss-test: 12 passed, 0 failed", r.stdout)

    def test_clean_shutdown_in_boot1_fails(self) -> None:
        r = self._run_check_logs(GOOD_BOOT1 + "[   18.000000] reboot: Power down\n", GOOD_BOOT2)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("abrupt SIGKILL", r.stderr)

    def test_missing_ext4_recovery_in_boot2_fails(self) -> None:
        b2 = GOOD_BOOT2.replace("EXT4-fs (vda2): recovery complete\n", "")
        r = self._run_check_logs(GOOD_BOOT1, b2)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("completed fsck/ext4 recovery", r.stderr)

    def test_ext4_error_or_panic_in_boot2_fails(self) -> None:
        b2 = GOOD_BOOT2 + "[    2.000000] EXT4-fs error (device vda2): ext4_lookup: bad inode\n"
        r = self._run_check_logs(GOOD_BOOT1, b2)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no EXT4-fs/JBD2/fsck errors", r.stderr)

    def test_missing_bless_good_in_boot2_fails(self) -> None:
        b2 = GOOD_BOOT2.replace("bless=good", "bless=indeterminate")
        r = self._run_check_logs(GOOD_BOOT1, b2)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("bless=good", r.stderr)


    def test_empty_boot2_dumps_failure_diagnostics(self) -> None:
        r = self._run_check_logs(GOOD_BOOT1, "")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--- power-loss-test failure diagnostics ---", r.stderr)
        self.assertIn("boot2.log: 0 bytes, 0 lines", r.stderr)

    def test_script_has_tcg_hardening_and_failure_log_persistence(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("cache=writethrough", text)
        self.assertIn("qemu-img check -r leaks", text)
        self.assertIn('timeout -k 5 "$TIMEOUT_S"', text)
        self.assertIn("saved failure logs to", text)

    def test_boot1_blessing_before_sigkill_fails(self) -> None:
        raced_b1 = GOOD_BOOT1 + "[  OK  ] Finished systemd-bless-boot.service - Mark the Current Boot Loader Entry as Good.\n"
        r = self._run_check_logs(raced_b1, GOOD_BOOT2)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("did not bless boot entry before SIGKILL", r.stderr)

if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(PowerLossTestHarnessTests)
    runner = unittest.TextTestRunner(verbosity=1)
    res = runner.run(suite)
    passed = res.testsRun - len(res.failures) - len(res.errors)
    failed = len(res.failures) + len(res.errors)
    print(f"test_power_loss: {passed} passed, {failed} failed")
    raise SystemExit(0 if res.wasSuccessful() else 1)
