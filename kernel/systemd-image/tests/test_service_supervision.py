#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Fast offline unit tests for kernel/systemd-image/service-supervision-test.sh."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "service-supervision-test.sh"

GOOD_LOG = """\
[    6.100000] wcos-extra-units[120]: WCOS-EXTRA: started wcos-secd-broker.service
[    9.200000] wcos-secd-broker[185]: WCOS-SECD-BROKER: ready pid=185
[   14.800000] wcos-supervision-probe[230]: WCOS-SUPERVISION: initial service=wcos-secd-broker.service pid=185 restarts=0
[   15.200000] wcos-secd-broker[241]: WCOS-SECD-BROKER: ready pid=241
[   15.250000] wcos-supervision-probe[230]: WCOS-SUPERVISION: kill1 pid=185->241 restarts=0->1 restart_ms=420 limit_ms=2000 PASS
[   15.650000] wcos-secd-broker[255]: WCOS-SECD-BROKER: ready pid=255
[   15.700000] wcos-supervision-probe[230]: WCOS-SUPERVISION: kill2 pid=241->255 restarts=1->2 restart_ms=410 limit_ms=2000 PASS
[   19.200000] wcos-secd-broker[270]: WCOS-SECD-BROKER: ready pid=270
[   19.250000] wcos-supervision-probe[230]: WCOS-SUPERVISION: watchdog pid=255->270 restarts=2->3 total_ms=3600 watchdog_ms=3000 limit_ms=2000 watchdog_log=yes PASS
[   19.260000] wcos-supervision-probe[230]: WCOS-SUPERVISION: verdict=PASS service=wcos-secd-broker.service
[   19.600000] wcos-selftest[280]: WCOS-SELFTEST: multi-user.target=active
[   19.650000] wcos-selftest[280]: WCOS-SELFTEST: failed-units=[]
[   20.000000] wcos-selftest[280]: WCOS-SELFTEST: boot-assessment entry=wcos-a.conf boot-complete=active bless=good firewall=policy
[   20.400000] wcos-selftest[280]: WCOS-SELFTEST: phase1-slot3 firewall=active rules-nft-j=ok wcos.slice=active bless=good warn=no
[   20.500000] WCOS-SYSTEMD-OK
[   21.700000] reboot: Power down
"""


class ServiceSupervisionTestHarnessTests(unittest.TestCase):
    def _run_check_logs(self, text: str, extra: list[str] | None = None) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(prefix="wcos-sup-unit-") as td:
            log = Path(td) / "serial.log"
            log.write_text(text, encoding="utf-8")
            cmd = ["bash", str(SCRIPT), "--check-logs", str(log)]
            if extra:
                cmd.extend(extra)
            return subprocess.run(cmd, capture_output=True, text=True, check=False)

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

    def test_good_supervision_log_passes(self) -> None:
        r = self._run_check_logs(GOOD_LOG)
        self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
        self.assertIn("service-supervision-test: 13 passed, 0 failed", r.stdout)

    def test_restart_over_limit_fails(self) -> None:
        slow = GOOD_LOG.replace("restart_ms=420", "restart_ms=2500")
        r = self._run_check_logs(slow)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("restart_ms=2500 > limit 2000", r.stderr)

    def test_watchdog_over_budget_fails(self) -> None:
        slow = GOOD_LOG.replace("total_ms=3600", "total_ms=5600")
        r = self._run_check_logs(slow)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("hang recovery exceeded budget", r.stderr)

    def test_watchdog_missing_journal_timeout_fails(self) -> None:
        bad = GOOD_LOG.replace("watchdog_log=yes", "watchdog_log=no")
        r = self._run_check_logs(bad)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("WatchdogSec=3s SIGSTOP hang recovery", r.stderr)

    def test_failed_systemd_unit_fails(self) -> None:
        bad = GOOD_LOG.replace("failed-units=[]", "failed-units=['wcos-secd-broker.service']")
        r = self._run_check_logs(bad)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("zero failed systemd units", r.stderr)

    def test_missing_bless_good_fails(self) -> None:
        bad = GOOD_LOG.replace("bless=good", "bless=indeterminate")
        r = self._run_check_logs(bad)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("bless=good", r.stderr)

    def test_empty_log_dumps_failure_diagnostics(self) -> None:
        r = self._run_check_logs("")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--- service-supervision-test failure diagnostics ---", r.stderr)
        self.assertIn("serial.log: 0 bytes, 0 lines", r.stderr)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ServiceSupervisionTestHarnessTests)
    runner = unittest.TextTestRunner(verbosity=1)
    res = runner.run(suite)
    passed = res.testsRun - len(res.failures) - len(res.errors)
    failed = len(res.failures) + len(res.errors)
    print(f"test_service_supervision: {passed} passed, {failed} failed")
    raise SystemExit(0 if res.wasSuccessful() else 1)
