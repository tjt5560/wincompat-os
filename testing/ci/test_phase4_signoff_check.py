#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host unit tests for testing/smoke/phase4_signoff_check.py."""
import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "testing/smoke"))
import phase4_signoff_check as p4  # noqa: E402


def _write_passing_run(root):
    root = pathlib.Path(root)
    (root / "exits124.log").write_text(
        "booting...\n" + json.dumps({
            "checks": {
                "exit1_bad_rules_fail_closed": {"passed": True, "detail": "ok"},
                "exit1_ipc_loss_fail_closed": {"passed": True, "detail": "ok"},
                "exit1_worker_crash_fail_closed": {"passed": True, "detail": "ok"},
                "exit2_cli_clean_and_eicar": {"passed": True, "detail": "ok"},
                "exit2_dbus_broker_and_status": {"passed": True, "detail": "ok"},
                "exit2_scan_hook_clean_and_eicar": {"passed": True, "detail": "ok"},
                "exit4_worker_unprivileged_and_seccomp": {"passed": True, "detail": "ok"},
            },
            "passed": True,
        }) + "\n",
        encoding="utf-8",
    )
    (root / "exit3.log").write_text(
        json.dumps({
            "checks": {
                "exit3_eicar_plain_and_archives": {"passed": True, "detail": "7/7"},
                "exit3_synthetic_samples_100pct": {"passed": True, "detail": "4/4"},
                "exit3_zero_fp_shipped_files": {"passed": True, "detail": "369/0"},
            },
            "passed": True,
        }) + "\n",
        encoding="utf-8",
    )
    (root / "exit5.log").write_text(
        "PASS  kernel.ab-rollback.bootcheck 40.0s\nPASS  kernel.ab-rollback.watchdog 42.0s\n",
        encoding="utf-8",
    )
    (root / "exit6").mkdir(parents=True, exist_ok=True)
    (root / "exit6" / "serial.log").write_text(
        'UPDATE-PRIVACY: SUMMARY {"failed": 0, "guest_mode": true, "passed": 7, "phase4_exit6": true}\n',
        encoding="utf-8",
    )
    (root / "smoke_summary.json").write_text(
        json.dumps({"counts": {"passed": 80, "failed": 0, "skipped": 0}}),
        encoding="utf-8",
    )


class Phase4SignoffCheckTests(unittest.TestCase):
    def test_all_seven_exits_pass(self):
        with tempfile.TemporaryDirectory() as td:
            _write_passing_run(td)
            res = p4.evaluate_run_dir(td)
            self.assertTrue(res["passed"], res)
            self.assertEqual(res["passed_exits"], 7)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = p4.main(["--run-dir", td])
            self.assertEqual(rc, 0)
            self.assertIn("PHASE4-SIGNOFF: PASS (7/7 exits)", buf.getvalue())

    def test_single_exit2_failure_keeps_exit1_and_exit4_green_but_fails_overall(self):
        with tempfile.TemporaryDirectory() as td:
            _write_passing_run(td)
            p = pathlib.Path(td) / "exits124.log"
            obj = json.loads(p.read_text().splitlines()[-1])
            obj["checks"]["exit2_dbus_broker_and_status"] = {"passed": False, "detail": "Variant error"}
            p.write_text(json.dumps(obj) + "\n", encoding="utf-8")

            res = p4.evaluate_run_dir(td)
            self.assertFalse(res["passed"])
            self.assertTrue(res["exits"]["exit1"]["passed"])
            self.assertFalse(res["exits"]["exit2"]["passed"])
            self.assertTrue(res["exits"]["exit4"]["passed"])
            self.assertEqual(res["passed_exits"], 6)

    def test_exit6_and_exit7_failures_detected(self):
        with tempfile.TemporaryDirectory() as td:
            _write_passing_run(td)
            (pathlib.Path(td) / "exit6" / "serial.log").write_text(
                'UPDATE-PRIVACY: SUMMARY {"failed": 2, "guest_mode": true, "passed": 5, "phase4_exit6": false}\n',
                encoding="utf-8",
            )
            (pathlib.Path(td) / "smoke_summary.json").write_text(
                json.dumps({"counts": {"passed": 79, "failed": 1, "skipped": 0}}),
                encoding="utf-8",
            )
            res = p4.evaluate_run_dir(td)
            self.assertFalse(res["passed"])
            self.assertFalse(res["exits"]["exit6"]["passed"])
            self.assertFalse(res["exits"]["exit7"]["passed"])
            self.assertEqual(res["passed_exits"], 5)

    def test_empty_dir_fails_all_seven_cleanly(self):
        with tempfile.TemporaryDirectory() as td:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = p4.main(["--run-dir", td, "--json"])
            self.assertEqual(rc, 1)
            res = json.loads(buf.getvalue())
            self.assertEqual(res["passed_exits"], 0)



    def test_exit7_reads_smoke_schema3_counts_and_rejects_timeouts(self):
        ok = p4.eval_exit7(json.dumps({
            "schema": 3,
            "counts": {"pass": 81, "fail": 0, "skip": 0, "timeout": 0, "xfail": 0, "xpass": 0},
        }))
        self.assertTrue(ok["passed"])
        self.assertIn("81 passed", ok["count"])
        timed = p4.eval_exit7(json.dumps({
            "schema": 3,
            "counts": {"pass": 80, "fail": 0, "skip": 0, "timeout": 1},
        }))
        self.assertFalse(timed["passed"])
        self.assertIn("timeout=1", timed["detail"])


if __name__ == "__main__":
    unittest.main()
