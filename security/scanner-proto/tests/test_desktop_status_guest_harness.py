#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host unit tests for security/scanner-proto/guest_desktop_status/ (A7, A8, L7, L11, L16)."""
from __future__ import annotations

import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
HARNESS_DIR = HERE.parent / "guest_desktop_status"
sys.path[:0] = [str(HARNESS_DIR)]

import desktop_status_guest_test as driver  # noqa: E402
import guest_desktop_status as guest  # noqa: E402


class _FakeVariant:
    def __init__(self, sig: str, val):
        self.signature = sig
        self.value = val


class DesktopStatusGuestHarnessTests(unittest.TestCase):
    def test_stage_extra_units_layout_and_unbuffered_unit(self):
        with tempfile.TemporaryDirectory(prefix="wcos-ds-stage-") as tmp:
            dest = pathlib.Path(tmp) / "extra"
            driver.stage_extra_units(dest)
            script = dest / "usr/local/sbin/wcos-desktop-status-guest"
            unit = dest / "etc/systemd/system/wcos-desktop-status-test.service"
            link = dest / "etc/systemd/system/multi-user.target.wants/wcos-desktop-status-test.service"
            self.assertTrue(script.is_file())
            self.assertEqual(stat.S_IMODE(script.stat().st_mode), 0o755)
            self.assertTrue(unit.is_file())
            self.assertEqual(stat.S_IMODE(unit.stat().st_mode), 0o644)
            self.assertTrue(link.is_symlink())
            self.assertEqual(os.readlink(link), "/etc/systemd/system/wcos-desktop-status-test.service")
            unit_text = unit.read_text(encoding="utf-8")
            self.assertIn("Environment=PYTHONUNBUFFERED=1", unit_text)
            self.assertIn("/usr/bin/python3 -u -I -B /usr/local/sbin/wcos-desktop-status-guest", unit_text)

    def test_unwrap_variant_recursive_nested_detections(self):
        nested = {
            "engine": _FakeVariant("s", "ready"),
            "detections_total": _FakeVariant("t", 8),
            "detections": _FakeVariant("aa{sv}", [
                {
                    "app_id": _FakeVariant("s", "l7test"),
                    "names": _FakeVariant("as", ["WCOS_EICAR_Test_File"]),
                    "time": _FakeVariant("x", 1766450000),
                },
            ]),
        }
        plain = guest.unwrap_variant(nested)
        self.assertEqual(plain["engine"], "ready")
        self.assertEqual(plain["detections_total"], 8)
        self.assertEqual(plain["detections"][0]["app_id"], "l7test")
        # Must serialize cleanly without TypeError
        encoded = json.dumps(plain, sort_keys=True)
        self.assertIn('"l7test"', encoded)

    def test_check_state_dir_and_record_file_stat(self):
        uid, gid = os.getuid(), os.getgid()
        with tempfile.TemporaryDirectory(prefix="wcos-ds-stat-") as tmp:
            base = pathlib.Path(tmp)
            d = base / "wcos-sec"
            d.mkdir(mode=0o700)
            os.chmod(d, 0o700)
            ok, _ = guest.check_state_dir_stat(d, expect_uid=uid, expect_gid=gid)
            self.assertTrue(ok)

            # Wrong mode
            os.chmod(d, 0o755)
            ok, detail = guest.check_state_dir_stat(d, expect_uid=uid, expect_gid=gid)
            self.assertFalse(ok)
            self.assertIn("0o755", detail)
            os.chmod(d, 0o700)

            # Wrong owner
            ok, detail = guest.check_state_dir_stat(d, expect_uid=uid + 1, expect_gid=gid)
            self.assertFalse(ok)
            self.assertIn("owner=", detail)

            # Symlink rejected
            sym = base / "wcos-sec-sym"
            sym.symlink_to(d)
            ok, detail = guest.check_state_dir_stat(sym, expect_uid=uid, expect_gid=gid)
            self.assertFalse(ok)
            self.assertIn("symlink", detail)

            # Missing path rejected
            ok, _ = guest.check_state_dir_stat(base / "missing", expect_uid=uid, expect_gid=gid)
            self.assertFalse(ok)

            # Record file checks
            rec = d / "detections.json"
            rec.write_text("{}", encoding="utf-8")
            os.chmod(rec, 0o600)
            ok, _ = guest.check_record_file_stat(rec, expect_uid=uid, expect_gid=gid)
            self.assertTrue(ok)
            os.chmod(rec, 0o644)
            ok, _ = guest.check_record_file_stat(rec, expect_uid=uid, expect_gid=gid)
            self.assertFalse(ok)

    def test_evaluate_l7_and_l11_status(self):
        good = {
            "detection_record": "ok",
            "detections_total": 8,
            "detections_dropped": False,
            "detections": [{"app_id": "l7test", "names": ["EICAR"], "time": 100}],
        }
        ok, _ = guest.evaluate_l7_status(good)
        self.assertTrue(ok)

        bad_count = {**good, "detections_total": 7}
        self.assertFalse(guest.evaluate_l7_status(bad_count)[0])

        bad_app = {**good, "detections": [{"app_id": "unknown", "names": ["EICAR"], "time": 100}]}
        self.assertFalse(guest.evaluate_l7_status(bad_app)[0])

        ok, _ = guest.evaluate_l11_status(good, dict(good))
        self.assertTrue(ok)

        changed_dropped = {**good, "detections_dropped": True}
        self.assertFalse(guest.evaluate_l11_status(good, changed_dropped)[0])

        bad_record = {**good, "detection_record": "unavailable"}
        self.assertFalse(guest.evaluate_l11_status(good, bad_record)[0])

    def test_judge_serial_log_pass_and_fail_closed(self):
        lines = [f"DESKTOP-STATUS: CHECK {name} PASS - ok" for name in guest.REQUIRED_CHECKS]
        summary = {"desktop_status_guest": True, "passed": len(guest.REQUIRED_CHECKS), "failed": 0, "total": len(guest.REQUIRED_CHECKS)}
        lines.append("DESKTOP-STATUS: SUMMARY " + json.dumps(summary, sort_keys=True))
        v = driver.judge_serial_log("\n".join(lines) + "\n")
        self.assertTrue(v["passed"])
        self.assertEqual(v["missing_checks"], [])
        self.assertEqual(v["failed_checks"], [])

        # Missing one required check -> fail closed
        v_missing = driver.judge_serial_log("\n".join(lines[1:]) + "\n")
        self.assertFalse(v_missing["passed"])
        self.assertEqual(v_missing["missing_checks"], [guest.REQUIRED_CHECKS[0]])

        # One FAIL check -> fail closed
        bad_lines = list(lines)
        bad_lines[2] = f"DESKTOP-STATUS: CHECK {guest.REQUIRED_CHECKS[2]} FAIL - broker activated"
        v_fail = driver.judge_serial_log("\n".join(bad_lines) + "\n")
        self.assertFalse(v_fail["passed"])
        self.assertEqual(v_fail["failed_checks"], [guest.REQUIRED_CHECKS[2]])

        # Empty log -> fail closed
        v_empty = driver.judge_serial_log("")
        self.assertFalse(v_empty["passed"])
        self.assertEqual(len(v_empty["missing_checks"]), len(guest.REQUIRED_CHECKS))

    def test_cli_stage_only_verdict_only_and_skip_77(self):
        driver_script = str(HARNESS_DIR / "desktop_status_guest_test.py")
        cp_skip = subprocess.run([sys.executable, driver_script], text=True, capture_output=True, check=False)
        self.assertEqual(cp_skip.returncode, 77)

        with tempfile.TemporaryDirectory(prefix="wcos-ds-cli-") as tmp:
            stage_dir = pathlib.Path(tmp) / "stage"
            cp_stage = subprocess.run(
                [sys.executable, driver_script, "--stage-only", str(stage_dir)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(cp_stage.returncode, 0, cp_stage.stderr)
            self.assertTrue((stage_dir / "usr/local/sbin/wcos-desktop-status-guest").is_file())

            verdict_dir = pathlib.Path(tmp) / "run"
            verdict_dir.mkdir()
            lines = [f"DESKTOP-STATUS: CHECK {name} PASS - ok" for name in guest.REQUIRED_CHECKS]
            summary = {"desktop_status_guest": True, "passed": len(guest.REQUIRED_CHECKS), "failed": 0, "total": len(guest.REQUIRED_CHECKS)}
            lines.append("DESKTOP-STATUS: SUMMARY " + json.dumps(summary, sort_keys=True))
            (verdict_dir / "serial.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
            cp_verdict = subprocess.run(
                [sys.executable, driver_script, "--verdict-only", str(verdict_dir)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(cp_verdict.returncode, 0, cp_verdict.stderr)
            saved = json.loads((verdict_dir / "verdict.json").read_text(encoding="utf-8"))
            self.assertTrue(saved["passed"])


    def test_build_setpriv_cmd_resolves_nobody_primary_gid(self):
        import pwd

        pw = pwd.getpwnam("nobody")
        cmd = guest.build_setpriv_cmd("nobody", "print(1)", "argA")
        self.assertEqual(cmd[:5], ["setpriv", f"--reuid={pw.pw_uid}", f"--regid={pw.pw_gid}", "--init-groups", "/usr/bin/python3"])
        self.assertNotIn("--regid=nobody", cmd)
        self.assertEqual(cmd[-1], "argA")

    def test_pre_scan_engine_states(self):
        self.assertTrue(guest.is_valid_pre_scan_engine_state("starting"))
        self.assertTrue(guest.is_valid_pre_scan_engine_state("ready"))
        for bad in ("blocked", "error", "degraded", "", None):
            self.assertFalse(guest.is_valid_pre_scan_engine_state(bad))

if __name__ == "__main__":
    unittest.main(verbosity=2)
