#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host unit tests for the Phase 4 Exit 3 guest smoke harness."""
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
SP = HERE.parent
GDIR = SP / "guest_phase4_exits"
DRIVER = GDIR / "phase4_exit3_guest_test.py"
GUEST = GDIR / "guest_phase4_exit3.py"

sys.path[:0] = [str(GDIR)]
import guest_phase4_exit3 as guest  # noqa: E402
import phase4_exit3_guest_test as driver  # noqa: E402


class TestPhase4Exit3GuestHarness(unittest.TestCase):
    def test_no_image_skips_with_77(self):
        cp = subprocess.run([sys.executable, str(DRIVER)], capture_output=True, text=True, check=False)
        self.assertEqual(cp.returncode, 77, cp.stderr)

    def test_stage_only_creates_run_uefi_qemu_root_layout(self):
        with tempfile.TemporaryDirectory(prefix="wcos-stage-exit3-") as tmp:
            out = pathlib.Path(tmp) / "extra-units"
            cp = subprocess.run(
                [sys.executable, str(DRIVER), "--stage-only", str(out)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cp.returncode, 0, cp.stderr)
            script = out / "usr/local/sbin/wcos-phase4-exit3-guest"
            fixtures = out / "usr/local/share/wcos-phase4-exit3/archive_fixtures.py"
            unit = out / "etc/systemd/system/wcos-phase4-exit3-test.service"
            link = out / "etc/systemd/system/multi-user.target.wants/wcos-phase4-exit3-test.service"
            self.assertTrue(script.is_file())
            self.assertTrue(fixtures.is_file())
            self.assertTrue(unit.is_file())
            self.assertTrue(link.is_symlink())
            self.assertEqual(os.readlink(link), "/etc/systemd/system/wcos-phase4-exit3-test.service")
            self.assertEqual(stat.S_IMODE(script.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(fixtures.stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(unit.stat().st_mode), 0o644)
            self.assertIn("Before=wcos-selftest.service", unit.read_text(encoding="utf-8"))
            self.assertTrue(driver.RUN_UEFI_QEMU.is_file())

    def test_collect_shipped_files_enforces_bounds_and_skips_symlinks_and_private(self):
        with tempfile.TemporaryDirectory(prefix="wcos-shipped-") as tmp:
            root = pathlib.Path(tmp)
            for i in range(5):
                p = root / f"wcos-item-{i}.bin"
                p.write_bytes(b"clean payload\n")
                os.chmod(p, 0o644)
            priv = root / "wcos-private.key"
            priv.write_bytes(b"secret\n")
            os.chmod(priv, 0o600)
            (root / "wcos-link").symlink_to(root / "wcos-item-0.bin")

            files, skipped = guest.collect_shipped_files(
                (str(root),),
                max_files=3,
                require_world_readable=True,
            )
            self.assertEqual(len(files), 3)
            self.assertNotIn(priv, files)
            self.assertNotIn(root / "wcos-link", files)
            self.assertGreaterEqual(skipped, 0)

    def test_host_selftest_runs_eicar_synthetic_and_zero_fp_end_to_end(self):
        cp = subprocess.run(
            [sys.executable, str(GUEST), "--host-selftest"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(cp.returncode, 0, cp.stdout + "\n" + cp.stderr)
        verdict = driver.judge_serial_log(cp.stdout)
        self.assertTrue(verdict["passed"], verdict)
        self.assertEqual(verdict["missing_checks"], [])
        self.assertEqual(verdict["failed_checks"], [])
        self.assertTrue(verdict["summary"]["phase4_exit3"])

    def test_verdict_only_judges_pass_fail_and_missing(self):
        good_lines = [
            f"PHASE4-EXIT3: CHECK {name} PASS - ok" for name in guest.REQUIRED_CHECKS
        ] + [
            "PHASE4-EXIT3: SUMMARY "
            + json.dumps(
                {
                    "phase4_exit3": True,
                    "guest_mode": True,
                    "passed": len(guest.REQUIRED_CHECKS),
                    "failed": 0,
                    "total": len(guest.REQUIRED_CHECKS),
                },
                sort_keys=True,
            )
        ]
        with tempfile.TemporaryDirectory(prefix="wcos-verdict-exit3-") as tmp:
            d = pathlib.Path(tmp)
            (d / "serial.log").write_text("\n".join(good_lines) + "\n", encoding="utf-8")
            cp = subprocess.run([sys.executable, str(DRIVER), "--verdict-only", str(d)], capture_output=True, text=True)
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertTrue(json.loads((d / "verdict.json").read_text(encoding="utf-8"))["passed"])

            bad_lines = [
                l.replace("exit3_zero_fp_shipped_files PASS", "exit3_zero_fp_shipped_files FAIL")
                 .replace('"failed": 0', '"failed": 1')
                 .replace('"phase4_exit3": true', '"phase4_exit3": false')
                for l in good_lines
            ]
            (d / "serial.log").write_text("\n".join(bad_lines) + "\n", encoding="utf-8")
            cp2 = subprocess.run([sys.executable, str(DRIVER), "--verdict-only", str(d)], capture_output=True, text=True)
            self.assertEqual(cp2.returncode, 1)
            v2 = json.loads((d / "verdict.json").read_text(encoding="utf-8"))
            self.assertFalse(v2["passed"])
            self.assertIn("exit3_zero_fp_shipped_files", v2["failed_checks"])

            short_lines = [l for l in good_lines if "exit3_synthetic_samples_100pct" not in l]
            (d / "serial.log").write_text("\n".join(short_lines) + "\n", encoding="utf-8")
            cp3 = subprocess.run([sys.executable, str(DRIVER), "--verdict-only", str(d)], capture_output=True, text=True)
            self.assertEqual(cp3.returncode, 1)
            v3 = json.loads((d / "verdict.json").read_text(encoding="utf-8"))
            self.assertIn("exit3_synthetic_samples_100pct", v3["missing_checks"])


if __name__ == "__main__":
    unittest.main()
