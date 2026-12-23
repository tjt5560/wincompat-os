#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host unit tests for the Phase 4 Exits 1, 2, and 4 guest smoke harness."""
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
DRIVER = GDIR / "phase4_exits_guest_test.py"

sys.path[:0] = [str(GDIR)]
import guest_phase4_exits as guest  # noqa: E402
import phase4_exits_guest_test as driver  # noqa: E402


class TestPhase4GuestHarness(unittest.TestCase):
    def test_no_image_skips_with_77(self):
        cp = subprocess.run([sys.executable, str(DRIVER)], capture_output=True, text=True, check=False)
        self.assertEqual(cp.returncode, 77, cp.stderr)

    def test_stage_only_creates_run_uefi_qemu_root_layout(self):
        with tempfile.TemporaryDirectory(prefix="wcos-stage-p4-") as tmp:
            out = pathlib.Path(tmp) / "extra-units"
            cp = subprocess.run(
                [sys.executable, str(DRIVER), "--stage-only", str(out)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cp.returncode, 0, cp.stderr)
            script = out / "usr/local/sbin/wcos-phase4-exits-guest"
            unit = out / "etc/systemd/system/wcos-phase4-exits-test.service"
            link = out / "etc/systemd/system/multi-user.target.wants/wcos-phase4-exits-test.service"
            self.assertTrue(script.is_file())
            self.assertTrue(unit.is_file())
            self.assertTrue(link.is_symlink())
            self.assertEqual(os.readlink(link), "/etc/systemd/system/wcos-phase4-exits-test.service")
            self.assertEqual(stat.S_IMODE(script.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(unit.stat().st_mode), 0o644)
            unit_text = unit.read_text(encoding="utf-8")
            self.assertIn("Before=wcos-selftest.service", unit_text)
            self.assertIn("/usr/local/sbin/wcos-phase4-exits-guest", unit_text)
            self.assertTrue(driver.RUN_UEFI_QEMU.is_file())

    def test_proc_status_parser_enforces_exit4_sandbox_invariants(self):
        good = (
            "Name:\tpython3\n"
            "Uid:\t65534\t65534\t65534\t65534\n"
            "Gid:\t65534\t65534\t65534\t65534\n"
            "NoNewPrivs:\t1\n"
            "Seccomp:\t2\n"
            "CapEff:\t0000000000000000\n"
        )
        res = guest.parse_proc_status(good)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["uids"], [65534, 65534, 65534, 65534])
        self.assertEqual(res["seccomp"], 2)

        for label, bad in (
            ("root_uid", good.replace("65534\t65534\t65534\t65534", "0\t0\t0\t0", 1)),
            ("no_seccomp", good.replace("Seccomp:\t2", "Seccomp:\t0")),
            ("no_nnp", good.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0")),
            ("nonzero_caps", good.replace("CapEff:\t0000000000000000", "CapEff:\t0000000000000080")),
        ):
            with self.subTest(label):
                r = guest.parse_proc_status(bad)
                self.assertFalse(r["ok"], f"{label} should be rejected: {r}")

    def test_host_bad_rules_fail_closed_against_real_engine(self):
        ok, detail = guest.check_bad_rules_fail_closed(SP)
        self.assertTrue(ok, detail)

    def test_verdict_only_judges_pass_fail_and_missing(self):
        good_lines = [
            f"PHASE4-EXITS: CHECK {name} PASS - ok" for name in guest.REQUIRED_CHECKS
        ] + [
            json.dumps(
                {
                    "phase4_exits_1_2_4": True,
                    "passed": len(guest.REQUIRED_CHECKS),
                    "failed": 0,
                    "total": len(guest.REQUIRED_CHECKS),
                },
                sort_keys=True,
            ).join(("PHASE4-EXITS: SUMMARY ", ""))
        ]
        with tempfile.TemporaryDirectory(prefix="wcos-verdict-p4-") as tmp:
            d = pathlib.Path(tmp)
            (d / "serial.log").write_text("\n".join(good_lines) + "\n", encoding="utf-8")
            cp = subprocess.run([sys.executable, str(DRIVER), "--verdict-only", str(d)], capture_output=True, text=True)
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertTrue(json.loads((d / "verdict.json").read_text(encoding="utf-8"))["passed"])

            # Fail when any check fails
            bad_lines = [
                l.replace("exit4_worker_unprivileged_and_seccomp PASS", "exit4_worker_unprivileged_and_seccomp FAIL")
                 .replace('"failed": 0', '"failed": 1')
                 .replace('"phase4_exits_1_2_4": true', '"phase4_exits_1_2_4": false')
                for l in good_lines
            ]
            (d / "serial.log").write_text("\n".join(bad_lines) + "\n", encoding="utf-8")
            cp2 = subprocess.run([sys.executable, str(DRIVER), "--verdict-only", str(d)], capture_output=True, text=True)
            self.assertEqual(cp2.returncode, 1)
            v2 = json.loads((d / "verdict.json").read_text(encoding="utf-8"))
            self.assertFalse(v2["passed"])
            self.assertIn("exit4_worker_unprivileged_and_seccomp", v2["failed_checks"])

            # Fail when a required check is missing
            short_lines = [l for l in good_lines if "exit1_ipc_loss_fail_closed" not in l]
            (d / "serial.log").write_text("\n".join(short_lines) + "\n", encoding="utf-8")
            cp3 = subprocess.run([sys.executable, str(DRIVER), "--verdict-only", str(d)], capture_output=True, text=True)
            self.assertEqual(cp3.returncode, 1)
            v3 = json.loads((d / "verdict.json").read_text(encoding="utf-8"))
            self.assertIn("exit1_ipc_loss_fail_closed", v3["missing_checks"])


    def test_parse_status_reply_matches_broker_contract(self):
        ok, eng, defs = guest.parse_status_reply({"engine": "ready", "defs_version": "2026.12.22.1"})
        self.assertTrue(ok)
        self.assertEqual((eng, defs), ("ready", "2026.12.22.1"))
        # Reject legacy/wrong keys or degraded/empty values
        self.assertFalse(guest.parse_status_reply({"State": "ready", "DefsVersion": "1"})[0])
        self.assertFalse(guest.parse_status_reply({"engine": "blocked", "defs_version": "1"})[0])
        self.assertFalse(guest.parse_status_reply({"engine": "ready", "defs_version": ""})[0])

    def test_build_scan_cli_cmd_runs_clean_and_eicar(self):
        scan_cli = HERE.parent / "wcos_scan.py"
        rules_dir = HERE.parent / "rules"
        with tempfile.TemporaryDirectory() as tmp:
            clean = pathlib.Path(tmp) / "clean.bin"
            eicar = pathlib.Path(tmp) / "eicar.com"
            clean.write_bytes(b"MZ harmless unit test payload\n")
            eicar.write_bytes(guest.make_eicar_bytes())
            cp_c = subprocess.run(
                guest.build_scan_cli_cmd(clean, scan_cli=scan_cli, rules_dir=rules_dir),
                capture_output=True, text=True, check=False, timeout=30,
            )
            cp_e = subprocess.run(
                guest.build_scan_cli_cmd(eicar, scan_cli=scan_cli, rules_dir=rules_dir),
                capture_output=True, text=True, check=False, timeout=30,
            )
            self.assertEqual(cp_c.returncode, 0, cp_c.stderr)
            self.assertEqual(cp_e.returncode, 1, cp_e.stderr)

    def test_unwrap_variant_serializes_nested_aa_sv_status(self):
        class FakeVariant:
            def __init__(self, sig, val):
                self.signature = sig
                self.value = val

        nested = {
            "engine": FakeVariant("s", "ready"),
            "defs_version": FakeVariant("s", "2026.12.22.1"),
            "detections": FakeVariant("aa{sv}", [
                {
                    "time": FakeVariant("t", 1700000000),
                    "app_id": FakeVariant("s", "phase4-guest"),
                    "names": FakeVariant("as", ["WCOS_EICAR_Test_File"]),
                }
            ]),
        }
        unwrapped = guest.unwrap_variant(nested)
        encoded = json.dumps({"status": unwrapped})
        decoded = json.loads(encoded)["status"]
        ok, eng, defs = guest.parse_status_reply(decoded)
        self.assertTrue(ok)
        self.assertEqual((eng, defs), ("ready", "2026.12.22.1"))
        self.assertEqual(decoded["detections"][0]["names"], ["WCOS_EICAR_Test_File"])

if __name__ == "__main__":
    unittest.main()
