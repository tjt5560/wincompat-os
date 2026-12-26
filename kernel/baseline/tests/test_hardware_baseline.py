#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Fast offline unit tests for kernel/baseline/measure-hardware-baseline.py."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "measure-hardware-baseline.py"

SPEC = importlib.util.spec_from_file_location("measure_hardware_baseline", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


SAMPLE_LOG_WITH_MEM = """\
[\x1b[0;32m  OK  \x1b[0m] Reached target multi-user.target - Multi-User System.\r
[    4.812000] wcos-selftest[260]: WCOS-SELFTEST: loader=systemd-boot 257.13 entry=wcos-a.conf
[    4.835000] wcos-selftest[260]: WCOS-SELFTEST: kernel=7.3.9-wcos cmdline=console=ttyS0
[    5.120400] wcos-selftest[260]: WCOS-SELFTEST: multi-user.target=active
[    5.400000] wcos-selftest[260]: WCOS-BASELINE: mem_total_kb=4096000 mem_available_kb=3788800 mem_used_kb=307200
[    6.200100] wcos-selftest[260]: WCOS-SELFTEST: boot-assessment entry=wcos-a.conf boot-complete=active bless=good
[    6.500000] wcos-selftest[260]: WCOS-SELFTEST: phase1-slot3 firewall=active bless=good
[    7.900000] reboot: Power down
"""

SAMPLE_LOG_NO_MEM = """\
[   22.854321] wcos-selftest[260]: WCOS-SELFTEST: kernel=7.3.9-wcos cmdline=console=ttyS0
[   22.995113] wcos-selftest[260]: WCOS-SELFTEST: multi-user.target=active
[   25.304676] wcos-selftest[260]: WCOS-SELFTEST: boot-assessment entry=wcos-a.conf boot-complete=active bless=good
[   29.091834] reboot: Power down
"""


class HardwareBaselineTests(unittest.TestCase):
    def test_parse_serial_log_with_mem_and_ansi(self) -> None:
        parsed = MOD.parse_serial_log(SAMPLE_LOG_WITH_MEM)
        self.assertEqual(parsed["kernel_version"], "7.3.9-wcos")
        self.assertEqual(parsed["loader"], "systemd-boot 257.13")
        self.assertEqual(parsed["boot_entry"], "wcos-a.conf")
        self.assertEqual(parsed["bless_state"], "good")
        self.assertAlmostEqual(parsed["multi_user_guest_s"], 5.12, places=2)
        self.assertAlmostEqual(parsed["boot_complete_guest_s"], 6.2, places=2)
        self.assertAlmostEqual(parsed["power_down_guest_s"], 7.9, places=2)
        self.assertEqual(parsed["guest_mem_used_mib"], 300.0)
        self.assertEqual(parsed["guest_mem_source"], "guest_proc_meminfo")
        self.assertTrue(parsed["selftest_ok"])

    def test_parse_serial_log_without_guest_mem(self) -> None:
        parsed = MOD.parse_serial_log(SAMPLE_LOG_NO_MEM)
        self.assertAlmostEqual(parsed["multi_user_guest_s"], 22.995, places=3)
        self.assertIsNone(parsed["guest_mem_used_mib"])
        self.assertIsNone(parsed["guest_mem_source"])

    def test_evaluate_kvm_pass(self) -> None:
        parsed = MOD.parse_serial_log(SAMPLE_LOG_WITH_MEM)
        disk = {
            "path": "wcos-systemd.qcow2",
            "format": "qcow2",
            "file_apparent_bytes": 120 * 1024**2,
            "file_allocated_bytes": 120 * 1024**2,
            "virtual_size_bytes": 2 * 1024**3,
            "footprint_gib": 2.0,
            "allocated_mib": 120.0,
        }
        report = MOD.evaluate_baseline(
            parsed_log=parsed,
            disk=disk,
            accel="kvm",
            mem_mb=4096,
            smp=4,
            runner="minipc-kvm",
        )
        self.assertEqual(report["schema_version"], "wcos.hardware_baseline.v1")
        self.assertEqual(report["overall_status"], "pass")
        self.assertEqual(report["checks"]["boot_time"]["status"], "pass")
        self.assertEqual(report["checks"]["idle_ram"]["status"], "pass")
        self.assertEqual(report["checks"]["disk_footprint"]["status"], "pass")
        self.assertEqual(report["target"]["ram_min_mib"], 4096)
        self.assertEqual(report["target"]["storage_min_gib"], 64)

    def test_evaluate_tcg_boot_is_informational_and_uses_host_rss_fallback(self) -> None:
        parsed = MOD.parse_serial_log(SAMPLE_LOG_NO_MEM)
        disk = {
            "path": "wcos-systemd.img",
            "format": "raw",
            "file_apparent_bytes": 1700 * 1024**2,
            "file_allocated_bytes": 274 * 1024**2,
            "virtual_size_bytes": 1700 * 1024**2,
            "footprint_gib": 1.66,
            "allocated_mib": 274.0,
        }
        report = MOD.evaluate_baseline(
            parsed_log=parsed,
            disk=disk,
            accel="tcg",
            mem_mb=2048,
            smp=4,
            runner="box",
            live_stats={"wall_total_s": 31.2, "qemu_last_rss_mib": 412.5, "qemu_peak_rss_mib": 450.0},
        )
        self.assertEqual(report["checks"]["boot_time"]["status"], "info")
        self.assertEqual(report["checks"]["idle_ram"]["status"], "pass")
        self.assertEqual(report["checks"]["idle_ram"]["source"], "host_qemu_rss")
        self.assertEqual(report["overall_status"], "pass")

    def test_evaluate_fails_over_budget(self) -> None:
        parsed = MOD.parse_serial_log(SAMPLE_LOG_WITH_MEM)
        parsed["multi_user_guest_s"] = 45.0
        parsed["guest_mem_used_mib"] = 2048.0
        disk = {
            "path": "huge.img",
            "format": "raw",
            "file_apparent_bytes": 25 * 1024**3,
            "file_allocated_bytes": 25 * 1024**3,
            "virtual_size_bytes": 25 * 1024**3,
            "footprint_gib": 25.0,
            "allocated_mib": 25600.0,
        }
        report = MOD.evaluate_baseline(
            parsed_log=parsed,
            disk=disk,
            accel="kvm",
            mem_mb=4096,
            smp=4,
            runner="minipc-kvm",
        )
        self.assertEqual(report["overall_status"], "fail")
        self.assertEqual(report["checks"]["boot_time"]["status"], "fail")
        self.assertEqual(report["checks"]["idle_ram"]["status"], "fail")
        self.assertEqual(report["checks"]["disk_footprint"]["status"], "fail")

    def test_inspect_sparse_file_and_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-baseline-test-") as td:
            td_path = Path(td)
            log_path = td_path / "serial.log"
            log_path.write_text(SAMPLE_LOG_WITH_MEM, encoding="utf-8")

            img_path = td_path / "sparse.img"
            with open(img_path, "wb") as f:
                f.truncate(16 * 1024 * 1024)  # 16 MiB sparse raw image

            json_out = td_path / "report.json"
            summary_out = td_path / "summary.txt"

            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--from-log",
                    str(log_path),
                    "--disk-image",
                    str(img_path),
                    "--accel",
                    "kvm",
                    "--runner",
                    "unit-test",
                    "--json-out",
                    str(json_out),
                    "--summary-out",
                    str(summary_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
            data = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(data["overall_status"], "pass")
            self.assertEqual(data["metrics"]["disk_footprint"]["file_apparent_bytes"], 16 * 1024 * 1024)
            summary_text = summary_out.read_text(encoding="utf-8")
            self.assertIn("WCOS Hardware Baseline Summary (PASS)", summary_text)
            self.assertIn("4096 MiB RAM min / 64 GiB storage min", summary_text)


    def test_wcos_selftest_meminfo_emitter_matches_parser(self) -> None:
        selftest = Path(__file__).resolve().parents[2] / "systemd-image" / "guest" / "wcos-selftest"
        self.assertTrue(selftest.is_file(), f"missing {selftest}")
        # Syntax-check wcos-selftest with POSIX sh
        chk = subprocess.run(["sh", "-n", str(selftest)], capture_output=True, text=True, check=False)
        self.assertEqual(chk.returncode, 0, msg=chk.stderr)

        text = selftest.read_text(encoding="utf-8")
        self.assertIn("WCOS-BASELINE:", text)

        # Extract the exact awk program from wcos-selftest and run it on a synthetic /proc/meminfo
        import re as _re
        m = _re.search(r"awk\s+'([^']*WCOS-BASELINE:[^']*)'\s+/proc/meminfo", text, _re.S)
        self.assertIsNotNone(m, "could not locate WCOS-BASELINE awk snippet in wcos-selftest")
        awk_prog = m.group(1)

        fake_meminfo = (
            "MemTotal:        4096000 kB\n"
            "MemFree:         3584000 kB\n"
            "MemAvailable:    3840000 kB\n"
            "Buffers:           65536 kB\n"
        )
        proc = subprocess.run(
            ["awk", awk_prog],
            input=fake_meminfo,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        emitted_line = proc.stdout.strip()
        self.assertTrue(emitted_line.startswith("WCOS-BASELINE:"), msg=emitted_line)

        # Feed the emitted line inside a realistic dmesg-prefixed serial log into parse_serial_log
        log = (
            "[    5.000000] wcos-selftest[260]: WCOS-SELFTEST: multi-user.target=active\n"
            f"[    5.050000] wcos-selftest[260]: {emitted_line}\n"
            "[    6.100000] wcos-selftest[260]: WCOS-SELFTEST: boot-assessment entry=wcos-a.conf boot-complete=active bless=good\n"
        )
        parsed = MOD.parse_serial_log(log)
        self.assertEqual(parsed["guest_mem_source"], "guest_proc_meminfo")
        self.assertEqual(parsed["guest_mem_total_mib"], 4000.0)
        self.assertEqual(parsed["guest_mem_available_mib"], 3750.0)
        self.assertEqual(parsed["guest_mem_used_mib"], 250.0)
        self.assertEqual(parsed["guest_mem_free_mib"], 3500.0)

        # Verify guest /proc/meminfo takes precedence over host QEMU RSS fallback
        report = MOD.evaluate_baseline(
            parsed_log=parsed,
            disk={"path": "x.qcow2", "format": "qcow2", "file_apparent_bytes": 100, "file_allocated_bytes": 100,
                  "virtual_size_bytes": 2 * 1024**3, "footprint_gib": 2.0, "allocated_mib": 120.0},
            accel="kvm",
            mem_mb=4096,
            smp=4,
            runner="unit-test",
            live_stats={"wall_total_s": 8.0, "qemu_last_rss_mib": 600.0, "qemu_peak_rss_mib": 650.0},
        )
        self.assertEqual(report["metrics"]["idle_ram"]["source"], "guest_proc_meminfo")
        self.assertEqual(report["metrics"]["idle_ram"]["measured_mib"], 250.0)
        self.assertEqual(report["metrics"]["idle_ram"]["guest_mem_free_mib"], 3500.0)
        self.assertEqual(report["checks"]["idle_ram"]["status"], "pass")




class CompareBaselinesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cmp_path = os.path.join(os.path.dirname(__file__), "..", "compare-baselines.py")
        spec = importlib.util.spec_from_file_location("compare_baselines", cmp_path)
        cls.CMP = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.CMP)

    def _make_baseline(self, variant="systemd", runner="minipc-kvm", accel="kvm",
                       boot_s=6.5, ram_mib=110.0, disk_gib=1.627, alloc_mib=118.0):
        img = "wcos-wine.qcow2" if variant == "wine" else "wcos-systemd.qcow2"
        parsed = {
            "multi_user_guest_s": boot_s,
            "boot_complete_guest_s": boot_s + 1.5,
            "power_down_guest_s": boot_s + 3.0,
            "kernel_version": "7.3.9-wcos",
            "loader": "systemd-boot",
            "boot_entry": "wcos-a.conf",
            "bless_state": "good",
            "selftest_ok": True,
            "guest_mem_source": "guest_proc_meminfo",
            "guest_mem_total_mib": 2048.0,
            "guest_mem_available_mib": 2048.0 - ram_mib,
            "guest_mem_used_mib": ram_mib,
            "guest_mem_free_mib": 1800.0,
        }
        disk = {
            "path": f"/tmp/{img}",
            "format": "qcow2",
            "file_apparent_bytes": int(alloc_mib * 1024**2),
            "file_allocated_bytes": int(alloc_mib * 1024**2),
            "virtual_size_bytes": int(disk_gib * 1024**3),
            "footprint_gib": disk_gib,
            "allocated_mib": alloc_mib,
        }
        return MOD.evaluate_baseline(
            parsed_log=parsed,
            disk=disk,
            accel=accel,
            mem_mb=2048,
            smp=4,
            runner=runner,
            live_stats={"wall_total_s": boot_s + 2.0, "qemu_last_rss_mib": 300.0, "qemu_peak_rss_mib": 320.0},
        )

    def test_compare_renders_table_and_deltas(self):
        with tempfile.TemporaryDirectory() as td:
            p1 = os.path.join(td, "sys.json")
            p2 = os.path.join(td, "wine.json")
            with open(p1, "w") as f:
                json.dump(self._make_baseline("systemd", "minipc-kvm", "kvm", 5.0, 105.0, 1.627, 118.0), f)
            with open(p2, "w") as f:
                json.dump(self._make_baseline("wine", "minipc-kvm", "kvm", 6.25, 108.5, 2.877, 447.0), f)
            entries = [self.CMP.load_entry(p1), self.CMP.load_entry(p2)]
            md = self.CMP.render_report(entries)
            self.assertIn("| systemd (minipc-kvm/kvm) |", md)
            self.assertIn("| wine (minipc-kvm/kvm) |", md)
            self.assertIn("5.000 s (6.500 s complete) [PASS]", md)
            self.assertIn("boot `+1.250 s`, idle RAM `+3.5 MiB`, disk `+1.250 GiB` virtual (`+329.0 MiB` allocated)", md)

    def test_compare_tcg_info_vs_kvm_fail_gate(self):
        with tempfile.TemporaryDirectory() as td:
            p_tcg = os.path.join(td, "tcg.json")
            p_kvm = os.path.join(td, "kvm.json")
            with open(p_tcg, "w") as f:
                json.dump(self._make_baseline("systemd", "box", "tcg", 45.0, 104.0), f)
            with open(p_kvm, "w") as f:
                json.dump(self._make_baseline("systemd", "minipc-kvm", "kvm", 35.0, 104.0), f)
            entries = [self.CMP.load_entry(p_tcg), self.CMP.load_entry(p_kvm)]
            md = self.CMP.render_report(entries)
            self.assertIn("45.000 s (46.500 s complete) [INFO]", md)
            self.assertIn("35.000 s (36.500 s complete) [FAIL]", md)
            self.assertIn("| **FAIL** |", md)

    def test_compare_out_and_check_cli(self):
        with tempfile.TemporaryDirectory() as td:
            p1 = os.path.join(td, "sys.json")
            out = os.path.join(td, "report.md")
            with open(p1, "w") as f:
                json.dump(self._make_baseline("systemd", "box", "tcg", 11.4, 103.7), f)
            rc = self.CMP.main([f"Box Base={p1}", "--out", out])
            self.assertEqual(rc, 0)
            self.assertIn("| Box Base |", Path(out).read_text(encoding="utf-8"))
            self.assertEqual(self.CMP.main([f"Box Base={p1}", "--check", out]), 0)
            # Mutate report -> --check must fail with exit 1
            with open(out, "a") as f:
                f.write("\nstale line\n")
            self.assertEqual(self.CMP.main([f"Box Base={p1}", "--check", out]), 1)

    def test_compare_rejects_bad_schema(self):
        with tempfile.TemporaryDirectory() as td:
            bad = os.path.join(td, "bad.json")
            with open(bad, "w") as f:
                json.dump({"schema_version": "wrong.v0"}, f)
            with self.assertRaises(ValueError):
                self.CMP.load_entry(bad)


if __name__ == "__main__":
    suite = unittest.TestSuite([
        unittest.defaultTestLoader.loadTestsFromTestCase(HardwareBaselineTests),
        unittest.defaultTestLoader.loadTestsFromTestCase(CompareBaselinesTests),
    ])
    runner = unittest.TextTestRunner(verbosity=1)
    res = runner.run(suite)
    passed = res.testsRun - len(res.failures) - len(res.errors)
    failed = len(res.failures) + len(res.errors)
    print(f"test_hardware_baseline: {passed} passed, {failed} failed")
    raise SystemExit(0 if res.wasSuccessful() else 1)
