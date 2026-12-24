#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Unit tests for kernel/baseline/phase6_constrained_tuning.py."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

BASELINE_DIR = Path(__file__).resolve().parents[1]
if str(BASELINE_DIR) not in sys.path:
    sys.path.insert(0, str(BASELINE_DIR))

import phase6_constrained_tuning as p6  # noqa: E402

SAMPLE_BEFORE_LOG = """\
Booting from ROM..\x1bc\x1b[?7l\x1b[2J[    0.000000] Linux version 7.3.9-wcos
BENCH-META: mode[    4.595077] scsi 2:0:0:0: CD-ROM QEMU
=before uptime_s[    4.935757] input: Mouse
=3.46 mem_total_[    5.076318] sr 2:0:0:0: sr0
kb=987728 mem_avail_kb=949228 mem_used_kb=38500
BENCH-PREFIX: mode=before elapsed_ms=10308
BENCH-APP: mode=before app=7zip-7zr-26.06 rc=0 elapsed_ms=283
BENCH-APP: mode=before app=sqlite-tools-3.55.0 rc=0 elapsed_ms=52
BENCH-POST: mode=before mem_avail_post_kb=864112
BENCH-DONE: mode=before rc=0
"""

SAMPLE_AFTER_LOG = """\
Booting from ROM..\x1bc\x1b[?7l\x1b[2JBENCH-META: mode=after uptime_s=0.76 mem_total_kb=987728 mem_avail_kb=949228 mem_used_kb=38500 cpu=Intel Xeon E312xx (Sandy Bridge)
BENCH-PREFIX: mode=after elapsed_ms=192
BENCH-APP: mode=after app=7zip-7zr-26.06 rc=0 elapsed_ms=425
BENCH-APP: mode=after app=sqlite-tools-3.55.0 rc=0 elapsed_ms=65
BENCH-POST: mode=after mem_avail_post_kb=829152
BENCH-DONE: mode=after rc=0
"""


class TestPhase6ConstrainedTuning(unittest.TestCase):
    def test_parse_handles_interleaved_dmesg_and_seabios_ansi(self) -> None:
        before = p6.parse_bench_log(SAMPLE_BEFORE_LOG)
        self.assertEqual(before["mode"], "before")
        self.assertAlmostEqual(before["boot_uptime_s"], 3.46)
        self.assertEqual(before["prefix_init_ms"], 10308)
        self.assertEqual(before["apps"]["7zip-7zr-26.06"]["elapsed_ms"], 283)
        self.assertEqual(before["mem_avail_post_kb"], 864112)
        self.assertEqual(before["done_rc"], 0)

        after = p6.parse_bench_log(SAMPLE_AFTER_LOG)
        self.assertEqual(after["mode"], "after")
        self.assertAlmostEqual(after["boot_uptime_s"], 0.76)
        self.assertEqual(after["mem_used_pre_kb"], 38500)
        self.assertEqual(after["prefix_init_ms"], 192)
        self.assertEqual(after["done_rc"], 0)

    def test_build_report_and_cli_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "wall_times.txt").write_text(
                "sandybridge-1024m-before SandyBridge 2 1024 before 0 23386\n"
                "sandybridge-1024m-after SandyBridge 2 1024 after 0 4929\n",
                encoding="utf-8",
            )
            (d / "sandybridge-1024m-before.log").write_text(SAMPLE_BEFORE_LOG, encoding="utf-8")
            (d / "sandybridge-1024m-after.log").write_text(SAMPLE_AFTER_LOG, encoding="utf-8")
            out_json = d / "report.json"

            rc = p6.main(["--baseline-dir", str(d), "--out", str(out_json)])
            self.assertEqual(rc, 0)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data["schema"], p6.SCHEMA_VERSION)
            self.assertTrue(data["all_profiles_passed"])
            self.assertEqual(len(data["profiles"]), 1)
            prof = data["profiles"][0]
            self.assertEqual(prof["profile"], "sandybridge-2vcpu-1024mib")
            self.assertAlmostEqual(prof["boot_uptime_s"]["speedup_x"], 4.55)
            self.assertAlmostEqual(prof["prefix_init_ms"]["speedup_x"], 53.69)
            self.assertAlmostEqual(prof["wall_ms"]["speedup_x"], 4.74)
            self.assertEqual(data["tuning_profile"]["sysctl"]["vm.swappiness"], 10)

    def test_report_fails_closed_on_nonzero_app_rc(self) -> None:
        bad_after = SAMPLE_AFTER_LOG.replace("app=jq-1.8.2", "app=jq-1.8.2").replace(
            "app=sqlite-tools-3.55.0 rc=0", "app=sqlite-tools-3.55.0 rc=1"
        )
        comp = p6.compare_pair(
            p6.parse_bench_log(SAMPLE_BEFORE_LOG),
            p6.parse_bench_log(bad_after),
            profile_name="sandybridge-2vcpu-1024mib",
            cpu_model="SandyBridge",
            vcpus=2,
            ram_mib=1024,
        )
        self.assertFalse(comp["all_apps_passed"])

    def test_malformed_wall_times_raises(self) -> None:
        with self.assertRaises(ValueError):
            p6.parse_wall_times("only-two columns\n")


if __name__ == "__main__":
    unittest.main()
