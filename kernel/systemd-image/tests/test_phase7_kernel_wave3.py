#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 7 Kernel Wave 3 (P7-28 file history + P7-31 sleep check)."""
from __future__ import annotations

import ast
import json
import pathlib
import py_compile
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
FH_CLI = ROOT / "kernel" / "systemd-image" / "wcos_file_history.py"
SLEEP_CLI = ROOT / "kernel" / "systemd-image" / "wcos_sleep_check.py"

FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "urllib3",
    "http",
    "requests",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "httpx",
    "aiohttp",
}


class TestPhase7KernelWave3(unittest.TestCase):
    def test_file_history_snapshot_dedup_timeline_restore_and_tamper_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            data = base / "wcos-data-home"
            backup = base / "external-backup"
            (data / "Documents").mkdir(parents=True)
            doc = data / "Documents" / "budget.txt"
            photo = data / "Documents" / "unchanged.txt"
            doc.write_text("v1 budget\n", encoding="utf-8")
            photo.write_text("same forever\n", encoding="utf-8")

            # Snapshot 1
            r1 = subprocess.run(
                [sys.executable, str(FH_CLI), "--data-root", str(data), "--backup-root", str(backup),
                 "--json", "snapshot", "--label", "hour-1", "--max-snapshots", "2"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            s1 = json.loads(r1.stdout)
            self.assertTrue(s1["ok"])
            self.assertEqual(s1["file_count"], 2)
            self.assertEqual(s1["copied_files"], 2)

            # Modify doc, leave photo unchanged -> Snapshot 2 deduplicates photo
            doc.write_text("v2 edited budget\n", encoding="utf-8")
            r2 = subprocess.run(
                [sys.executable, str(FH_CLI), "--data-root", str(data), "--backup-root", str(backup),
                 "--json", "snapshot", "--label", "hour-2", "--max-snapshots", "2"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)
            s2 = json.loads(r2.stdout)
            self.assertEqual(s2["deduplicated_files"], 1)
            self.assertEqual(s2["copied_files"], 1)

            # Timeline for budget.txt shows 2 versions
            tl = subprocess.run(
                [sys.executable, str(FH_CLI), "--data-root", str(data), "--backup-root", str(backup),
                 "--json", "timeline", "--path", "Documents/budget.txt"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(tl.returncode, 0, tl.stderr)
            tl_data = json.loads(tl.stdout)
            self.assertEqual(len(tl_data["entries"]), 2)
            self.assertFalse(tl_data["telemetry_enabled"])

            # Restore v1 over v2
            res = subprocess.run(
                [sys.executable, str(FH_CLI), "--data-root", str(data), "--backup-root", str(backup),
                 "--json", "restore", "--snapshot", s1["snapshot_id"], "--path", "Documents/budget.txt"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(doc.read_text(encoding="utf-8"), "v1 budget\n")

            # Tamper with snapshot 1 file -> restore fails closed
            snap1_file = backup / "snapshots" / s1["snapshot_id"] / "files" / "Documents" / "budget.txt"
            snap1_file.write_text("tampered\n", encoding="utf-8")
            bad_res = subprocess.run(
                [sys.executable, str(FH_CLI), "--data-root", str(data), "--backup-root", str(backup),
                 "--json", "restore", "--snapshot", s1["snapshot_id"], "--path", "Documents/budget.txt"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(bad_res.returncode, 1)
            self.assertIn("integrity check failed", json.loads(bad_res.stdout)["error"])

    def test_file_history_rejects_system_roots_and_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            backup = pathlib.Path(td) / "backup"
            r = subprocess.run(
                [sys.executable, str(FH_CLI), "--data-root", "/etc", "--backup-root", str(backup),
                 "--json", "snapshot"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r.returncode, 1)
            self.assertIn("protected system root", json.loads(r.stdout)["error"])

            data = pathlib.Path(td) / "home"
            data.mkdir()
            r2 = subprocess.run(
                [sys.executable, str(FH_CLI), "--data-root", str(data), "--backup-root", str(backup),
                 "--json", "timeline", "--path", "../etc/passwd"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r2.returncode, 1)
            self.assertIn("unsafe relative path", json.loads(r2.stdout)["error"])

    def test_sleep_check_probe_and_cycle_evaluation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sysfs = pathlib.Path(td) / "sys"
            (sysfs / "power" / "suspend_stats").mkdir(parents=True)
            (sysfs / "firmware" / "acpi").mkdir(parents=True)
            (sysfs / "devices" / "system" / "cpu" / "cpuidle").mkdir(parents=True)

            (sysfs / "power" / "state").write_text("freeze mem disk\n", encoding="utf-8")
            (sysfs / "power" / "mem_sleep").write_text("[s2idle] deep\n", encoding="utf-8")
            (sysfs / "firmware" / "acpi" / "pm_profile").write_text("2\n", encoding="utf-8")
            (sysfs / "power" / "suspend_stats" / "success").write_text("5\n", encoding="utf-8")
            (sysfs / "power" / "suspend_stats" / "fail").write_text("0\n", encoding="utf-8")
            (sysfs / "devices" / "system" / "cpu" / "cpuidle" / "low_power_idle_system_residency_us").write_text(
                "42000000\n", encoding="utf-8"
            )

            p = subprocess.run(
                [sys.executable, str(SLEEP_CLI), "--sysfs-root", str(sysfs), "--json", "probe"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            pdata = json.loads(p.stdout)
            self.assertEqual(pdata["status"], "ready")
            self.assertEqual(pdata["recommended_mode"], "s2idle")
            self.assertEqual(pdata["pm_profile"], "mobile")
            self.assertFalse(pdata["telemetry_enabled"])

            # Healthy sleep cycle
            ev_ok = subprocess.run(
                [sys.executable, str(SLEEP_CLI), "--json", "evaluate-cycle",
                 "--mode", "s2idle", "--before-pct", "80", "--after-pct", "79",
                 "--duration-sec", "3600", "--resume-ms", "1200",
                 "--s0ix-before-us", "1000", "--s0ix-after-us", "3500000000"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(ev_ok.returncode, 0, ev_ok.stderr)
            self.assertEqual(json.loads(ev_ok.stdout)["verdict"], "pass")

            # High drain + zero S0ix residency -> warn
            ev_warn = subprocess.run(
                [sys.executable, str(SLEEP_CLI), "--json", "evaluate-cycle",
                 "--mode", "s2idle", "--before-pct", "80", "--after-pct", "74",
                 "--duration-sec", "3600", "--resume-ms", "6200",
                 "--s0ix-before-us", "1000", "--s0ix-after-us", "1000"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(ev_warn.returncode, 0, ev_warn.stderr)
            wdata = json.loads(ev_warn.stdout)
            self.assertEqual(wdata["verdict"], "warn")
            self.assertEqual(len(wdata["issues"]), 3)

    def test_spdx_py_compile_and_zero_network_ast(self) -> None:
        for p in (FH_CLI, SLEEP_CLI, pathlib.Path(__file__).resolve()):
            src = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300])
            py_compile.compile(str(p), doraise=True)
            tree = ast.parse(src, filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".", 1)[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".", 1)[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
