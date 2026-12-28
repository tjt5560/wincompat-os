# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for unavailable, disabled, and truncated kernel logs."""
from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


BASE = load("dmesg_availability_fixture", ROOT / "kernel/tests/test_system_check_storage_dmesg_contract.py")
SC = BASE.SC
CMP = load("dmesg_availability_compare", ROOT / "kernel/systemd-image/wcos_system_check_compare.py")


class SystemCheckDmesgAvailabilityContract(unittest.TestCase):
    def setUp(self):
        self.f = BASE.SystemCheckStorageDmesgContract()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def run_live(self, **kwargs):
        root = self.f.f.root
        for name in ("proc", "firmware", "output"):
            (root / name).mkdir(exist_ok=True)
        (root / "proc/modules").write_text("", encoding="utf-8")
        self.f.counter += 1
        original = subprocess.run

        def fake(args, *rest, **options):
            if isinstance(args, (list, tuple)) and args and args[0] == "dmesg":
                if "side_effect" in kwargs:
                    raise kwargs["side_effect"]
                return subprocess.CompletedProcess(
                    args, kwargs.get("returncode", 0),
                    stdout=kwargs.get("stdout", ""), stderr="PrivateFailureDetails",
                )
            return original(args, *rest, **options)

        with mock.patch.object(SC.subprocess, "run", side_effect=fake):
            return SC.run_system_check(
                out_dir=root / "output", usb_mounts=(), media_roots=(), desktop_dir=root,
                tmp_dir=root, timestamp_utc=f"20261227T1200{self.f.counter:02d}Z",
                sysfs_root=self.f.f.sysfs, proc_root=root / "proc", dev_root=self.f.f.dev,
                firmware_root=root / "firmware", allow_live_dmesg=True,
            )

    def compare(self, before, after):
        a = CMP.validate(copy.deepcopy(before), "before report")
        b = CMP.validate(copy.deepcopy(after), "after report")
        result = CMP.compare(a, b)
        self.assertIsInstance(CMP.render_text(result, CMP.Scrubber([a, b])), str)
        return result

    def test_unavailable_live_logs_are_not_passing(self):
        failures = [
            {"returncode": 1},
            {"side_effect": FileNotFoundError("synthetic missing command")},
            {"side_effect": PermissionError("synthetic denial")},
            {"side_effect": subprocess.TimeoutExpired("dmesg", 5)},
        ]
        for failure in failures:
            with self.subTest(failure=str(failure)):
                with mock.patch.object(SC.subprocess, "run") as run:
                    if "side_effect" in failure:
                        run.side_effect = failure["side_effect"]
                    else:
                        run.return_value = subprocess.CompletedProcess([], 1, stdout="", stderr="")
                    info = SC.inspect_dmesg_errors(allow_live_dmesg=True)
                self.assertEqual(info["status"], "skip")
                self.assertEqual(info["source"], "unavailable")
                self.assertEqual(info["collection"], "unavailable")
                self.assertIsNone(info["truncation"])

        result = self.run_live(returncode=1)
        bundle = Path(result["bundle_dir"])
        saved = json.loads((bundle / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["checks"]["dmesg_errors"]["status"], "skip")
        self.assertEqual(saved["details"]["dmesg_errors"]["collection"], "unavailable")
        text = (bundle / "summary.txt").read_text(encoding="utf-8")
        self.assertIn("[SKIP] dmesg_errors:", text)
        self.assertIn("kernel log unavailable or unreadable", text)
        self.assertNotIn("PrivateFailureDetails", json.dumps(saved) + text)

    def test_disabled_log_is_distinct_and_explicit_file_still_works(self):
        with mock.patch.object(SC.subprocess, "run", side_effect=AssertionError("unexpected command")):
            info = SC.inspect_dmesg_errors(allow_live_dmesg=False)
        self.assertEqual(info["status"], "skip")
        self.assertEqual(info["source"], "none")
        self.assertEqual(info["collection"], "disabled")
        self.assertIsNone(info["truncation"])

        self.f.run_check([])
        root = self.f.f.root
        result = SC.run_system_check(
            out_dir=root / "output", usb_mounts=(), media_roots=(), desktop_dir=root,
            tmp_dir=root, timestamp_utc="20261227T130000Z",
            sysfs_root=self.f.f.sysfs, proc_root=root / "proc", dev_root=self.f.f.dev,
            firmware_root=root / "firmware", allow_live_dmesg=False,
        )
        report = result["report"]
        self.assertEqual(report["checks"]["dmesg_errors"]["status"], "skip")
        self.assertIn("--no-live-dmesg", report["checks"]["dmesg_errors"]["summary"])
        self.assertNotIn("unavailable", report["checks"]["dmesg_errors"]["summary"])

        self.f.log.write_text("", encoding="utf-8")
        with mock.patch.object(SC.subprocess, "run", side_effect=AssertionError("unexpected command")):
            explicit = SC.inspect_dmesg_errors(dmesg_file=self.f.log, allow_live_dmesg=False)
        self.assertEqual(explicit["status"], "pass")
        self.assertEqual(explicit["collection"], "collected")

    def test_readable_empty_logs_pass(self):
        for info in (self.f.inspect([]), self.run_live(stdout="")["report"]["details"]["dmesg_errors"]):
            self.assertEqual(info["status"], "pass")
            self.assertEqual(info["collection"], "collected")
            self.assertEqual(info["truncation"], {
                "truncated": False,
                "line_limit_exceeded": False,
                "omitted_line_count": 0,
                "category_limit_exceeded": False,
                "omitted_by_category": {},
            })

    def test_exact_limits_and_blank_lines_are_not_truncation(self):
        categories = ["amdgpu", "iwlwifi", "bluetooth", "audio"]
        lines = [f"{category} synthetic error {i}" for category in categories for i in range(20)]
        info = self.f.inspect(lines + ["", "   "])
        self.assertEqual(info["error_line_count"], 80)
        self.assertFalse(info["truncation"]["truncated"])
        self.assertEqual(info["status"], "warn")

    def test_records_global_and_category_truncation_separately(self):
        categories = ["amdgpu", "iwlwifi", "bluetooth", "audio"]
        lines = [f"{category} synthetic error {i}" for category in categories for i in range(20)]
        info = self.f.inspect(lines + ["", "EXT4-fs error (device sda1): bad inode", "another error", ""])
        self.assertEqual(info["error_line_count"], 80)
        self.assertEqual(info["truncation"], {
            "truncated": True,
            "line_limit_exceeded": True,
            "omitted_line_count": 2,
            "category_limit_exceeded": False,
            "omitted_by_category": {},
        })

        info = self.f.inspect(
            [f"amdgpu synthetic error {i}" for i in range(23)]
            + [f"synthetic unrelated error {i}" for i in range(22)]
        )
        self.assertEqual(len(info["by_subsystem"]["gpu"]), 20)
        self.assertEqual(len(info["other_errors"]), 20)
        self.assertEqual(info["truncation"], {
            "truncated": True,
            "line_limit_exceeded": False,
            "omitted_line_count": 0,
            "category_limit_exceeded": True,
            "omitted_by_category": {"gpu": 3, "other_errors": 2},
        })

    def test_saved_truncated_report_is_scrubbed_and_summarized(self):
        lines = [
            f"amdgpu synthetic error {i} serial=PrivateSerial123 /home/privateperson/file"
            for i in range(82)
        ]
        result = self.f.run_check(lines)
        bundle = Path(result["bundle_dir"])
        saved = json.loads((bundle / "report.json").read_text(encoding="utf-8"))
        text = (bundle / "summary.txt").read_text(encoding="utf-8")
        info = saved["details"]["dmesg_errors"]
        self.assertEqual(saved["checks"]["dmesg_errors"]["status"], "warn")
        self.assertEqual(len(info["by_subsystem"]["gpu"]), 20)
        self.assertEqual(info["truncation"]["omitted_line_count"], 2)
        self.assertEqual(info["truncation"]["omitted_by_category"], {"gpu": 60})
        self.assertIn("2 line(s) beyond the 80-line limit", text)
        self.assertIn("gpu=60", text)
        encoded = json.dumps(saved) + text
        for value in ("PrivateSerial123", "privateperson"):
            self.assertNotIn(value, encoded)

    def test_comparison_reads_new_and_older_reports(self):
        clean = self.f.run_check([])["report"]
        truncated = self.f.run_check([f"amdgpu synthetic error {i}" for i in range(21)])["report"]
        unavailable = self.run_live(returncode=1)["report"]

        older = copy.deepcopy(clean)
        del older["details"]["dmesg_errors"]["collection"]
        del older["details"]["dmesg_errors"]["truncation"]
        older_unavailable = copy.deepcopy(unavailable)
        del older_unavailable["details"]["dmesg_errors"]["collection"]
        del older_unavailable["details"]["dmesg_errors"]["truncation"]
        older_unavailable["details"]["dmesg_errors"]["status"] = "pass"
        older_unavailable["checks"]["dmesg_errors"] = {
            "status": "pass", "summary": "source=unavailable, error_lines=0",
        }
        older_unavailable["overall_status"] = SC._derive_overall_status(older_unavailable["checks"])

        for before, after in (
            (older, clean), (clean, older), (older, older),
            (older, truncated), (older_unavailable, unavailable),
            (unavailable, clean), (clean, unavailable),
        ):
            original = copy.deepcopy((before, after))
            self.compare(before, after)
            self.assertEqual((before, after), original)

        result = self.compare(unavailable, clean)
        self.assertEqual(result["checks"]["dmesg_errors"]["change"], "unknown")
        self.assertEqual(result["firmware"]["fields"]["firmware_errors"]["change"], "unknown")
        result = self.compare(older_unavailable, clean)
        self.assertEqual(result["firmware"]["fields"]["firmware_errors"]["change"], "unknown")
        SC.render_summary_text(older, bundle_dir_display="synthetic-bundle")


if __name__ == "__main__":
    unittest.main()
