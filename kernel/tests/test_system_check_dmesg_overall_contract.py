# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for overall status when the kernel log is unavailable."""
from __future__ import annotations

import copy
import importlib.util
import json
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


BASE = load("dmesg_overall_fixture", ROOT / "kernel/tests/test_system_check_dmesg_availability_contract.py")
SC = BASE.SC
CMP = BASE.CMP


class SystemCheckDmesgOverallContract(unittest.TestCase):
    def setUp(self):
        self.f = BASE.SystemCheckDmesgAvailabilityContract()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def generate(self, kind, other="pass"):
        original = SC._derive_report_overall_status

        def controlled(checks, dmesg):
            for name, check in checks.items():
                if name != "dmesg_errors":
                    check["status"] = "pass"
            checks["hw_preflight"]["status"] = other
            return original(checks, dmesg)

        with mock.patch.object(SC, "_derive_report_overall_status", side_effect=controlled):
            if kind == "unavailable":
                result = self.f.run_live(returncode=1)
            elif kind == "missing":
                result = self.f.run_live(side_effect=FileNotFoundError("synthetic missing command"))
            elif kind == "collected":
                result = self.f.run_live(stdout="")
            elif kind == "truncated":
                result = self.f.run_live(stdout="\n".join(
                    f"synthetic unrelated error {i}" for i in range(81)
                ))
            elif kind == "disabled":
                self.f.f.run_check([])
                root = self.f.f.f.root
                result = SC.run_system_check(
                    out_dir=root / "output", usb_mounts=(), media_roots=(), desktop_dir=root,
                    tmp_dir=root, timestamp_utc="20261227T140000Z",
                    sysfs_root=self.f.f.f.sysfs, proc_root=root / "proc",
                    dev_root=self.f.f.f.dev, firmware_root=root / "firmware",
                    allow_live_dmesg=False,
                )
            else:
                raise AssertionError(kind)
        bundle = Path(result["bundle_dir"])
        saved = json.loads((bundle / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(result["overall_status"], saved["overall_status"])
        self.assertEqual(result["report"]["overall_status"], saved["overall_status"])
        summary = (bundle / "summary.txt").read_text(encoding="utf-8")
        self.assertIn(f"Overall Status: {saved['overall_status'].upper()}", summary)
        return saved

    def compare(self, before, after):
        a = CMP.validate(copy.deepcopy(before), "before report")
        b = CMP.validate(copy.deepcopy(after), "after report")
        result = CMP.compare(a, b)
        self.assertIsInstance(CMP.render_text(result, CMP.Scrubber([a, b])), str)
        return result

    def test_unavailable_log_warns_overall(self):
        for kind in ("unavailable", "missing"):
            with self.subTest(kind=kind):
                report = self.generate(kind)
                self.assertEqual(report["overall_status"], "warn")
                self.assertEqual(report["checks"]["dmesg_errors"]["status"], "skip")
                self.assertEqual(report["details"]["dmesg_errors"]["collection"], "unavailable")
                self.compare(report, report)

    def test_other_failures_take_precedence(self):
        failed = self.generate("unavailable", other="fail")
        self.assertEqual(failed["overall_status"], "fail")
        self.compare(failed, failed)
        warned = self.generate("unavailable", other="warn")
        self.assertEqual(warned["overall_status"], "warn")
        self.compare(warned, warned)

    def test_disabled_truncated_and_collected_logs_keep_previous_behavior(self):
        for kind, collection in (
            ("disabled", "disabled"),
            ("truncated", "collected"),
            ("collected", "collected"),
        ):
            with self.subTest(kind=kind):
                report = self.generate(kind)
                self.assertEqual(report["overall_status"], "pass")
                self.assertEqual(report["details"]["dmesg_errors"]["collection"], collection)
                if kind == "truncated":
                    self.assertTrue(report["details"]["dmesg_errors"]["truncation"]["truncated"])
                    self.assertIn("truncated", report["checks"]["dmesg_errors"]["summary"])
                self.compare(report, report)
                invalid = copy.deepcopy(report)
                invalid["overall_status"] = "warn"
                with self.assertRaises(CMP.CompareError):
                    CMP.validate(invalid, "report")

        self.assertEqual(self.generate("disabled", other="fail")["overall_status"], "fail")

    def test_comparison_accepts_older_reports_and_rejects_inconsistency(self):
        current = self.generate("unavailable")
        clean = self.generate("collected")

        previous = copy.deepcopy(current)
        previous["overall_status"] = "pass"

        oldest = copy.deepcopy(previous)
        del oldest["details"]["dmesg_errors"]["collection"]
        del oldest["details"]["dmesg_errors"]["truncation"]
        oldest["details"]["dmesg_errors"]["status"] = "pass"
        oldest["checks"]["dmesg_errors"] = {
            "status": "pass", "summary": "source=unavailable, error_lines=0",
        }

        for old in (previous, oldest):
            original = copy.deepcopy(old)
            self.compare(old, current)
            self.compare(current, old)
            self.compare(old, clean)
            self.assertEqual(old, original)

        result = self.compare(clean, current)
        self.assertEqual(result["overall_status"]["before"], "pass")
        self.assertEqual(result["overall_status"]["after"], "warn")

        invalid = copy.deepcopy(current)
        invalid["overall_status"] = "fail"
        with self.assertRaises(CMP.CompareError):
            CMP.validate(invalid, "report")

        failed = self.generate("unavailable", other="fail")
        failed["overall_status"] = "warn"
        with self.assertRaises(CMP.CompareError):
            CMP.validate(failed, "report")


if __name__ == "__main__":
    unittest.main()
