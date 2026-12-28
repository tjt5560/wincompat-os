#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: security hardware diagnostics through System Check and saved comparisons."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "hardware_comparison_fixture",
    ROOT / "kernel/tests/test_system_check_hardware_diagnostics_contract.py")
FIXTURE = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = FIXTURE
spec.loader.exec_module(FIXTURE)

GOOD = {
    "address_space_randomization": ("proc/sys/kernel/randomize_va_space", "2"),
    "kernel_pointer_restriction": ("proc/sys/kernel/kptr_restrict", "2"),
    "ptrace_restriction": ("proc/sys/kernel/yama/ptrace_scope", "1"),
    "kernel_lockdown": ("sys/kernel/security/lockdown", "none [integrity] confidentiality"),
    "cpu_vulnerabilities": ("sys/devices/system/cpu/vulnerabilities/meltdown",
                            "Mitigation: SyntheticCpuDetail"),
}
WEAK = {
    "address_space_randomization": "0",
    "kernel_pointer_restriction": "0",
    "ptrace_restriction": "0",
    "kernel_lockdown": "[none] integrity confidentiality",
    "cpu_vulnerabilities": "Vulnerable: SyntheticCpuDetail",
}

WRAPPER = """
import importlib.util, json, runpy, sys
sys.dont_write_bytecode = True
SOURCE = {source!r}
LOG = {log!r}

if __name__ == "__main__":
    sys.argv[0] = SOURCE
    runpy.run_path(SOURCE, run_name="__main__")
else:
    spec = importlib.util.spec_from_file_location("recorded_security_system_check", SOURCE)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)

    def check_hardware_diagnostics(root=None):
        result = module.check_hardware_diagnostics(root)
        with open(LOG, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({{"root": None if root is None else str(root),
                                     "result": result}}) + "\\n")
        return result
"""


class SystemCheckHardwareComparisonIntegrationContract(unittest.TestCase):
    def setUp(self):
        self.f = FIXTURE.SystemCheckHardwareDiagnosticsContract(
            "test_default_report_does_not_collect_hardware_diagnostics")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.hardware = self.f.root / "synthetic-hardware"
        self.hardware.mkdir()
        self.log = self.f.root / "collections.jsonl"
        self.security = self.f.root / "recorded_security.py"
        self.security.write_text(
            WRAPPER.format(source=str(FIXTURE.SECURITY), log=str(self.log)),
            encoding="utf-8")
        self.configure()

    def configure(self, weak=()):
        for name, (relative, value) in GOOD.items():
            path = self.hardware / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists():
                path.chmod(0o644)
            path.write_text((WEAK[name] if name in weak else value) + "\n", encoding="utf-8")
            path.chmod(0o644)

    def collections(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def collect(self, enabled=True):
        before = len(self.collections())
        extra = ("--hardware-diagnostics", "--hardware-root", str(self.hardware)) if enabled else ()
        report, bundle = self.f.report(*extra, security=self.security)
        calls = self.collections()[before:]
        if enabled:
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0]["root"], str(self.hardware))
            self.assertEqual(report["hardware_diagnostics"], calls[0]["result"])
        else:
            self.assertEqual(calls, [])
            self.assertNotIn("hardware_diagnostics", report)
        return bundle

    @staticmethod
    def saved(bundle):
        return json.loads((bundle / "report.json").read_text(encoding="utf-8"))

    def compare(self, before, after):
        paths = [bundle / "report.json" for bundle in (before, after)]
        original = [path.read_bytes() for path in paths]
        collected = self.collections()
        outputs = []
        for fmt in ("json", "text"):
            result = subprocess.run(
                [sys.executable, "-B", "-W", "error::ResourceWarning", str(FIXTURE.COMPARE),
                 "--before", str(paths[0]), "--after", str(paths[1]), "--format", fmt],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            outputs.append(json.loads(result.stdout) if fmt == "json" else result.stdout)
        self.assertEqual([path.read_bytes() for path in paths], original)
        self.assertEqual(self.collections(), collected)
        return outputs

    def assert_hardware(self, bundle, status):
        report = self.saved(bundle)
        hardware = report["hardware_diagnostics"]
        self.assertEqual(hardware["schema"], "wcos.security_hardware_diagnostics.v1")
        self.assertEqual(hardware["status"], status)
        self.assertIn(f"Hardware Security Diagnostics: {status.upper()}",
                      (bundle / "summary.txt").read_text(encoding="utf-8"))
        for private in (str(self.hardware), "SyntheticCpuDetail"):
            self.assertNotIn(private, json.dumps(hardware))
        return {check["id"]: check for check in hardware["checks"]}

    def test_regression_and_improvement_between_saved_reports(self):
        good = self.collect()
        self.assert_hardware(good, "pass")
        self.configure(weak=("kernel_lockdown",))
        partial = self.collect()
        self.assert_hardware(partial, "warn")
        self.configure(weak=tuple(GOOD))
        weak = self.collect()
        checks = self.assert_hardware(weak, "warn")
        self.assertEqual({name: c["status"] for name, c in checks.items()},
                         {name: "warn" for name in GOOD})

        comparison, text = self.compare(good, partial)
        hw = comparison["hardware_diagnostics"]
        self.assertEqual((hw["change"], hw["before_status"], hw["after_status"]),
                         ("regressed", "pass", "warn"))
        self.assertEqual(hw["checks"]["kernel_lockdown"]["before"]["value"], "integrity")
        self.assertEqual(hw["checks"]["kernel_lockdown"]["after"]["value"], "none")
        for name in GOOD:
            self.assertEqual(hw["checks"][name]["change"],
                             "regressed" if name == "kernel_lockdown" else "unchanged")
        self.assertIn("Hardware security diagnostics: regressed (pass -> warn)", text)

        for before, after, change, statuses in (
            (good, weak, "regressed", ("pass", "warn")),
            (weak, good, "improved", ("warn", "pass")),
        ):
            with self.subTest(change=change):
                comparison, text = self.compare(before, after)
                hw = comparison["hardware_diagnostics"]
                self.assertEqual(hw["change"], change)
                self.assertEqual((hw["before_status"], hw["after_status"]), statuses)
                self.assertEqual(set(hw["checks"]), set(GOOD))
                self.assertEqual({c["change"] for c in hw["checks"].values()}, {change})
                self.assertIn(
                    f"Hardware security diagnostics: {change} ({statuses[0]} -> {statuses[1]})",
                    text)

        self.configure()
        restored = self.collect()
        comparison, _ = self.compare(good, restored)
        self.assertEqual(comparison["hardware_diagnostics"]["change"], "unchanged")

    def test_default_and_older_reports_do_not_collect_or_assume_diagnostics(self):
        default = self.collect(enabled=False)
        self.assertEqual(self.collections(), [])
        self.assertNotIn("Hardware Security Diagnostics",
                         (default / "summary.txt").read_text(encoding="utf-8"))
        good = self.collect()

        first, second = self.saved(default), self.saved(good)
        del second["hardware_diagnostics"]
        # Only the output directory differs between these fixed-input runs.
        self.assertEqual(first["bundle_dir"], FIXTURE.SC.scrub_text(
            str(default), extra_tokens=FIXTURE.SC._runtime_pii_tokens()))
        self.assertEqual(second["bundle_dir"], FIXTURE.SC.scrub_text(
            str(good), extra_tokens=FIXTURE.SC._runtime_pii_tokens()))
        second["bundle_dir"] = first["bundle_dir"]
        self.assertEqual(first, second)

        comparison, text = self.compare(default, default)
        self.assertNotIn("hardware_diagnostics", comparison)
        self.assertNotIn("Hardware security diagnostics", text)

        for before, after, side, statuses in (
            (default, good, "before", ("unknown", "pass")),
            (good, default, "after", ("pass", "unknown")),
        ):
            with self.subTest(older=side):
                comparison, text = self.compare(before, after)
                hw = comparison["hardware_diagnostics"]
                self.assertEqual(hw["change"], "unknown")
                self.assertEqual((hw["before_status"], hw["after_status"]), statuses)
                self.assertEqual(set(hw["checks"]), set(GOOD))
                for entry in hw["checks"].values():
                    self.assertEqual(entry["change"], "unknown")
                    self.assertEqual(entry[side]["status"], "unknown")
                self.assertIn(
                    f"Hardware security diagnostics: unknown ({statuses[0]} -> {statuses[1]})",
                    text)
        self.assertNotIn("hardware_diagnostics", self.saved(default))

    def test_unreadable_data_remains_unknown(self):
        self.assertNotEqual(os.geteuid(), 0, "run this contract as a non-root user")
        good = self.collect()
        for relative, _ in GOOD.values():
            path = self.hardware / relative
            path.chmod(0)
            self.addCleanup(path.chmod, 0o644)
        unreadable = self.collect()
        checks = self.assert_hardware(unreadable, "unknown")
        self.assertEqual(set(checks), set(GOOD))
        for name, check in checks.items():
            with self.subTest(check=name):
                self.assertEqual(check["status"], "unknown")
                self.assertEqual(check["value"], "unknown")
                if name == "cpu_vulnerabilities":
                    self.assertEqual(check["reason"], "incomplete")
                    self.assertEqual(check["vulnerabilities"], [
                        {"name": "meltdown", "state": "unknown", "reason": "unreadable"}])
                else:
                    self.assertEqual(check["reason"], "unreadable")
        self.assertEqual(self.saved(unreadable)["hardware_diagnostics"]["counts"],
                         {"pass": 0, "warn": 0, "unknown": 5})

        for before, after, statuses in (
            (good, unreadable, ("pass", "unknown")),
            (unreadable, good, ("unknown", "pass")),
            (unreadable, unreadable, ("unknown", "unknown")),
        ):
            with self.subTest(statuses=statuses):
                comparison, text = self.compare(before, after)
                hw = comparison["hardware_diagnostics"]
                self.assertEqual(hw["change"], "unknown")
                self.assertEqual((hw["before_status"], hw["after_status"]), statuses)
                self.assertEqual({c["change"] for c in hw["checks"].values()}, {"unknown"})
                self.assertIn(
                    f"Hardware security diagnostics: unknown ({statuses[0]} -> {statuses[1]})",
                    text)

        self.configure()
        (self.hardware / GOOD["ptrace_restriction"][0]).chmod(0)
        mixed = self.collect()
        checks = self.assert_hardware(mixed, "unknown")
        for name, check in checks.items():
            self.assertEqual(check["status"], "unknown" if name == "ptrace_restriction" else "pass")
        comparison, _ = self.compare(good, mixed)
        hw = comparison["hardware_diagnostics"]
        self.assertEqual(hw["change"], "unknown")
        self.assertEqual(hw["checks"]["ptrace_restriction"]["change"], "unknown")

        self.configure()
        restored = self.collect()
        self.assert_hardware(restored, "pass")


if __name__ == "__main__":
    unittest.main()
