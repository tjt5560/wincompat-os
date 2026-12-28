#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration from synthetic kernel logs to System Check report comparisons."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
IMAGE = ROOT / "kernel/systemd-image"


def load_fixture():
    path = ROOT / "testing/contracts/test_firmware_system_check_integration_contract.py"
    spec = importlib.util.spec_from_file_location("kernel_log_system_check_fixture", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


FIXTURE = load_fixture()
PRIVATE = (
    "SyntheticPrivateSerial4821",
    "syntheticprivateperson",
    "synthetic.private@example.com",
    "02:ab:cd:ef:12:34",
)
PRIVATE_TEXT = (
    "serial=SyntheticPrivateSerial4821 "
    + "/".join(("", "home", "syntheticprivateperson", "file"))
    + " synthetic.private@example.com 02:ab:cd:ef:12:34"
)
ERRORS = [
    "amdgpu synthetic error " + PRIVATE_TEXT,
    "firmware: failed to load synthetic.bin " + PRIVATE_TEXT,
]

# Keep unrelated hardware checks passing so the overall result reflects the log.
CONTROLLED = r"""
import importlib.util, os, sys
path = sys.argv[1]
spec = importlib.util.spec_from_file_location("controlled_system_check", path)
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
original = module._derive_report_overall_status
def controlled(checks, dmesg):
    for name, check in checks.items():
        if name != "dmesg_errors":
            check["status"] = "pass"
    checks["hw_preflight"]["status"] = os.environ["WCOS_TEST_OTHER_STATUS"]
    return original(checks, dmesg)
module._derive_report_overall_status = controlled
raise SystemExit(module.main(sys.argv[2:]))
"""


class KernelLogSystemCheckCompareIntegrationContract(unittest.TestCase):
    def setUp(self):
        self.f = FIXTURE.FirmwareSystemCheckIntegrationContract(
            "test_invalid_bundle_does_not_change_diagnostics")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.base = self.f.base
        self.f.firmware.mkdir(parents=True)
        self.bin = self.base / "bin"
        self.bin.mkdir()
        self.calls = self.base / "dmesg-calls"
        self.mode = self.base / "dmesg-mode"
        self.fake = self.bin / "dmesg"
        self.fake.write_text(
            f"#!{sys.executable}\n"
            "import pathlib, sys\n"
            f"calls = pathlib.Path({str(self.calls)!r})\n"
            "with calls.open('a') as out:\n"
            "    out.write('called\\n')\n"
            f"mode = pathlib.Path({str(self.mode)!r}).read_text()\n"
            f"data = pathlib.Path({str(self.f.dmesg)!r}).read_text()\n"
            "sys.stdout.write(data)\n"
            "if mode == 'fail':\n"
            f"    sys.stderr.write({PRIVATE_TEXT!r})\n"
            "    raise SystemExit(1)\n",
            encoding="utf-8")
        self.fake.chmod(0o755)
        self.f.env["PATH"] = str(self.bin) + ":" + self.f.env["PATH"]
        self.counter = 0

    def assert_private(self, text):
        for value in PRIVATE:
            self.assertNotIn(value, text)

    def call_count(self):
        return len(self.calls.read_text().splitlines()) if self.calls.exists() else 0

    def generate(self, mode, lines=(), other="pass"):
        self.counter += 1
        timestamp = f"20261227T1300{self.counter:02d}Z"
        content = "".join(line + "\n" for line in lines)
        self.f.dmesg.write_text(content, encoding="utf-8")
        self.mode.write_text("fail" if mode == "unavailable" else "ok")
        options = []
        if mode == "file":
            options = ["--dmesg-file", self.f.dmesg, "--no-live-dmesg"]
        elif mode == "disabled":
            options = ["--no-live-dmesg"]
        elif mode == "missing":
            self.fake.unlink()
        args = [
            "--out-dir", self.f.reports,
            "--usb-mount", self.base / "no-usb",
            "--desktop-dir", self.base / "desktop",
            "--tmp-dir", self.base,
            "--timestamp", timestamp,
            "--sysfs-root", self.f.sysfs,
            "--proc-root", self.f.proc,
            "--dev-root", self.f.dev,
            "--firmware-root", self.f.firmware,
            "--compat-hook", self.f.hook,
            "--security-hook", self.f.hook,
            "--esp-dir", self.base / "no-esp",
            "--json", *options,
        ]
        script = IMAGE / "wcos_system_check.py"
        env = dict(self.f.env)
        command = [sys.executable, "-B", "-W", "error::ResourceWarning"]
        if other is None:
            command += [str(script)]
        else:
            env["WCOS_TEST_OTHER_STATUS"] = other
            command += ["-c", CONTROLLED, str(script)]
        if mode == "missing":
            # A private PATH prevents falling back to the host's dmesg.
            env["PATH"] = str(self.bin)
        before = self.call_count()
        result = subprocess.run(command + list(map(str, args)), cwd=self.base, env=env,
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        expected_calls = 1 if mode in ("live", "unavailable") else 0
        self.assertEqual(self.call_count() - before, expected_calls)
        path = self.f.reports / f"wcos-system-check-{timestamp}" / "report.json"
        report = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(json.loads(result.stdout), report)
        self.assertEqual(self.f.dmesg.read_text(encoding="utf-8"), content)
        summary = (path.parent / "summary.txt").read_text(encoding="utf-8")
        self.assertIn(f"Overall Status: {report['overall_status'].upper()}", summary)
        for saved in path.parent.rglob("*"):
            if saved.is_file():
                self.assert_private(saved.read_bytes().decode("utf-8", errors="replace"))
        self.assert_private(result.stdout + result.stderr)
        return path

    def report(self, path):
        return json.loads(path.read_text(encoding="utf-8"))

    def compare(self, before, after):
        saved = self.f.snapshot(self.f.reports)
        outputs = {}
        for fmt in ("json", "text"):
            result = self.f.run_cmd("wcos_system_check_compare.py",
                                    "--before", before, "--after", after, "--format", fmt)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(result.stderr, "")
            self.assert_private(result.stdout)
            outputs[fmt] = result.stdout
        self.assertEqual(saved, self.f.snapshot(self.f.reports))
        doc = json.loads(outputs["json"])
        self.assertEqual(doc["schema"], "wcos-system-check-compare-v1")
        self.assertIs(doc["pii_scrubbed"], True)
        self.assertEqual(doc["overall_status"]["before"], self.report(before)["overall_status"])
        self.assertEqual(doc["overall_status"]["after"], self.report(after)["overall_status"])
        return doc, outputs["text"]

    def assert_log(self, path, collection, status, overall):
        report = self.report(path)
        self.assertEqual(report["details"]["dmesg_errors"]["collection"], collection)
        self.assertEqual(report["checks"]["dmesg_errors"]["status"], status)
        self.assertEqual(report["overall_status"], overall)
        return report["details"]["dmesg_errors"]

    def test_collected_errors_are_resolved_only_by_a_clean_collected_log(self):
        clean = self.generate("live")
        errors = self.generate("live", ERRORS)
        file_errors = self.generate("file", ERRORS)
        self.assert_log(clean, "collected", "pass", "pass")
        for path, source in ((errors, "dmesg"), (file_errors, "file")):
            with self.subTest(source=source):
                info = self.assert_log(path, "collected", "warn", "warn")
                self.assertEqual(info["source"], source)
                self.assertEqual(info["error_line_count"], 2)
                self.assertFalse(info["truncation"]["truncated"])
                self.assertIn("amdgpu synthetic error", info["by_subsystem"]["gpu"][0])
                self.assertIn("synthetic.bin", info["by_subsystem"]["firmware"][0])

                appeared, _ = self.compare(clean, path)
                self.assertEqual(appeared["checks"]["dmesg_errors"]["change"], "regression")
                self.assertEqual(appeared["overall_status"]["change"], "regression")
                resolved, text = self.compare(path, clean)
                self.assertEqual(resolved["checks"]["dmesg_errors"]["change"], "resolved")
                self.assertEqual(resolved["overall_status"]["change"], "resolved")
                self.assertEqual(resolved["firmware"]["fields"]["firmware_errors"], {
                    "before": info["by_subsystem"]["firmware"],
                    "after": [],
                    "change": "changed",
                })
                self.assertIn("dmesg_errors", text)

    def test_uncollected_logs_do_not_resolve_previous_errors(self):
        errors = self.generate("live", ERRORS)
        clean = self.generate("live")
        disabled = self.generate("disabled", ERRORS)
        unavailable = self.generate("unavailable", ERRORS)
        self.assert_log(disabled, "disabled", "skip", "pass")
        self.assert_log(unavailable, "unavailable", "skip", "warn")
        for path in (disabled, unavailable):
            with self.subTest(collection=self.report(path)["details"]["dmesg_errors"]["collection"]):
                info = self.report(path)["details"]["dmesg_errors"]
                self.assertEqual(info["error_line_count"], 0)
                self.assertIsNone(info["truncation"])
                for before, after in ((errors, path), (path, errors),
                                      (clean, path), (path, clean)):
                    doc, text = self.compare(before, after)
                    self.assertEqual(doc["checks"]["dmesg_errors"]["change"], "unknown")
                    firmware = doc["firmware"]["fields"]["firmware_errors"]
                    self.assertEqual(firmware["change"], "unknown")
                    lines = [line for line in text.splitlines()
                             if "dmesg_errors" in line or "firmware_errors" in line]
                    self.assertTrue(lines, text)
                    for line in lines:
                        self.assertNotIn("resolved", line.lower())
                doc, _ = self.compare(errors, path)
                self.assertNotIn(doc["overall_status"]["change"], ("resolved", "improved"))

    def test_unavailable_log_warns_and_failure_takes_precedence(self):
        clean = self.generate("live")
        unavailable = self.generate("unavailable", ERRORS)
        failed = self.generate("unavailable", ERRORS, other="fail")
        warned = self.generate("unavailable", ERRORS, other="warn")
        disabled_failed = self.generate("disabled", other="fail")
        self.assert_log(unavailable, "unavailable", "skip", "warn")
        self.assert_log(failed, "unavailable", "skip", "fail")
        self.assert_log(warned, "unavailable", "skip", "warn")
        self.assert_log(disabled_failed, "disabled", "skip", "fail")

        doc, text = self.compare(clean, unavailable)
        self.assertEqual(doc["overall_status"], {
            "before": "pass", "after": "warn", "change": "regression"})
        self.assertIn("Overall status: regression (pass -> warn)", text)
        self.assertIn("dmesg_errors: unknown (cannot compare) (pass -> skip)", text)
        self.assertIn("kernel log unavailable or unreadable",
                      doc["checks"]["dmesg_errors"]["after"]["summary"])
        doc, _ = self.compare(unavailable, failed)
        self.assertEqual(doc["overall_status"]["change"], "regression")
        self.assertEqual(doc["checks"]["hw_preflight"]["change"], "regression")
        doc, _ = self.compare(failed, unavailable)
        self.assertEqual(doc["overall_status"]["change"], "improved")
        doc, _ = self.compare(unavailable, clean)
        self.assertEqual(doc["overall_status"]["change"], "unknown")

        missing = self.generate("missing", ERRORS)
        self.assert_log(missing, "unavailable", "skip", "warn")
        doc, _ = self.compare(unavailable, missing)
        self.assertIn("dmesg_errors", doc["unchanged_checks"])

    def test_truncated_logs_are_recorded_and_compared(self):
        clean = self.generate("live")
        category = self.generate("live", [
            f"amdgpu synthetic error {i} {PRIVATE_TEXT}" for i in range(23)])
        info = self.assert_log(category, "collected", "warn", "warn")
        self.assertEqual(len(info["by_subsystem"]["gpu"]), 20)
        self.assertEqual(info["truncation"], {
            "truncated": True,
            "line_limit_exceeded": False,
            "omitted_line_count": 0,
            "category_limit_exceeded": True,
            "omitted_by_category": {"gpu": 3},
        })
        lines = [
            f"{name} synthetic error {i} {PRIVATE_TEXT}"
            for name in ("amdgpu", "iwlwifi", "bluetooth", "audio")
            for i in range(20)
        ]
        global_log = self.generate("file", lines + [
            "amdgpu synthetic omitted error " + PRIVATE_TEXT,
            "firmware: failed to load omitted.bin " + PRIVATE_TEXT,
        ])
        info = self.assert_log(global_log, "collected", "warn", "warn")
        self.assertEqual(info["truncation"], {
            "truncated": True,
            "line_limit_exceeded": True,
            "omitted_line_count": 2,
            "category_limit_exceeded": False,
            "omitted_by_category": {},
        })
        for path, marker in (
            (category, "truncated by 20-line category limit: gpu=3"),
            (global_log, "truncated: 2 line(s) beyond the 80-line limit"),
        ):
            with self.subTest(marker=marker):
                summary = (path.parent / "summary.txt").read_text(encoding="utf-8")
                self.assertIn(marker, summary)
                doc, text = self.compare(clean, path)
                check = doc["checks"]["dmesg_errors"]
                self.assertEqual(check["change"], "regression")
                self.assertIn(marker, check["after"]["summary"])
                self.assertIn("dmesg_errors: regression (pass -> warn)", text)
                same, _ = self.compare(path, path)
                self.assertIn("dmesg_errors", same["unchanged_checks"])
        doc, _ = self.compare(category, global_log)
        self.assertEqual(doc["checks"]["dmesg_errors"]["change"], "changed")

    def test_comparison_scrubs_private_data_in_saved_reports(self):
        clean = self.generate("live", other=None)
        errors = self.generate("live", ERRORS, other=None)
        disabled = self.generate("disabled", ERRORS, other=None)
        self.compare(clean, errors)
        self.compare(errors, disabled)

        # Simulate an older saved report whose log details were not scrubbed.
        report = self.report(errors)
        report["details"]["dmesg_errors"]["by_subsystem"]["firmware"] = [
            "firmware: failed to load synthetic.bin " + PRIVATE_TEXT]
        report["checks"]["dmesg_errors"]["summary"] += " " + PRIVATE_TEXT
        errors.write_text(json.dumps(report), encoding="utf-8")
        doc, text = self.compare(errors, clean)
        self.assertIn("synthetic.bin", doc["firmware"]["fields"]["firmware_errors"]["before"][0])
        self.assertIn("firmware_errors: changed (1 item -> 0 items)", text)
        self.compare(errors, disabled)

    def test_missing_explicit_log_file_is_rejected(self):
        existing = self.generate("live", ERRORS)
        saved = self.f.snapshot(self.f.reports)
        result = self.f.run_cmd(
            "wcos_system_check.py", "--out-dir", self.f.reports,
            "--usb-mount", self.base / "no-usb",
            "--sysfs-root", self.f.sysfs, "--proc-root", self.f.proc,
            "--dev-root", self.f.dev, "--firmware-root", self.f.firmware,
            "--dmesg-file", self.base / "absent.log", "--no-live-dmesg", "--json")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(saved, self.f.snapshot(self.f.reports))
        self.assertTrue(existing.exists())


if __name__ == "__main__":
    unittest.main()
