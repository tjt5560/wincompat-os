# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for optional hardware security diagnostics in System Check."""
from __future__ import annotations

import copy
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "kernel/systemd-image/wcos_system_check.py"
COMPARE = ROOT / "kernel/systemd-image/wcos_system_check_compare.py"
SECURITY = ROOT / "security/scanner-proto/security_system_check.py"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


SC = load("hardware_diagnostics_system_check", CLI)


FIXED_DISK_WRAPPER = """
import os, runpy, sys, types
original = os.statvfs

def fixed_statvfs(path):
    st = original(path)
    fields = {name: getattr(st, name) for name in (
        "f_bsize", "f_frsize", "f_blocks", "f_bfree", "f_bavail",
        "f_files", "f_ffree", "f_favail", "f_flag", "f_namemax")}
    block = 4096
    fields.update(f_bsize=block, f_frsize=block,
                  f_blocks=128 * 1024**3 // block,
                  f_bfree=64 * 1024**3 // block,
                  f_bavail=64 * 1024**3 // block)
    return types.SimpleNamespace(**fields)

os.statvfs = fixed_statvfs
sys.argv = sys.argv[1:]
sys.path.insert(0, os.path.dirname(os.path.abspath(sys.argv[0])))
runpy.run_path(sys.argv[0], run_name="__main__")
"""


class SystemCheckHardwareDiagnosticsContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.fixture = self.root / "private-hardware-fixture"
        for name in ("proc", "sys", "dev"):
            (self.fixture / name).mkdir(parents=True)
        self.compat = self.root / "compat.py"
        self.compat.write_text('print(\'{"status": "pass"}\')\n', encoding="utf-8")
        self.count = 0

    def put(self, relative, value):
        path = self.fixture / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value + "\n", encoding="utf-8")
        path.chmod(0o644)
        return path

    def healthy(self):
        self.put("proc/sys/kernel/randomize_va_space", "2")
        self.put("proc/sys/kernel/kptr_restrict", "2")
        self.put("proc/sys/kernel/yama/ptrace_scope", "1")
        self.put("sys/kernel/security/lockdown", "none [integrity] confidentiality")
        self.put("sys/devices/system/cpu/vulnerabilities/meltdown", "Mitigation: PrivateCpuDetail")

    def run_check(self, *extra, security=SECURITY, json_output=True):
        self.count += 1
        out = self.root / f"out-{self.count}"
        out.mkdir()
        args = [
            sys.executable, "-B", "-W", "error::ResourceWarning",
            "-c", FIXED_DISK_WRAPPER, str(CLI),
            "--out-dir", str(out), "--tmp-dir", str(out),
            "--desktop-dir", str(self.root / "desktop"),
            "--timestamp", "20261228T120000Z",
            "--sysfs-root", str(self.fixture / "sys"),
            "--proc-root", str(self.fixture / "proc"),
            "--dev-root", str(self.fixture / "dev"),
            "--no-live-dmesg",
            "--compat-hook", str(self.compat),
            "--security-hook", str(security),
            *extra,
        ]
        if json_output:
            args.append("--json")
        env = dict(os.environ, HOME=str(self.root))
        env.pop("PYTHONPATH", None)
        result = subprocess.run(args, capture_output=True, text=True, timeout=60, env=env)
        bundle = out / "wcos-system-check-20261228T120000Z"
        return result, bundle

    def report(self, *extra, **kwargs):
        result, bundle = self.run_check(*extra, **kwargs)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads((bundle / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report, json.loads(result.stdout))
        return report, bundle

    def checks(self, report):
        return {c["id"]: c for c in report["hardware_diagnostics"]["checks"]}

    def compare(self, before, after):
        a, b = self.root / "before.json", self.root / "after.json"
        a.write_text(json.dumps(before), encoding="utf-8")
        b.write_text(json.dumps(after), encoding="utf-8")
        outputs = []
        for fmt in ("json", "text"):
            result = subprocess.run(
                [sys.executable, "-B", str(COMPARE), "--before", str(a),
                 "--after", str(b), "--format", fmt],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            outputs.append(json.loads(result.stdout) if fmt == "json" else result.stdout)
        return outputs

    def test_default_report_does_not_collect_hardware_diagnostics(self):
        self.healthy()
        default, bundle = self.report()
        self.assertNotIn("hardware_diagnostics", default)
        self.assertNotIn("Hardware Security Diagnostics", (bundle / "summary.txt").read_text())
        enabled, _ = self.report("--hardware-diagnostics")
        self.assertEqual(enabled["hardware_diagnostics"]["status"], "pass")
        expected_disk = {
            "path": "/",
            "total_mib": 131072,
            "free_mib": 65536,
            "min_disk_mib": 20480,
            "meets_min": True,
            "meets_baremetal_min": True,
            "status": "pass",
        }
        for report in (default, enabled):
            self.assertEqual(report["details"]["hw_report"]["sections"]["hwcheck"]["disk"], expected_disk)
        remaining = copy.deepcopy(enabled)
        del remaining["hardware_diagnostics"]
        # Each run saves its bundle in a separate output directory.
        self.assertEqual(default["bundle_dir"], SC.scrub_text(
            str(bundle), extra_tokens=SC._runtime_pii_tokens()))
        enabled_bundle = self.root / f"out-{self.count}" / bundle.name
        self.assertEqual(remaining["bundle_dir"], SC.scrub_text(
            str(enabled_bundle), extra_tokens=SC._runtime_pii_tokens()))
        remaining["bundle_dir"] = default["bundle_dir"]
        self.assertEqual(default, remaining)

        out = self.root / "direct"
        out.mkdir()
        with mock.patch.object(SC, "_collect_hardware_diagnostics",
                               side_effect=AssertionError("default run collected diagnostics")):
            result = SC.run_system_check(
                out_dir=out, sysfs_root=self.fixture / "sys",
                proc_root=self.fixture / "proc", dev_root=self.fixture / "dev",
                allow_live_dmesg=False, compat_hook=self.compat, security_hook=SECURITY,
            )
        self.assertNotIn("hardware_diagnostics", result["report"])

    def test_warnings_unknowns_and_privacy(self):
        self.healthy()
        self.put("proc/sys/kernel/kptr_restrict", "0")
        (self.fixture / "proc/sys/kernel/yama/ptrace_scope").unlink()
        self.put("sys/kernel/security/lockdown", "PrivateInvalidValue")
        self.put("sys/devices/system/cpu/vulnerabilities/spectre_v1", "PrivateUnknownValue")
        self.put("sys/devices/system/cpu/vulnerabilities/private_device_name", "Vulnerable")
        self.put("proc/cmdline", "PrivateKernelCommandLine")
        report, bundle = self.report("--hardware-diagnostics", "--hardware-root", str(self.fixture))
        hardware = report["hardware_diagnostics"]
        checks = self.checks(report)
        self.assertEqual(hardware["status"], "warn")
        self.assertEqual(checks["kernel_pointer_restriction"]["status"], "warn")
        self.assertEqual(checks["ptrace_restriction"]["reason"], "missing")
        self.assertEqual(checks["kernel_lockdown"]["status"], "unknown")
        self.assertEqual(checks["cpu_vulnerabilities"]["status"], "unknown")
        self.assertEqual(checks["cpu_vulnerabilities"]["unrecognized_count"], 1)
        summary = (bundle / "summary.txt").read_text()
        self.assertIn("[UNKNOWN] ptrace_restriction: unknown (missing)", summary)
        for private in (str(self.fixture), "PrivateCpuDetail", "PrivateInvalidValue",
                        "PrivateUnknownValue", "private_device_name", "PrivateKernelCommandLine"):
            self.assertNotIn(private, json.dumps(hardware))
            self.assertNotIn(private, summary.split("Hardware Security Diagnostics:", 1)[1].split("\n\n", 1)[0])

        text, _ = self.run_check("--hardware-diagnostics", json_output=False)
        self.assertEqual(text.returncode, 0, text.stderr)
        self.assertIn("Hardware Security Diagnostics: WARN", text.stdout)

    def test_missing_interfaces_and_older_security_hook_are_unknown(self):
        report, _ = self.report("--hardware-diagnostics")
        self.assertEqual(report["hardware_diagnostics"]["status"], "unknown")
        self.assertEqual(report["hardware_diagnostics"]["counts"]["unknown"], 5)

        old = self.root / "old_security.py"
        old.write_text('if __name__ == "__main__":\n    print(\'{"status": "pass"}\')\n', encoding="utf-8")
        report, _ = self.report("--hardware-diagnostics", security=old)
        self.assertEqual(report["hardware_diagnostics"]["status"], "unknown")
        self.assertEqual(self.checks(report)["kernel_lockdown"]["reason"], "unavailable")

        broken = self.root / "broken_security.py"
        broken.write_text(
            'if __name__ == "__main__":\n    print(\'{"status": "pass"}\')\n'
            'def check_hardware_diagnostics(root=None):\n'
            '    raise RuntimeError("private failure")\n', encoding="utf-8")
        report, _ = self.report("--hardware-diagnostics", security=broken)
        self.assertEqual(report["hardware_diagnostics"]["status"], "unknown")
        self.assertNotIn("private failure", json.dumps(report["hardware_diagnostics"]))

    def test_unmatched_offline_roots_do_not_read_live_system(self):
        with mock.patch.object(SC.subprocess, "run", side_effect=AssertionError("unexpected process")):
            result = SC._collect_hardware_diagnostics(
                SECURITY, self.fixture / "sys", Path("/proc"), None
            )
        self.assertEqual(result["status"], "unknown")

    def test_invalid_options_are_rejected(self):
        link = self.root / "link"
        link.symlink_to(self.fixture, target_is_directory=True)
        for extra in (
            ("--hardware-root", str(self.fixture)),
            ("--hardware-diagnostics", "--hardware-root", str(link)),
            ("--hardware-diagnostics", "--hardware-root", ""),
            ("--hardware-diagnostics", "--hardware-root", str(self.root / "absent")),
        ):
            with self.subTest(extra=extra):
                result, bundle = self.run_check(*extra)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertFalse(bundle.exists())

    def test_comparison_with_older_and_partial_reports(self):
        self.healthy()
        old, _ = self.report()
        good, _ = self.report("--hardware-diagnostics")
        self.put("proc/sys/kernel/randomize_va_space", "0")
        warning, _ = self.report("--hardware-diagnostics")

        comparison, text = self.compare(old, old)
        self.assertNotIn("hardware_diagnostics", comparison)
        self.assertNotIn("Hardware security diagnostics", text)
        self.assertEqual(SC.render_summary_text(old, bundle_dir_display="bundle").count(
            "Hardware Security Diagnostics"), 0)

        comparison, text = self.compare(old, good)
        hw = comparison["hardware_diagnostics"]
        self.assertEqual(hw["change"], "unknown")
        self.assertEqual(hw["before_status"], "unknown")
        self.assertEqual(hw["after_status"], "pass")
        self.assertIn("Hardware security diagnostics: unknown", text)

        comparison, _ = self.compare(good, warning)
        self.assertEqual(comparison["hardware_diagnostics"]["checks"]["address_space_randomization"]["change"],
                         "regressed")
        comparison, _ = self.compare(warning, good)
        self.assertEqual(comparison["hardware_diagnostics"]["change"], "improved")
        comparison, _ = self.compare(good, good)
        self.assertEqual(comparison["hardware_diagnostics"]["change"], "unchanged")

        partial = copy.deepcopy(good)
        partial["hardware_diagnostics"]["checks"] = [
            c for c in partial["hardware_diagnostics"]["checks"] if c["id"] != "kernel_lockdown"
        ]
        partial["hardware_diagnostics"]["checks"][0].update(
            status="future-status", value="PrivateUnexpectedValue")
        comparison, text = self.compare(partial, good)
        checks = comparison["hardware_diagnostics"]["checks"]
        self.assertEqual(checks["kernel_lockdown"]["before"]["status"], "unknown")
        self.assertEqual(checks["address_space_randomization"]["before"]["status"], "unknown")
        self.assertNotIn("PrivateUnexpectedValue", json.dumps(comparison) + text)
        rendered = SC.render_summary_text(partial, bundle_dir_display="bundle")
        self.assertIn("[UNKNOWN] kernel_lockdown", rendered)
        self.assertNotIn("PrivateUnexpectedValue", rendered)

        for malformed in (None, [], "invalid", {"schema": "future"}):
            with self.subTest(malformed=malformed):
                saved = copy.deepcopy(old)
                saved["hardware_diagnostics"] = malformed
                comparison, _ = self.compare(saved, good)
                self.assertEqual(comparison["hardware_diagnostics"]["before_status"], "unknown")
                self.assertIn("Hardware Security Diagnostics: UNKNOWN",
                              SC.render_summary_text(saved, bundle_dir_display="bundle"))


if __name__ == "__main__":
    unittest.main()
