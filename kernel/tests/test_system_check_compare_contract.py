# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for comparing saved System Check reports."""
from __future__ import annotations

import ast
import copy
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "kernel/systemd-image/wcos_system_check_compare.py"
CHECKS = (
    "hw_report", "hw_preflight", "display_caps", "sleep_check",
    "modules_and_firmware", "dmesg_errors", "compat_check", "security_check",
)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def derive(report):
    statuses = [c["status"] for c in report["checks"].values()]
    report["overall_status"] = "fail" if "fail" in statuses else ("warn" if "warn" in statuses else "pass")
    return report


def synthetic():
    return {
        "schema": "wcos-system-check-v1",
        "offline_only": True,
        "telemetry_enabled": False,
        "pii_scrubbed": True,
        "timestamp_utc": "20261227T120000Z",
        "overall_status": "pass",
        "persistence": "usb",
        "bundle_dir": "/synthetic/bundle",
        "checks": {name: {"status": "pass", "summary": "Synthetic result"} for name in CHECKS},
        "remediation_hints": [],
        "details": {
            "modules_and_firmware": {
                "status": "pass",
                "loaded_module_count": 1,
                "loaded_modules_sample": ["synthetic_gpu"],
                "pci_devices": [
                    {"subsystem": "gpu", "vendor": "0x1234", "device": "0x0001",
                     "driver": "synthetic_gpu", "bound": True},
                    {"subsystem": "network", "vendor": "0x1234", "device": "0x0002",
                     "driver": None, "bound": False},
                ],
                "unbound_pci_devices": [],
                "usb_device_count": 0,
                "external_usb_device_count": 0,
                "usb_devices": [],
                "firmware_root": "/usr/lib/firmware",
                "firmware_file_count": 1,
            },
            "dmesg_errors": {
                "status": "pass",
                "source": "file",
                "by_subsystem": {"firmware": []},
            },
            "ab_driver_readiness": {
                "status": "pass",
                "active_driver": "synthetic_gpu",
                "kernel_release": "7.3.9",
                "verified": True,
                "readiness": "ready",
                "mode": "staged",
                "active_slot": "a",
                "inactive_slot": "b",
                "inactive_driver": "synthetic_gpu",
                "extension": None,
                "summary": "Synthetic driver result",
                "remediation": None,
            },
            "hw_report": {
                "sections": {
                    "hwcheck": {"firmware": {"mode": "bios", "status": "pass"}},
                    "firmware": {"present": False},
                }
            },
        },
    }


def set_check(report, name, status, summary="Synthetic result"):
    report["checks"][name] = {"status": status, "summary": summary}
    derive(report)


class SystemCheckCompareContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.before_path = self.root / "before.json"
        self.after_path = self.root / "after.json"
        self.before = synthetic()
        self.after = synthetic()

    def run_cli(self, before=None, after=None, extra=()):
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        return subprocess.run(
            [sys.executable, "-W", "error::ResourceWarning", str(CLI),
             "--before", str(self.before_path if before is None else before),
             "--after", str(self.after_path if after is None else after), *extra],
            capture_output=True, text=True, timeout=30, env=env, cwd=self.root,
        )

    def save(self):
        self.before_path.write_text(json.dumps(self.before), encoding="utf-8")
        self.after_path.write_text(json.dumps(self.after), encoding="utf-8")

    def compare(self):
        self.save()
        result = self.run_cli()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        return json.loads(result.stdout)

    def assert_invalid(self, result):
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("ERROR", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_identical_reports_are_unchanged_and_read_only(self):
        self.after["timestamp_utc"] = "20261227T130000Z"
        self.after["details"]["modules_and_firmware"]["pci_devices"].reverse()
        self.save()
        for path in (self.before_path, self.after_path):
            path.chmod(0o400)
        before = {p.name: (p.read_bytes(), p.stat().st_mode, p.stat().st_mtime_ns)
                  for p in self.root.iterdir()}
        result = self.run_cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        doc = json.loads(result.stdout)
        self.assertEqual(doc["overall_status"]["change"], "unchanged")
        self.assertEqual(doc["checks"], {})
        self.assertEqual(set(doc["unchanged_checks"]), set(CHECKS))
        self.assertEqual(doc["drivers"]["change"], "unchanged")
        self.assertEqual(doc["firmware"]["change"], "unchanged")
        after = {p.name: (p.read_bytes(), p.stat().st_mode, p.stat().st_mtime_ns)
                 for p in self.root.iterdir()}
        self.assertEqual(before, after)

    def test_overall_and_individual_status_changes(self):
        set_check(self.before, "display_caps", "fail", "No display")
        set_check(self.before, "sleep_check", "fail")
        set_check(self.after, "sleep_check", "warn")
        set_check(self.after, "security_check", "warn")
        set_check(self.after, "compat_check", "pass", "Updated synthetic result")
        doc = self.compare()
        self.assertEqual(doc["overall_status"], {"change": "improved", "before": "fail", "after": "warn"})
        self.assertEqual(doc["checks"]["display_caps"]["change"], "resolved")
        self.assertEqual(doc["checks"]["sleep_check"]["change"], "improved")
        self.assertEqual(doc["checks"]["security_check"]["change"], "regression")
        self.assertEqual(doc["checks"]["compat_check"]["change"], "changed")

        self.before = copy.deepcopy(self.after)
        self.after = synthetic()
        self.assertEqual(self.compare()["overall_status"]["change"], "resolved")
        self.before, self.after = self.after, self.before
        self.assertEqual(self.compare()["overall_status"]["change"], "regression")

    def test_missing_and_skipped_checks_are_unknown(self):
        set_check(self.before, "display_caps", "fail")
        del self.after["checks"]["display_caps"]
        derive(self.after)
        set_check(self.before, "sleep_check", "warn")
        set_check(self.after, "sleep_check", "skip")
        set_check(self.after, "custom_check", "pass")
        doc = self.compare()
        self.assertEqual(doc["checks"]["display_caps"]["change"], "unknown")
        self.assertEqual(doc["checks"]["display_caps"]["after"], {"status": "unknown"})
        self.assertEqual(doc["checks"]["sleep_check"]["change"], "unknown")
        self.assertEqual(doc["checks"]["custom_check"]["before"], {"status": "unknown"})
        self.assertEqual(doc["overall_status"]["change"], "unknown")

        del self.before["checks"]["compat_check"]
        del self.after["checks"]["compat_check"]
        self.assertEqual(self.compare()["checks"]["compat_check"]["change"], "unknown")

    def test_driver_and_firmware_changes(self):
        mod = self.after["details"]["modules_and_firmware"]
        mod["pci_devices"][0].update(driver=None, bound=False)
        mod["pci_devices"][1].update(driver="synthetic_wifi", bound=True)
        mod["loaded_modules_sample"] = ["synthetic_wifi"]
        mod["firmware_file_count"] = 3
        self.before["details"]["dmesg_errors"]["by_subsystem"]["firmware"] = [
            "[  1.000] Direct firmware load for synthetic.bin failed"
        ]
        self.after["details"]["ab_driver_readiness"]["active_driver"] = "synthetic_other"
        self.after["details"]["hw_report"]["sections"]["hwcheck"]["firmware"]["mode"] = "uefi"
        doc = self.compare()
        devices = {d["device"]["subsystem"]: d for d in doc["drivers"]["pci_devices"]["devices"]}
        self.assertEqual(devices["gpu"]["change"], "regression")
        self.assertEqual(devices["network"]["change"], "resolved")
        self.assertEqual(devices["network"]["after"]["driver"], "synthetic_wifi")
        self.assertEqual(doc["drivers"]["modules"]["loaded_modules_sample"]["change"], "changed")
        self.assertEqual(doc["drivers"]["ab_driver_readiness"]["active_driver"]["after"], "synthetic_other")
        fw = doc["firmware"]["fields"]
        self.assertEqual((fw["firmware_file_count"]["before"], fw["firmware_file_count"]["after"]), (1, 3))
        self.assertEqual(fw["firmware_errors"]["after"], [])
        self.assertEqual(fw["boot_firmware"]["after"]["mode"], "uefi")

    def test_missing_driver_and_firmware_results_are_unknown(self):
        self.after["details"]["modules_and_firmware"]["pci_devices"].pop()
        self.after["details"]["dmesg_errors"]["source"] = "unavailable"
        doc = self.compare()
        self.assertEqual(doc["drivers"]["pci_devices"]["devices"][0]["change"], "unknown")
        self.assertEqual(doc["firmware"]["fields"]["firmware_errors"]["change"], "unknown")

        del self.after["checks"]["modules_and_firmware"]
        doc = self.compare()
        self.assertEqual(doc["drivers"]["pci_devices"]["change"], "unknown")
        self.assertEqual(doc["firmware"]["fields"]["firmware_file_count"]["change"], "unknown")

        del self.after["details"]
        doc = self.compare()
        self.assertEqual(doc["drivers"]["change"], "unknown")
        self.assertEqual(doc["firmware"]["change"], "unknown")

    def test_duplicate_devices(self):
        for report in (self.before, self.after):
            devices = report["details"]["modules_and_firmware"]["pci_devices"]
            devices.append(copy.deepcopy(devices[0]))
        self.assertEqual(self.compare()["drivers"]["pci_devices"]["change"], "unchanged")
        self.after["details"]["modules_and_firmware"]["pci_devices"].pop()
        changes = self.compare()["drivers"]["pci_devices"]["devices"]
        self.assertEqual([c["change"] for c in changes], ["unknown"])

    def test_private_data_is_scrubbed(self):
        private = [
            "tester@example.com", "192.168.10.20", "aa:bb:cc:dd:ee:ff",
            "12345678-1234-5678-1234-567812345678", "aliceprivate",
            "private-host-77", "SNPRIVATE123", "secret-password-88",
        ]
        self.before["private"] = {
            "hostname": "private-host-77",
            "serial_number": "SNPRIVATE123",
            "password": "secret-password-88",
        }
        text = (
            "tester@example.com 192.168.10.20 aa:bb:cc:dd:ee:ff "
            "12345678-1234-5678-1234-567812345678 /home/aliceprivate/file "
            "private-host-77 SNPRIVATE123 secret-password-88"
        )
        set_check(self.after, "display_caps", "warn", text)
        set_check(self.after, "tester@example.com", "warn", text)
        set_check(self.after, "serial", "warn", "Synthetic serial check")
        self.after["details"]["modules_and_firmware"]["firmware_root"] = "/home/aliceprivate/firmware"
        self.after["details"]["modules_and_firmware"]["pci_devices"][0]["driver"] = "private-host-77"
        self.after["details"]["dmesg_errors"]["by_subsystem"]["firmware"] = [text]
        self.after["details"]["hw_report"]["sections"]["firmware"] = {
            "serial_number": "SNPRIVATE123",
            "tester@example.com": text,
        }
        doc = self.compare()
        output = json.dumps(doc)
        for value in private:
            self.assertNotIn(value, output)
        self.assertTrue(doc["pii_scrubbed"])
        self.assertEqual(doc["checks"]["serial"]["after"]["status"], "warn")

        missing = self.root / "tester@example.com.json"
        result = self.run_cli(after=missing)
        self.assert_invalid(result)
        self.assertNotIn("tester@example.com", result.stderr)
        result = self.run_cli(after=self.root / ".." / "tester@example.com.json")
        self.assert_invalid(result)
        self.assertNotIn("tester@example.com", result.stderr)

    def test_invalid_reports_are_rejected(self):
        mutations = [
            lambda r: r.update(schema="other"),
            lambda r: r.pop("checks"),
            lambda r: r.update(checks=[]),
            lambda r: r.update(overall_status="excellent"),
            lambda r: r.update(overall_status="fail"),
            lambda r: r["checks"].update(display_caps={"status": "excellent"}),
            lambda r: r["checks"].update(display_caps={"status": "pass", "summary": 3}),
            lambda r: r["checks"].update(display_caps=None),
            lambda r: r.update(details=[]),
            lambda r: r.update(telemetry_enabled=True),
            lambda r: r["details"]["modules_and_firmware"].update(firmware_file_count=-1),
            lambda r: r["details"]["modules_and_firmware"].update(firmware_file_count=True),
            lambda r: r["details"]["modules_and_firmware"].update(pci_devices=["bad"]),
            lambda r: r["details"]["modules_and_firmware"]["pci_devices"][0].update(bound=False),
            lambda r: r["details"]["dmesg_errors"].update(by_subsystem={"firmware": "bad"}),
        ]
        for i, mutate in enumerate(mutations):
            with self.subTest(mutation=i):
                self.after = synthetic()
                mutate(self.after)
                self.save()
                self.assert_invalid(self.run_cli())
                self.assert_invalid(self.run_cli(before=self.after_path, after=self.before_path))

        self.after = synthetic()
        self.save()
        for raw in (
            b"", b"{", b"[]", b"\xff", b'{"schema": 1, "schema": 2}',
            b'{"value": NaN}', b'{"value": 1e999}', b'{"value": "\\ud800"}',
            b"[" * 2000 + b"]" * 2000,
            b" " * (4 * 1024 * 1024 + 1),
        ):
            with self.subTest(raw=raw[:30]):
                self.after_path.write_bytes(raw)
                self.assert_invalid(self.run_cli())

    def test_unsafe_paths_and_write_options_are_rejected(self):
        self.save()
        link = self.root / "link.json"
        link.symlink_to(self.before_path)
        directory_link = self.root / "linked"
        directory_link.symlink_to(self.root, target_is_directory=True)
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        for path in (link, directory_link / "before.json", fifo, self.root, "/dev/null", ""):
            with self.subTest(path=str(path)):
                self.assert_invalid(self.run_cli(before=path))
        output = self.root / "output.json"
        self.assert_invalid(self.run_cli(extra=("--output", str(output))))
        self.assertFalse(output.exists())

    def test_generated_system_check_report_is_supported(self):
        fixtures = load("system_check_compare_fixtures",
                        ROOT / "kernel/systemd-image/tests/test_wcos_system_check_contract.py")
        generator = load("system_check_compare_generator",
                         ROOT / "kernel/systemd-image/wcos_system_check.py")
        sysfs, proc, dev, fw = fixtures._make_synthetic_hw(self.root)
        out = self.root / "reports"
        out.mkdir()
        generated = generator.run_system_check(
            out_dir=out, timestamp_utc="20261227T120000Z",
            sysfs_root=sysfs, proc_root=proc, dev_root=dev,
            firmware_root=fw, allow_live_dmesg=False,
            esp_dir=self.root / "no-esp",
        )
        path = Path(generated["bundle_dir"]) / "report.json"
        result = self.run_cli(before=path, after=path)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        doc = json.loads(result.stdout)
        self.assertEqual(doc["checks"], {})
        self.assertEqual(doc["drivers"]["change"], "unchanged")

    def test_command_has_no_network_or_process_imports(self):
        tree = ast.parse(CLI.read_text(encoding="utf-8"))
        imports = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module.split(".")[0])
        self.assertFalse(imports & {"socket", "urllib", "http", "subprocess", "ftplib", "asyncio"})


if __name__ == "__main__":
    unittest.main()
