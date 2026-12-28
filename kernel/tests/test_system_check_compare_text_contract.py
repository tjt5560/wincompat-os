# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for optional text output from System Check comparison."""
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

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "kernel/systemd-image/wcos_system_check_compare.py"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


FIXTURE = load("compare_text_fixture", ROOT / "kernel/tests/test_system_check_compare_contract.py")

PERIPHERALS = (
    ("webcams", "video", "video0", "Webcams"),
    ("input_devices", "input", "input0", "Input devices"),
    ("bluetooth", "hci", "hci0", "Bluetooth adapters"),
    ("network_interfaces", "interface", "eth0", "Network interfaces"),
    ("storage_devices", "disk", "sda", "Storage devices"),
)


def detected(devices):
    return {"status": "detected" if devices else "none_detected",
            "informational": True, "devices": devices}


class SystemCheckCompareTextContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.before = FIXTURE.synthetic()
        peripherals = {"audio": {"cards": [{"card": "card0", "driver": "synthetic_audio"}]}}
        for section, key, name, _ in PERIPHERALS:
            peripherals[section] = detected([{key: name, "driver": "synthetic_driver", "bound": True}])
        peripherals["display_connectors"] = detected([
            {"connector": "card0-DP-1", "status": "connected", "enabled": True},
        ])
        self.before["details"]["peripherals"] = peripherals
        self.after = copy.deepcopy(self.before)

    def run_cli(self, *extra):
        a, b = self.root / "before.json", self.root / "after.json"
        a.write_text(json.dumps(self.before), encoding="utf-8")
        b.write_text(json.dumps(self.after), encoding="utf-8")
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        return subprocess.run(
            [sys.executable, "-W", "error::ResourceWarning", str(CLI),
             "--before", str(a), "--after", str(b), *extra],
            capture_output=True, text=True, timeout=30, env=env, cwd=self.root,
        )

    def text(self):
        result = self.run_cli("--format", "text")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        return result.stdout

    def test_json_remains_default(self):
        default = self.run_cli()
        explicit = self.run_cli("--format", "json")
        self.assertEqual(default.returncode, 0, default.stderr)
        self.assertEqual(explicit.returncode, 0, explicit.stderr)
        self.assertEqual(default.stdout, explicit.stdout)
        data = json.loads(default.stdout)
        self.assertEqual(data["schema"], "wcos-system-check-compare-v1")
        self.assertEqual(default.stdout, json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n")

    def test_unchanged_reports_are_summarized_without_modifying_inputs(self):
        text = self.text()
        self.assertIn("Overall status: unchanged (pass -> pass)", text)
        self.assertIn("Checks: 0 changed or unknown, 8 unchanged", text)
        self.assertIn("Firmware: unchanged", text)
        for _, _, _, label in PERIPHERALS:
            self.assertIn(f"  - {label}: unchanged", text)
        self.assertEqual(json.loads((self.root / "before.json").read_text()), self.before)
        self.assertEqual(json.loads((self.root / "after.json").read_text()), self.after)
        self.assertEqual({p.name for p in self.root.iterdir()}, {"before.json", "after.json"})

    def test_reports_changes_in_every_section(self):
        FIXTURE.set_check(self.after, "compat_check", "fail")
        self.after["checks"]["sleep_check"]["summary"] = "Different synthetic result"
        modules = self.after["details"]["modules_and_firmware"]
        modules["pci_devices"][1].update(driver="synthetic_net", bound=True)
        modules["loaded_module_count"] = 2
        modules["firmware_file_count"] = 3
        self.after["details"]["dmesg_errors"]["by_subsystem"]["firmware"] = ["Synthetic firmware error"]

        peripherals = self.after["details"]["peripherals"]
        for section, _, _, _ in PERIPHERALS:
            peripherals[section]["devices"][0].update(driver=None, bound=False)
        peripherals["storage_devices"]["devices"].append(
            {"disk": "sdb", "driver": "ahci", "bound": True})
        peripherals["audio"]["cards"] = []
        peripherals["display_connectors"]["devices"][0].update(status="disconnected", enabled=False)

        text = self.text()
        self.assertIn("Overall status: regression (pass -> fail)", text)
        self.assertIn("  - compat_check: regression (pass -> fail)", text)
        self.assertIn("  - sleep_check: changed (pass -> pass), details changed", text)
        self.assertIn("Drivers: changed", text)
        self.assertIn("  - PCI devices: changed (1 resolved)", text)
        self.assertIn("  - Modules / loaded_module_count: changed (1 -> 2)", text)
        self.assertIn("Peripherals (informational):", text)
        for section, _, _, label in PERIPHERALS:
            expected = "1 changed, 1 added" if section == "storage_devices" else "1 changed"
            self.assertIn(f"  - {label}: changed ({expected})", text)
        self.assertIn("  - Audio cards: changed (1 removed)", text)
        self.assertIn("  - Display connectors: changed (1 changed)", text)
        self.assertIn("Firmware: changed", text)
        self.assertIn("  - firmware_file_count: changed (1 -> 3)", text)
        self.assertIn("  - firmware_errors: changed (0 items -> 1 item)", text)

        peripheral_text = text.split("Peripherals (informational):\n", 1)[1].split("\n\n", 1)[0]
        for identifier in ("video0", "input0", "hci0", "eth0", "sda", "sdb",
                           "card0", "card0-DP-1", "synthetic_driver", "synthetic_audio", "ahci"):
            self.assertNotIn(identifier, peripheral_text)

    def test_older_reports_are_marked_unknown(self):
        del self.before["details"]["peripherals"]
        del self.before["details"]["modules_and_firmware"]["firmware_file_count"]
        del self.before["details"]["modules_and_firmware"]["pci_devices"]
        del self.before["checks"]["sleep_check"]
        self.after["details"]["modules_and_firmware"]["firmware_file_count"] = 2
        self.after["details"]["modules_and_firmware"]["firmware_root"] = "/usr/lib/other-firmware"

        text = self.text()
        self.assertIn("Overall status: unknown (cannot compare)", text)
        self.assertIn("  - sleep_check: unknown (cannot compare) (unknown -> pass)", text)
        self.assertIn("  - PCI devices: unknown (cannot compare)", text)
        for _, _, _, label in PERIPHERALS:
            self.assertIn(
                f"  - {label}: unknown (cannot compare; before: unknown, after: detected)", text)
        self.assertIn("  - Audio cards: unknown (cannot compare; before: unknown, after: available)", text)
        self.assertIn("Firmware: changed", text)
        self.assertIn("  - Unknown data: firmware_file_count (before)", text)

    def test_unavailable_and_partially_unknown_peripherals(self):
        peripherals = self.after["details"]["peripherals"]
        peripherals["webcams"] = {"status": "unavailable", "devices": []}
        peripherals["bluetooth"] = {"status": "unreadable", "devices": []}
        peripherals["display_connectors"]["devices"][0]["enabled"] = None
        text = self.text()
        self.assertIn("  - Webcams: unknown (cannot compare; before: detected, after: unavailable)", text)
        self.assertIn("  - Bluetooth adapters: unknown (cannot compare; before: detected, after: unreadable)", text)
        self.assertIn("  - Display connectors: unknown (cannot compare) (1 unknown)", text)

    def test_text_is_scrubbed_and_control_characters_are_removed(self):
        self.before["details"]["serial"] = "PrivateSerialValue"
        self.after["details"]["ab_driver_readiness"]["active_driver"] = (
            "PrivateSerialValue\nInjected line\x1b[31m person@example.com")
        self.after["details"]["modules_and_firmware"]["firmware_root"] = "/home/privateuser/firmware"
        self.after["details"]["peripherals"]["storage_devices"]["devices"][0].update(
            driver="PrivateSerialValue", bound=True)
        text = self.text()
        for value in ("PrivateSerialValue", "person@example.com", "privateuser", "\x1b"):
            self.assertNotIn(value, text)
        self.assertNotIn("\nInjected line", text)
        self.assertIn("<redacted>", text)

    def test_invalid_input_keeps_error_exit_code(self):
        self.after["schema"] = "invalid"
        for extra in ((), ("--format", "json"), ("--format", "text")):
            with self.subTest(extra=extra):
                result = self.run_cli(*extra)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertIn("ERROR", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
        self.after = copy.deepcopy(self.before)
        result = self.run_cli("--format", "xml")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("ERROR", result.stderr)


if __name__ == "__main__":
    unittest.main()
