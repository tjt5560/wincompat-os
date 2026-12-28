# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for firmware inventory and additional PCI comparisons."""
from __future__ import annotations

import copy
import importlib.util
import json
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


FIXTURE = load("firmware_pci_compare_fixture", ROOT / "kernel/tests/test_system_check_compare_contract.py")
CMP = load("firmware_pci_compare", CLI)


def pci(driver=None, device="0x5227", cls="0x080501"):
    return {"class": cls, "vendor": "0x10ec", "device": device,
            "driver": driver, "bound": driver is not None}


def report(devices=(), firmware="complete"):
    doc = FIXTURE.synthetic()
    modules = doc["details"]["modules_and_firmware"]
    modules["firmware_inventory"] = {
        "status": firmware,
        "informational": True,
        "unreadable_directory_count": 1 if firmware == "unreadable" else 0,
        "capped": firmware == "capped",
    }
    modules["other_pci_devices"] = {
        "status": "detected" if devices else "none_detected",
        "informational": True,
        "devices": list(devices),
    }
    return doc


def modules(doc):
    return doc["details"]["modules_and_firmware"]


class SystemCheckFirmwarePCICompareContract(unittest.TestCase):
    def compare(self, before, after):
        original = copy.deepcopy((before, after))
        a = CMP.validate(copy.deepcopy(before), "before report")
        b = CMP.validate(copy.deepcopy(after), "after report")
        result = CMP.compare(a, b)
        text = CMP.render_text(result, CMP.Scrubber([a, b]))
        self.assertEqual((before, after), original)
        return result, text

    def test_firmware_inventory_states_and_no_paths(self):
        before = report()
        result, text = self.compare(before, copy.deepcopy(before))
        self.assertEqual(result["firmware"]["firmware_inventory"]["change"], "unchanged")
        self.assertIn("Firmware inventory: unchanged (complete -> complete)", text)

        for state in ("missing", "unreadable", "capped", "skipped"):
            with self.subTest(state=state):
                after = report(firmware=state)
                modules(after)["firmware_inventory"]["firmware_root"] = "/private-inventory/firmware"
                modules(after)["firmware_inventory"]["path"] = "/private-inventory/firmware"
                result, text = self.compare(before, after)
                inventory = result["firmware"]["firmware_inventory"]
                self.assertTrue(inventory["informational"])
                self.assertEqual(inventory["change"], "unknown")
                self.assertEqual(inventory["state_change"], "changed")
                self.assertEqual(inventory["before"]["status"], "complete")
                self.assertEqual(inventory["after"]["status"], state)
                self.assertIn(f"complete -> {state}", text)
                self.assertIn("recorded state changed", text)
                self.assertNotIn("/private-inventory", json.dumps(inventory) + text)
                self.assertNotIn("/usr/lib/firmware", json.dumps(inventory) + text)

                same, _ = self.compare(after, copy.deepcopy(after))
                self.assertEqual(same["firmware"]["firmware_inventory"]["change"], "unknown")
                self.assertEqual(same["firmware"]["firmware_inventory"]["state_change"], "unchanged")

    def test_duplicate_devices_are_order_independent_groups(self):
        before = report([pci("driver_a"), pci(None), pci("driver_a")])
        after = report([pci("driver_a"), pci("driver_a"), pci(None)])
        result, text = self.compare(before, after)
        self.assertEqual(result["drivers"]["other_pci_devices"], {
            "change": "unchanged", "informational": True, "devices": [],
        })
        self.assertIn("Additional PCI devices: unchanged", text)

        after = report([pci("driver_b"), pci(None), pci("driver_a")])
        result, text = self.compare(before, after)
        data = result["drivers"]["other_pci_devices"]
        self.assertEqual(data["change"], "changed")
        self.assertEqual(len(data["devices"]), 1)
        entry = data["devices"][0]
        self.assertEqual(entry["change"], "changed")
        self.assertEqual(entry["before"]["count"], 3)
        self.assertEqual(entry["after"]["count"], 3)
        self.assertIn("driver_a x2", text)
        self.assertIn("driver_b x1", text)
        self.assertIn("unbound x1", text)

        duplicate = report([pci("driver_a"), pci("driver_a"), pci("driver_a"), pci(None)])
        result, _ = self.compare(before, duplicate)
        entry = result["drivers"]["other_pci_devices"]["devices"][0]
        self.assertEqual((entry["change"], entry["after"]["count"]), ("changed", 4))

    def test_added_and_removed_groups(self):
        before = report([pci("driver_a"), pci("driver_a")])
        after = report([pci(None, device="0x1234", cls="0x060000")])
        result, text = self.compare(before, after)
        entries = result["drivers"]["other_pci_devices"]["devices"]
        self.assertEqual([e["change"] for e in entries], ["added", "removed"])
        self.assertEqual(entries[1]["before"]["count"], 2)
        self.assertIn("Additional PCI devices: changed (1 added, 1 removed)", text)
        self.assertIn("device=0x5227: removed", text)

    def test_older_and_incomplete_reports_are_unknown(self):
        full = report([pci("driver_a"), pci("driver_a")])
        old = copy.deepcopy(full)
        del modules(old)["firmware_inventory"]
        del modules(old)["other_pci_devices"]

        variants = [old]
        for status in ("unavailable", "unreadable", "unknown"):
            doc = report()
            modules(doc)["other_pci_devices"]["status"] = status
            modules(doc)["firmware_inventory"] = None
            variants.append(doc)

        partial = report([pci("driver_a")])
        modules(partial)["other_pci_devices"]["status"] = "unreadable"
        variants.append(partial)

        for field, value in (
            ("class", "unknown"), ("vendor", "unknown"), ("device", "unknown"),
            ("bound", None), ("driver", ["invalid"]),
        ):
            doc = copy.deepcopy(full)
            modules(doc)["other_pci_devices"]["devices"][0][field] = value
            variants.append(doc)

        skipped = copy.deepcopy(full)
        FIXTURE.set_check(skipped, "modules_and_firmware", "skip")
        variants.append(skipped)

        for variant in variants:
            for before, after in ((full, variant), (variant, full), (variant, variant)):
                with self.subTest(before=modules(before).get("other_pci_devices"),
                                  after=modules(after).get("other_pci_devices")):
                    result, text = self.compare(before, after)
                    data = result["drivers"]["other_pci_devices"]
                    self.assertEqual(data["change"], "unknown")
                    self.assertEqual(data["devices"], [])
                    self.assertIn("Additional PCI devices: unknown", text)

        for before, after in ((full, old), (old, full), (old, old)):
            result, text = self.compare(before, after)
            self.assertEqual(result["firmware"]["firmware_inventory"]["change"], "unknown")
            self.assertIn("Firmware inventory: unknown", text)

    def test_privacy_and_informational_aggregates(self):
        before = report([pci("driver_a")])
        after = report([pci("/home/privateperson/driver")])
        result, text = self.compare(before, after)
        self.assertEqual(result["drivers"]["other_pci_devices"]["change"], "unknown")
        self.assertNotIn("privateperson", json.dumps(result) + text)

        after = report([pci("PrivateDriverToken")])
        modules(after)["other_pci_devices"]["devices"][0].update({
            "serial": "PrivateDriverToken", "name": "PrivatePCIName",
        })
        modules(after)["firmware_inventory"] = modules(report(firmware="capped"))["firmware_inventory"]
        result, text = self.compare(before, after)
        encoded = json.dumps(result) + text
        self.assertNotIn("PrivateDriverToken", encoded)
        self.assertNotIn("PrivatePCIName", encoded)

        baseline_before, baseline_after = copy.deepcopy(before), copy.deepcopy(after)
        for doc in (baseline_before, baseline_after):
            del modules(doc)["firmware_inventory"]
            del modules(doc)["other_pci_devices"]
        baseline, _ = self.compare(baseline_before, baseline_after)
        self.assertEqual(result["overall_status"], baseline["overall_status"])
        self.assertEqual(result["drivers"]["change"], baseline["drivers"]["change"])
        self.assertEqual(result["firmware"]["change"], baseline["firmware"]["change"])
        self.assertEqual(result["firmware"]["fields"], baseline["firmware"]["fields"])
        self.assertEqual(result["checks"], baseline["checks"])

    def test_cli_preserves_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            before, after = root / "before.json", root / "after.json"
            before.write_text(json.dumps(report([pci("driver_a")])), encoding="utf-8")
            after.write_text(json.dumps(report([], firmware="unreadable")), encoding="utf-8")

            def run(fmt):
                return subprocess.run(
                    [sys.executable, str(CLI), "--before", str(before), "--after", str(after),
                     "--format", fmt],
                    capture_output=True, text=True, timeout=30, check=False,
                )

            for fmt in ("json", "text"):
                proc = run(fmt)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                if fmt == "json":
                    doc = json.loads(proc.stdout)
                    self.assertEqual(doc["drivers"]["other_pci_devices"]["devices"][0]["change"], "removed")
                else:
                    self.assertIn("Firmware inventory:", proc.stdout)
                    self.assertIn("Additional PCI devices:", proc.stdout)

            after.write_text("{invalid", encoding="utf-8")
            for fmt in ("json", "text"):
                self.assertEqual(run(fmt).returncode, 2)


if __name__ == "__main__":
    unittest.main()
