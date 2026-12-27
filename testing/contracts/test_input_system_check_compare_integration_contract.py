#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration from generated input device reports to saved-report comparison."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
PRIVATE = ("PrivateInputName", "PrivateInputUnique",
           "PrivateInputPhysical", "PrivateInputSerial")


def load_fixture():
    path = ROOT / "testing/contracts/test_firmware_system_check_integration_contract.py"
    spec = importlib.util.spec_from_file_location("input_system_check_firmware_fixture", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


FIXTURE = load_fixture()


def binding(driver):
    return {"driver": driver, "bound": driver is not None}


class InputSystemCheckCompareIntegrationContract(unittest.TestCase):
    def setUp(self):
        self.fixture = FIXTURE.FirmwareSystemCheckIntegrationContract(
            "test_staging_removal_and_restaging_change_diagnostics")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.input = self.fixture.sysfs / "class/input"
        self.input.mkdir(parents=True)
        self.add_input(0, "synthetic_input")
        self.add_input(1, "synthetic_other")

    def add_input(self, index, driver):
        parent = self.fixture.sysfs / "devices" / f"synthetic-input-{index}"
        node = parent / "input" / f"input{index}"
        node.mkdir(parents=True)
        (node / "device").symlink_to(parent, target_is_directory=True)
        (node / "name").write_text(PRIVATE[0] + "\n", encoding="utf-8")
        (node / "uniq").write_text(PRIVATE[1] + "\n", encoding="utf-8")
        (node / "phys").write_text(PRIVATE[2] + "\n", encoding="utf-8")
        (parent / "serial").write_text(PRIVATE[3] + "\n", encoding="utf-8")
        (self.input / f"input{index}").symlink_to(node, target_is_directory=True)
        self.bind(index, driver)

    def bind(self, index, driver):
        link = self.fixture.sysfs / "devices" / f"synthetic-input-{index}" / "driver"
        if link.is_symlink():
            link.unlink()
        if driver is not None:
            target = self.fixture.sysfs / "bus/usb/drivers" / driver
            target.mkdir(parents=True, exist_ok=True)
            link.symlink_to(target, target_is_directory=True)

    def assert_private(self, content):
        for value in PRIVATE:
            self.assertNotIn(value.encode(), content)

    def generate(self):
        path = self.fixture.generate(0)
        for saved in path.parent.rglob("*"):
            if saved.is_file():
                self.assert_private(saved.read_bytes())
        return path

    def report(self, path):
        return json.loads(path.read_text(encoding="utf-8"))

    def inputs(self, path):
        return self.report(path)["details"]["peripherals"]["input_devices"]

    def legacy(self, path, missing="input_devices"):
        report = self.report(path)
        peripherals = report["details"]["peripherals"]
        if missing == "input_devices":
            del peripherals["input_devices"]
        elif missing == "peripherals":
            del report["details"]["peripherals"]
        else:
            del peripherals["input_devices"]["devices"][0]["driver"]
        target = self.fixture.reports / f"legacy-{missing}-{path.parent.name}.json"
        target.write_text(json.dumps(report), encoding="utf-8")
        return target

    def compare(self, before, after):
        f = self.fixture
        saved = f.snapshot(f.reports, f.sysfs, f.proc, f.dev)
        result = f.ok(f.run_cmd(
            "wcos_system_check_compare.py", "--before", before, "--after", after))
        self.assertEqual(result.stderr, "")
        self.assertEqual(saved, f.snapshot(f.reports, f.sysfs, f.proc, f.dev))
        self.assert_private((result.stdout + result.stderr).encode())
        doc = json.loads(result.stdout)
        self.assertEqual(doc["schema"], "wcos-system-check-compare-v1")
        self.assertEqual(doc["overall_status"]["change"], "unchanged")
        self.assertEqual(doc["checks"], {})
        self.assertEqual(doc["drivers"]["change"], "unchanged")
        self.assertEqual(doc["drivers"]["pci_devices"]["change"], "unchanged")
        return doc["drivers"]["input_devices"]

    def assert_change(self, before, after, old, new):
        self.assertEqual(self.compare(before, after), {
            "change": "changed",
            "informational": True,
            "devices": [{
                "device": {"input": "input0"},
                "change": "changed",
                "before": binding(old),
                "after": binding(new),
            }],
        })

    def test_changed_unbound_and_restored_input_driver(self):
        initial = self.generate()
        self.assertEqual(self.inputs(initial), {
            "status": "detected",
            "informational": True,
            "devices": [
                {"input": "input0", "driver": "synthetic_input", "bound": True},
                {"input": "input1", "driver": "synthetic_other", "bound": True},
            ],
        })
        self.bind(0, "synthetic_input_alt")
        changed = self.generate()
        self.bind(0, None)
        unbound = self.generate()
        self.bind(0, "synthetic_input")
        restored = self.generate()

        self.assert_change(initial, changed, "synthetic_input", "synthetic_input_alt")
        self.assert_change(changed, unbound, "synthetic_input_alt", None)
        self.assert_change(unbound, restored, None, "synthetic_input")
        self.assertEqual(self.compare(initial, restored),
                         {"change": "unchanged", "informational": True, "devices": []})

    def test_older_reports_without_input_data_are_unknown(self):
        before = self.generate()
        self.bind(0, "synthetic_input_alt")
        after = self.generate()
        for missing in ("input_devices", "peripherals", "driver"):
            old = self.legacy(before, missing)
            for saved, current, left, right in (
                (old, after, "unknown", "detected"),
                (after, old, "detected", "unknown"),
                (old, old, "unknown", "unknown"),
            ):
                with self.subTest(missing=missing, before=left, after=right):
                    self.assertEqual(self.compare(saved, current), {
                        "change": "unknown", "informational": True, "devices": [],
                        "before": left, "after": right,
                    })

    def test_empty_unavailable_and_unreadable_input_data(self):
        present = self.generate()
        for link in list(self.input.iterdir()):
            link.unlink()
        empty = self.generate()
        self.assertEqual(self.inputs(empty),
                         {"status": "none_detected", "informational": True, "devices": []})
        removed = self.compare(present, empty)
        self.assertEqual(removed["change"], "changed")
        self.assertIs(removed["informational"], True)
        self.assertEqual(
            [(entry["device"]["input"], entry["change"]) for entry in removed["devices"]],
            [("input0", "removed"), ("input1", "removed")])

        self.input.rmdir()
        unavailable = self.generate()
        self.assertEqual(self.inputs(unavailable)["status"], "unavailable")

        self.input.mkdir()
        self.add_input(2, "synthetic_input")
        (self.input / "input2").unlink()
        (self.input / "input2").symlink_to(
            self.fixture.sysfs / "devices/disconnected", target_is_directory=True)
        unreadable = self.generate()
        self.assertEqual(self.inputs(unreadable),
                         {"status": "unreadable", "informational": True, "devices": []})

        for path, status in ((unavailable, "unavailable"), (unreadable, "unreadable")):
            with self.subTest(status=status):
                self.assertEqual(self.compare(empty, path), {
                    "change": "unknown", "informational": True, "devices": [],
                    "before": "none_detected", "after": status,
                })

    def generate_unreadable(self):
        raise NotImplementedError


if __name__ == "__main__":
    unittest.main()
