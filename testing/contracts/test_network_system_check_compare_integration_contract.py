#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration from generated network interface reports to saved-report comparison."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import shutil
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
PRIVATE = ("02:00:00:00:00:01", "192.0.2.10", "PrivateWifiNetwork")


def load_fixture():
    path = ROOT / "testing/contracts/test_firmware_system_check_integration_contract.py"
    spec = importlib.util.spec_from_file_location("network_system_check_firmware_fixture", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


FIXTURE = load_fixture()


def binding(driver):
    return {"driver": driver, "bound": driver is not None}


class NetworkSystemCheckCompareIntegrationContract(unittest.TestCase):
    def setUp(self):
        self.fixture = FIXTURE.FirmwareSystemCheckIntegrationContract(
            "test_staging_removal_and_restaging_change_diagnostics")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.net = self.fixture.sysfs / "class/net"
        self.net.mkdir(parents=True)
        self.add_interface("eth0", "synthetic_net")
        self.add_interface("wlan0", "synthetic_wifi")
        for name in ("lo", "docker0", "veth123", "br-123", "virbr0"):
            self.add_virtual(name)

    def add_interface(self, name, driver):
        parent = self.parent(name)
        node = parent / "net" / name
        node.mkdir(parents=True)
        (node / "device").symlink_to(parent, target_is_directory=True)
        for key, value in zip(("address", "ip_address", "ssid"), PRIVATE):
            (node / key).write_text(value + "\n", encoding="utf-8")
        (self.net / name).symlink_to(node, target_is_directory=True)
        self.bind(parent, driver)
        return node

    def add_virtual(self, name):
        node = self.fixture.sysfs / "devices/virtual/net" / name
        node.mkdir(parents=True)
        (self.net / name).symlink_to(node, target_is_directory=True)
        return node

    def parent(self, name):
        return self.fixture.sysfs / "devices/pci0000" / ("synthetic-" + name)

    def bind(self, device, driver):
        link = device / "driver"
        if link.is_symlink():
            link.unlink()
        if driver is not None:
            target = self.fixture.sysfs / "bus/pci/drivers" / driver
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

    def network(self, path):
        return self.report(path)["details"]["peripherals"]["network_interfaces"]

    def legacy(self, path, missing):
        report = self.report(path)
        peripherals = report["details"]["peripherals"]
        if missing == "network_interfaces":
            del peripherals["network_interfaces"]
        elif missing == "peripherals":
            del report["details"]["peripherals"]
        else:
            del peripherals["network_interfaces"]["devices"][0]["driver"]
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
        return doc["drivers"]["network_interfaces"]

    def assert_change(self, before, after, old, new):
        self.assertEqual(self.compare(before, after), {
            "change": "changed",
            "informational": True,
            "devices": [{
                "device": {"interface": "eth0"},
                "change": "changed",
                "before": binding(old),
                "after": binding(new),
            }],
        })

    def test_changed_unbound_fallback_and_restored_network_driver(self):
        initial = self.generate()
        self.assertEqual(self.network(initial), {
            "status": "detected",
            "informational": True,
            "devices": [
                {"interface": "eth0", "driver": "synthetic_net", "bound": True},
                {"interface": "wlan0", "driver": "synthetic_wifi", "bound": True},
            ],
        })
        parent = self.parent("eth0")
        node = parent / "net/eth0"
        self.bind(parent, "synthetic_net_alt")
        changed = self.generate()
        self.bind(parent, None)
        unbound = self.generate()
        self.bind(node, "synthetic_net_direct")
        direct = self.generate()
        self.bind(node, None)
        self.bind(parent, "synthetic_net")
        restored = self.generate()

        self.assert_change(initial, changed, "synthetic_net", "synthetic_net_alt")
        self.assert_change(changed, unbound, "synthetic_net_alt", None)
        self.assert_change(unbound, direct, None, "synthetic_net_direct")
        self.assert_change(direct, restored, "synthetic_net_direct", "synthetic_net")
        self.assertEqual(self.compare(initial, restored),
                         {"change": "unchanged", "informational": True, "devices": []})

    def test_older_reports_without_network_data_are_unknown(self):
        before = self.generate()
        self.bind(self.parent("eth0"), "synthetic_net_alt")
        after = self.generate()
        for missing in ("network_interfaces", "peripherals", "driver"):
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

    def test_virtual_interfaces_and_missing_network_data(self):
        present = self.generate()
        self.add_virtual("tun0")
        (self.net / "docker0").unlink()
        virtual = self.generate()
        self.assertEqual(self.compare(present, virtual),
                         {"change": "unchanged", "informational": True, "devices": []})

        (self.net / "eth0").unlink()
        (self.net / "wlan0").unlink()
        empty = self.generate()
        self.assertEqual(self.network(empty),
                         {"status": "none_detected", "informational": True, "devices": []})
        removed = self.compare(present, empty)
        self.assertEqual(removed["change"], "changed")
        self.assertIs(removed["informational"], True)
        self.assertEqual(
            [(entry["device"]["interface"], entry["change"]) for entry in removed["devices"]],
            [("eth0", "removed"), ("wlan0", "removed")])
        added = self.compare(empty, present)
        self.assertEqual(
            [(entry["device"]["interface"], entry["change"]) for entry in added["devices"]],
            [("eth0", "added"), ("wlan0", "added")])

        shutil.rmtree(self.net)
        unavailable = self.generate()
        self.assertEqual(self.network(unavailable)["status"], "unavailable")

        self.net.mkdir()
        (self.net / "eth1").symlink_to(
            self.fixture.sysfs / "devices/disconnected", target_is_directory=True)
        unreadable = self.generate()
        self.assertEqual(self.network(unreadable),
                         {"status": "unreadable", "informational": True, "devices": []})

        for path, status in ((unavailable, "unavailable"), (unreadable, "unreadable")):
            with self.subTest(status=status):
                self.assertEqual(self.compare(empty, path), {
                    "change": "unknown", "informational": True, "devices": [],
                    "before": "none_detected", "after": status,
                })


if __name__ == "__main__":
    unittest.main()
