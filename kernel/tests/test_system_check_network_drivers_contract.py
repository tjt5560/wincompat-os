# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for informational network interface diagnostics."""
from __future__ import annotations

import builtins
import copy
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "kernel/systemd-image/wcos_system_check_compare.py"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


FIXTURE = load("network_contract_compare_fixture", ROOT / "kernel/tests/test_system_check_compare_contract.py")
SC = load("network_contract_system_check", ROOT / "kernel/systemd-image/wcos_system_check.py")


class SystemCheckNetworkDriversContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.sysfs = self.root / "sys"
        self.dev = self.root / "dev"
        self.net = self.sysfs / "class/net"
        self.net.mkdir(parents=True)
        self.dev.mkdir()

    def add_interface(self, name, driver="virtio_net"):
        parent = self.sysfs / "devices" / "pci0000" / ("synthetic-" + name)
        node = parent / "net" / name
        node.mkdir(parents=True)
        (node / "device").symlink_to(parent, target_is_directory=True)
        (node / "address").write_text("02:00:00:00:00:01\n", encoding="utf-8")
        (node / "ip_address").write_text("192.0.2.10\n", encoding="utf-8")
        (node / "ssid").write_text("PrivateWifiNetwork\n", encoding="utf-8")
        (self.net / name).symlink_to(node, target_is_directory=True)
        self.bind(name, driver)
        return node

    def bind(self, name, driver):
        link = self.sysfs / "devices" / "pci0000" / ("synthetic-" + name) / "driver"
        if link.is_symlink():
            link.unlink()
        if driver:
            target = self.sysfs / "bus/pci/drivers" / driver
            target.mkdir(parents=True, exist_ok=True)
            link.symlink_to(target, target_is_directory=True)

    def add_virtual(self, name, location="devices/virtual/net"):
        node = self.sysfs / location / name
        node.mkdir(parents=True)
        (self.net / name).symlink_to(node, target_is_directory=True)
        return node

    def add_virtuals(self):
        for name in ("lo", "docker0", "veth123", "br-123", "virbr0",
                     "tun0", "wg0", "renamed-virtual"):
            self.add_virtual(name)

    def network(self):
        return self.inspect()["network_interfaces"]

    def inspect(self):
        return SC.inspect_peripherals(sysfs_root=self.sysfs, dev_root=self.dev)

    def report(self):
        report = FIXTURE.synthetic()
        report["details"]["peripherals"] = self.inspect()
        return report

    def run_cli(self, before, after):
        a, b = self.root / "before.json", self.root / "after.json"
        a.write_text(json.dumps(before), encoding="utf-8")
        b.write_text(json.dumps(after), encoding="utf-8")
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        return subprocess.run(
            [sys.executable, "-W", "error::ResourceWarning", str(CLI),
             "--before", str(a), "--after", str(b)],
            capture_output=True, text=True, timeout=30, env=env, cwd=self.root,
        )

    def compare(self, before, after):
        result = self.run_cli(before, after)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        return json.loads(result.stdout)

    def test_records_hardware_interfaces_without_opening_files(self):
        self.add_virtuals()
        self.add_interface("wlan0", "iwlwifi")
        self.add_interface("eth0", "virtio_net")
        self.add_interface("enp0s3", None)
        self.add_virtual("eth0.10", "devices/pci0000/synthetic-eth0/net/eth0")

        def forbidden(*args, **kwargs):
            raise AssertionError("network inspection must not open files or devices")

        with mock.patch.object(builtins, "open", side_effect=forbidden), \
             mock.patch.object(os, "open", side_effect=forbidden), \
             mock.patch.object(Path, "open", side_effect=forbidden):
            data = SC._inspect_network_interfaces(self.sysfs)
        expected = {
            "status": "detected",
            "informational": True,
            "devices": [
                {"interface": "eth0", "driver": "virtio_net", "bound": True},
                {"interface": "wlan0", "driver": "iwlwifi", "bound": True},
                {"interface": "enp0s3", "driver": None, "bound": False},
            ],
        }
        self.assertEqual(data, expected)
        peripherals = self.inspect()
        self.assertEqual(peripherals["network_interfaces"], expected)
        encoded = json.dumps(peripherals)
        for value in ("02:00:00:00:00:01", "192.0.2.10", "PrivateWifiNetwork"):
            self.assertNotIn(value, encoded)

    def test_named_virtual_interfaces_are_skipped_even_with_parent(self):
        for name in ("lo", "docker0", "veth0", "br-test", "virbr0"):
            self.add_interface(name)
        self.assertEqual(self.network(),
                         {"status": "none_detected", "informational": True, "devices": []})

    def test_direct_driver_fallback(self):
        node = self.add_interface("eth0", None)
        driver = self.sysfs / "drivers/synthetic_net"
        driver.mkdir(parents=True)
        (node / "driver").symlink_to(driver, target_is_directory=True)
        self.assertEqual(self.network()["devices"],
                         [{"interface": "eth0", "driver": "synthetic_net", "bound": True}])

    def test_distinguishes_empty_unavailable_and_unreadable(self):
        self.add_virtuals()
        empty = self.report()
        self.assertEqual(empty["details"]["peripherals"]["network_interfaces"],
                         {"status": "none_detected", "informational": True, "devices": []})
        original = os.listdir

        def denied(path):
            if Path(path) == self.net:
                raise PermissionError("synthetic denial")
            return original(path)

        with mock.patch.object(SC.os, "listdir", side_effect=denied):
            unreadable = self.report()
        self.assertEqual(unreadable["details"]["peripherals"]["network_interfaces"]["status"], "unreadable")

        shutil.rmtree(self.net)
        unavailable = self.report()
        self.assertEqual(unavailable["details"]["peripherals"]["network_interfaces"]["status"], "unavailable")

        other = self.root / "other"
        other.mkdir()
        self.net.symlink_to(other, target_is_directory=True)
        self.assertEqual(self.network()["status"], "unavailable")

        self.assertEqual(self.compare(empty, empty)["drivers"]["network_interfaces"]["change"], "unchanged")
        for report, status in ((unreadable, "unreadable"), (unavailable, "unavailable")):
            with self.subTest(status=status):
                self.assertEqual(self.compare(empty, report)["drivers"]["network_interfaces"], {
                    "change": "unknown", "informational": True, "devices": [],
                    "before": "none_detected", "after": status,
                })

    def test_unreadable_or_disconnected_interface_is_not_unbound(self):
        node = self.add_interface("eth0")
        with mock.patch.object(SC.os, "readlink", side_effect=PermissionError("synthetic denial")):
            self.assertEqual(self.network()["status"], "unreadable")
        (node / "device").unlink()
        (node / "device").symlink_to(self.sysfs / "missing", target_is_directory=True)
        self.assertEqual(self.network()["status"], "unreadable")
        shutil.rmtree(node)
        self.assertEqual(self.network(),
                         {"status": "unreadable", "informational": True, "devices": []})

    def test_comparison_reports_changes_additions_and_removals(self):
        self.add_interface("eth0", "virtio_net")
        self.add_interface("eth1", None)
        self.add_interface("eth2", "e1000")
        before = self.report()
        self.bind("eth0", None)
        self.bind("eth1", "e1000")
        (self.net / "eth2").unlink()
        self.add_interface("wlan0", "iwlwifi")
        after = self.report()
        doc = self.compare(before, after)
        self.assertEqual(doc["drivers"]["network_interfaces"], {
            "change": "changed",
            "informational": True,
            "devices": [
                {"device": {"interface": "eth0"}, "change": "changed",
                 "before": {"driver": "virtio_net", "bound": True},
                 "after": {"driver": None, "bound": False}},
                {"device": {"interface": "eth1"}, "change": "changed",
                 "before": {"driver": None, "bound": False},
                 "after": {"driver": "e1000", "bound": True}},
                {"device": {"interface": "eth2"}, "change": "removed",
                 "before": {"driver": "e1000", "bound": True}, "after": None},
                {"device": {"interface": "wlan0"}, "change": "added",
                 "before": None, "after": {"driver": "iwlwifi", "bound": True}},
            ],
        })
        self.assertEqual(doc["overall_status"]["change"], "unchanged")
        self.assertEqual(doc["checks"], {})
        self.assertEqual(doc["drivers"]["change"], "unchanged")
        reordered = copy.deepcopy(after)
        reordered["details"]["peripherals"]["network_interfaces"]["devices"].reverse()
        self.assertEqual(self.compare(after, reordered)["drivers"]["network_interfaces"],
                         {"change": "unchanged", "informational": True, "devices": []})

    def test_older_reports_are_unknown(self):
        self.add_interface("eth0")
        current = self.report()
        old = copy.deepcopy(current)
        del old["details"]["peripherals"]["network_interfaces"]
        missing_driver = copy.deepcopy(current)
        del missing_driver["details"]["peripherals"]["network_interfaces"]["devices"][0]["driver"]
        for legacy in (old, missing_driver, FIXTURE.synthetic()):
            for before, after, left, right in (
                (legacy, legacy, "unknown", "unknown"),
                (legacy, current, "unknown", "detected"),
                (current, legacy, "detected", "unknown"),
            ):
                with self.subTest(left=left, right=right):
                    self.assertEqual(self.compare(before, after)["drivers"]["network_interfaces"], {
                        "change": "unknown", "informational": True, "devices": [],
                        "before": left, "after": right,
                    })

    def test_comparison_omits_extra_network_information(self):
        self.add_interface("wlan0")
        before = self.report()
        self.bind("wlan0", "iwlwifi")
        after = self.report()
        after["details"]["peripherals"]["network_interfaces"]["devices"][0].update({
            "address": "02:00:00:00:00:01",
            "ip_address": "192.0.2.10",
            "ssid": "PrivateWifiNetwork",
        })
        encoded = json.dumps(self.compare(before, after))
        for value in ("02:00:00:00:00:01", "192.0.2.10", "PrivateWifiNetwork",
                      '"address"', '"ip_address"', '"ssid"'):
            self.assertNotIn(value, encoded)
        self.assertEqual(json.loads((self.root / "before.json").read_text()), before)
        self.assertEqual(json.loads((self.root / "after.json").read_text()), after)

    def test_full_system_check_keeps_network_interfaces_informational(self):
        proc = self.root / "proc"
        firmware = self.root / "firmware"
        output = self.root / "output"
        for path in (proc, firmware, output):
            path.mkdir()
        (proc / "modules").write_text("", encoding="utf-8")

        def run(timestamp):
            return SC.run_system_check(
                out_dir=output, usb_mounts=(), media_roots=(), desktop_dir=self.root,
                tmp_dir=self.root, timestamp_utc=timestamp, sysfs_root=self.sysfs,
                proc_root=proc, dev_root=self.dev, firmware_root=firmware,
                allow_live_dmesg=False,
            )["report"]

        empty = run("20261227T120000Z")
        self.add_interface("eth0", None)
        present = run("20261227T120001Z")
        self.assertEqual(empty["overall_status"], present["overall_status"])
        self.assertEqual(
            {k: v["status"] for k, v in empty["checks"].items()},
            {k: v["status"] for k, v in present["checks"].items()},
        )
        self.assertEqual(present["details"]["peripherals"]["network_interfaces"]["devices"],
                         [{"interface": "eth0", "driver": None, "bound": False}])
        encoded = json.dumps(present)
        for value in ("02:00:00:00:00:01", "192.0.2.10", "PrivateWifiNetwork"):
            self.assertNotIn(value, encoded)
        self.assertEqual(self.compare(empty, present)["drivers"]["network_interfaces"]["change"], "changed")

    def test_invalid_network_data_is_rejected(self):
        self.add_interface("eth0")
        valid = self.report()
        device = {"interface": "eth0", "driver": "virtio_net", "bound": True}
        invalid = [
            None,
            [],
            {"status": "unexpected", "devices": []},
            {"status": "detected", "devices": []},
            {"status": "detected", "devices": [dict(device, interface="../PrivateWifiNetwork")]},
            {"status": "detected", "devices": [dict(device, interface="")]},
            {"status": "detected", "devices": [dict(device, interface=4)]},
            {"status": "detected", "devices": [device, device]},
            {"status": "detected", "devices": [dict(device, driver=4)]},
            {"status": "detected", "devices": [dict(device, bound=False)]},
        ]
        for data in invalid:
            with self.subTest(data=data):
                bad = copy.deepcopy(valid)
                bad["details"]["peripherals"]["network_interfaces"] = data
                result = self.run_cli(valid, bad)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertIn("ERROR", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertNotIn("PrivateWifiNetwork", result.stderr)


if __name__ == "__main__":
    unittest.main()
