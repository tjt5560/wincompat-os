#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: generate and compare complete and incomplete hardware inventories."""
from __future__ import annotations

from contextlib import contextmanager
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


BASE = load("firmware_pci_inventory_base",
            "testing/contracts/test_hid_pci_system_check_compare_integration_contract.py")
PRIVATE = (*BASE.PRIVATE, "PrivateFirmwareDirectory", "PrivateFirmwareFile")


def fw(status, errors=0, capped=False):
    return {"status": status, "unreadable_directory_count": errors, "capped": capped}


class FirmwarePCIInventoryCompareIntegrationContract(unittest.TestCase):
    def setUp(self):
        self.assertNotEqual(os.geteuid(), 0, "permission checks require a non-root user")
        self.h = BASE.HIDPCISystemCheckCompareIntegrationContract(
            "test_added_removed_and_rebound_devices")
        self.addCleanup(self.h.doCleanups)
        self.h.setUp()
        self.f = self.h.fixture
        self.firmware = self.f.firmware
        self.pci = self.h.pci

    def populate(self):
        self.firmware.mkdir(parents=True)
        (self.firmware / "one.bin").write_bytes(b"synthetic firmware")
        nested = self.firmware / "PrivateFirmwareDirectory"
        nested.mkdir()
        (nested / "PrivateFirmwareFile.bin").write_bytes(b"synthetic nested firmware")
        self.h.add_pci(1, driver="rtsx_pci")
        self.h.add_pci(2, driver=None)
        return nested

    @contextmanager
    def denied(self, path, mode=0):
        original = path.stat().st_mode & 0o777
        try:
            path.chmod(mode)
            yield
        finally:
            path.chmod(original)

    def private(self, content):
        for value in PRIVATE:
            self.assertNotIn(value, content)

    def generate(self, count, capped=False):
        f = self.f
        original_snapshot = f.snapshot
        original_run = f.run_cmd

        def snapshot(*directories):
            # Unreadable fixtures cannot be traversed by the shared snapshot helper.
            return original_snapshot(*[d for d in directories
                                       if d not in (f.sysfs, f.rootfs)])

        def run(script, *args):
            if not capped or script != "wcos_system_check.py":
                return original_run(script, *args)
            wrapper = (
                "import os, runpy, sys\n"
                "script, firmware = sys.argv[1:3]\n"
                "sys.path.insert(0, os.path.dirname(script))\n"
                "original = os.walk\n"
                "def walk(top, *args, **kwargs):\n"
                "    if os.fspath(top) == firmware:\n"
                "        for directory, _, _ in original(top, *args, **kwargs):\n"
                "            pass\n"
                "        yield firmware, [], ['synthetic.bin'] * 50000\n"
                "    else:\n"
                "        yield from original(top, *args, **kwargs)\n"
                "os.walk = walk\n"
                "sys.argv = [script, *sys.argv[3:]]\n"
                "runpy.run_path(script, run_name='__main__')\n"
            )
            return subprocess.run(
                [sys.executable, "-B", "-W", "error::ResourceWarning", "-c", wrapper,
                 str(ROOT / "kernel/systemd-image" / script), str(self.firmware),
                 *map(str, args)],
                cwd=f.base, env=f.env, capture_output=True, text=True, timeout=60)

        f.snapshot = snapshot
        f.run_cmd = run
        try:
            path = f.generate(count)
        finally:
            del f.snapshot
            del f.run_cmd
        for saved in path.parent.rglob("*"):
            if saved.is_file():
                self.private(saved.read_text(encoding="utf-8"))
        return path

    def modules(self, path):
        return self.h.report(path)["details"]["modules_and_firmware"]

    def compare(self, before, after):
        f = self.f
        saved = f.snapshot(f.reports)
        outputs = {}
        for fmt in ("json", "text"):
            result = f.ok(f.run_cmd(
                "wcos_system_check_compare.py", "--before", before, "--after", after,
                "--format", fmt))
            self.assertEqual(result.stderr, "")
            self.private(result.stdout)
            outputs[fmt] = result.stdout
        self.assertEqual(saved, f.snapshot(f.reports))
        doc = json.loads(outputs["json"])
        self.assertEqual(doc["schema"], "wcos-system-check-compare-v1")
        return doc, outputs["text"]

    def assert_firmware(self, before, after, left, right):
        doc, text = self.compare(before, after)
        complete = left["status"] == right["status"] == "complete"
        self.assertEqual(doc["firmware"]["firmware_inventory"], {
            "change": "unchanged" if complete else "unknown",
            "informational": True,
            "before": left,
            "after": right,
            "state_change": "unchanged" if left["status"] == right["status"] else "changed",
        })
        self.assertIn("Firmware inventory:", text)
        return doc, text

    def assert_pci_unknown(self, before, after, left, right):
        doc, text = self.compare(before, after)
        self.assertEqual(doc["drivers"]["other_pci_devices"], {
            "change": "unknown", "informational": True, "devices": [],
            "before": left, "after": right,
        })
        self.assertIn(
            f"Additional PCI devices: unknown (cannot compare; before: {left}, after: {right})",
            text)
        return doc, text

    def test_complete_inventories_and_duplicate_pci_changes(self):
        self.populate()
        before = self.generate(2)
        self.assertEqual(self.modules(before)["firmware_inventory"],
                         {"informational": True, **fw("complete")})
        same = self.generate(2)
        doc, text = self.assert_firmware(before, same, fw("complete"), fw("complete"))
        self.assertEqual(doc["drivers"]["other_pci_devices"], BASE.inventory_unchanged())
        self.assertIn("Firmware inventory: unchanged (complete -> complete)", text)

        self.h.bind(self.h.pcis[2], "pci", "rtsx_pci")
        self.h.add_pci(3, cls="0x060400", vendor="0x8086", device="0x1234", driver=None)
        after = self.generate(2)
        doc, text = self.compare(before, after)
        ident = {"class": "0x080501", "vendor": "0x10ec", "device": "0x5227"}
        bridge = {"class": "0x060400", "vendor": "0x8086", "device": "0x1234"}
        self.assertEqual(doc["drivers"]["other_pci_devices"], {
            "change": "changed", "informational": True,
            "devices": [
                {"device": bridge, "change": "added", "before": None,
                 "after": {"count": 1, "drivers": [BASE.binding(None)]}},
                {"device": ident, "change": "changed",
                 "before": {"count": 2, "drivers": [
                     BASE.binding(None), BASE.binding("rtsx_pci")]},
                 "after": {"count": 2, "drivers": [
                     BASE.binding("rtsx_pci"), BASE.binding("rtsx_pci")]}},
            ],
        })
        self.assertIn("2 device(s) [rtsx_pci x2]", text)
        reverse, _ = self.compare(after, before)
        self.assertEqual(
            [entry["change"] for entry in reverse["drivers"]["other_pci_devices"]["devices"]],
            ["removed", "changed"])

    def test_missing_unreadable_and_capped_firmware_inventories(self):
        missing = self.generate(0)
        nested = self.populate()
        complete = self.generate(2)

        with self.denied(nested):
            partial = self.generate(1)
        with self.denied(self.firmware):
            root_denied = self.generate(0)
        capped = self.generate(50000, capped=True)
        with self.denied(nested):
            both = self.generate(50000, capped=True)

        cases = (
            (missing, fw("missing")),
            (partial, fw("unreadable", 1)),
            (root_denied, fw("unreadable", 1)),
            (capped, fw("capped", capped=True)),
            (both, fw("unreadable", 1, capped=True)),
        )
        for path, state in cases:
            with self.subTest(state=state):
                self.assertEqual(self.modules(path)["firmware_inventory"],
                                 {"informational": True, **state})
                doc, _ = self.assert_firmware(complete, path, fw("complete"), state)
                if path == missing:
                    self.assertEqual(
                        [e["change"] for e in doc["drivers"]["other_pci_devices"]["devices"]],
                        ["removed"])
                else:
                    self.assertEqual(doc["drivers"]["other_pci_devices"],
                                     BASE.inventory_unchanged())
                self.assert_firmware(path, complete, state, fw("complete"))
                self.assert_firmware(path, path, state, state)

        _, text = self.compare(complete, both)
        self.assertIn("complete -> unreadable [1 unreadable, capped]", text)
        restored = self.generate(2)
        self.assert_firmware(complete, restored, fw("complete"), fw("complete"))

    def test_unreadable_pci_directory_saves_report_and_compares_as_unknown(self):
        self.populate()
        before = self.generate(2)
        for mode in (0, 0o111):
            with self.subTest(mode=oct(mode)):
                with self.denied(self.pci, mode):
                    denied = self.generate(2)
                report = self.h.report(denied)
                modules = report["details"]["modules_and_firmware"]
                self.assertEqual(modules["other_pci_devices"], BASE.inventory("unreadable"))
                self.assertEqual(modules["pci_devices"], [])
                self.assertEqual(modules["firmware_inventory"],
                                 {"informational": True, **fw("complete")})
                gpus = report["details"]["hw_report"]["sections"]["hwcheck"]["gpus"]
                self.assertEqual(gpus["pci_directory_status"], "unreadable")
                self.assertEqual(gpus["devices"], [])
                self.assertIn(report["checks"]["hw_preflight"]["status"], ("warn", "fail"))
                summary = (denied.parent / "summary.txt").read_text(encoding="utf-8")
                self.assertIn("pci_directory=unreadable", summary)

                doc, text = self.assert_pci_unknown(before, denied, "detected", "unreadable")
                self.assertEqual(doc["drivers"]["pci_devices"]["change"], "unknown")
                self.assertEqual(
                    [e["change"] for e in doc["drivers"]["pci_devices"]["devices"]],
                    ["unknown"])
                self.assertIn("PCI devices: unknown (cannot compare)", text)
                self.assertEqual(doc["firmware"]["firmware_inventory"]["change"], "unchanged")
                reverse, _ = self.assert_pci_unknown(denied, before, "unreadable", "detected")
                self.assertEqual(
                    [e["change"] for e in reverse["drivers"]["pci_devices"]["devices"]],
                    ["unknown"])
                self.assert_pci_unknown(denied, denied, "unreadable", "unreadable")

        restored = self.generate(2)
        doc, _ = self.compare(before, restored)
        self.assertEqual(doc["drivers"]["other_pci_devices"], BASE.inventory_unchanged())
        self.assertEqual(doc["drivers"]["pci_devices"]["change"], "unchanged")

    def test_partial_pci_and_combined_unreadable_inventories(self):
        nested = self.populate()
        before = self.generate(2)
        with self.denied(self.h.pcis[1] / "vendor"):
            partial = self.generate(2)
        self.assertEqual(self.modules(partial)["other_pci_devices"]["status"], "unreadable")
        self.assertEqual(len(self.modules(partial)["other_pci_devices"]["devices"]), 2)
        self.assert_pci_unknown(before, partial, "detected", "unreadable")
        self.assert_pci_unknown(partial, before, "unreadable", "detected")

        with self.denied(nested), self.denied(self.pci):
            combined = self.generate(1)
        self.assert_firmware(before, combined, fw("complete"), fw("unreadable", 1))
        self.assert_pci_unknown(before, combined, "detected", "unreadable")

        saved = self.f.sysfs / "saved-pci"
        self.pci.rename(saved)
        try:
            missing = self.generate(2)
        finally:
            saved.rename(self.pci)
        self.assertEqual(self.modules(missing)["other_pci_devices"]["status"], "unavailable")
        self.assert_pci_unknown(before, missing, "detected", "unavailable")

    def test_older_and_incomplete_saved_reports(self):
        self.populate()
        before = self.generate(2)
        report = self.h.report(before)
        modules = report["details"]["modules_and_firmware"]
        del modules["firmware_inventory"]
        del modules["other_pci_devices"]
        older = self.h.save_variant(report)

        report = self.h.report(before)
        modules = report["details"]["modules_and_firmware"]
        del modules["firmware_inventory"]["capped"]
        del modules["other_pci_devices"]["devices"][0]["bound"]
        incomplete = self.h.save_variant(report)

        for path in (older, incomplete):
            with self.subTest(report=path.name):
                doc, text = self.compare(path, before)
                self.assertEqual(doc["firmware"]["firmware_inventory"], {
                    "change": "unknown", "informational": True,
                    "before": "unknown", "after": fw("complete"),
                    "state_change": "unknown"})
                self.assertIn("Firmware inventory: unknown (cannot compare) (unknown -> complete)",
                              text)
                self.assert_pci_unknown(path, before, "unknown", "detected")
                doc, _ = self.compare(before, path)
                self.assertEqual(doc["firmware"]["firmware_inventory"]["after"], "unknown")
                self.assertEqual(doc["firmware"]["firmware_inventory"]["change"], "unknown")
                self.assert_pci_unknown(before, path, "detected", "unknown")


if __name__ == "__main__":
    unittest.main()
