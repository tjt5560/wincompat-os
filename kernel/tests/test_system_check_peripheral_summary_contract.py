# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for the informational peripheral summary."""
from __future__ import annotations

import copy
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


FIXTURE = load("peripheral_summary_fixture", ROOT / "kernel/tests/test_system_check_compare_contract.py")
SC = load("peripheral_summary_system_check", ROOT / "kernel/systemd-image/wcos_system_check.py")

DRIVER_CATEGORIES = (
    ("webcams", "Webcams", "video"),
    ("input_devices", "Input devices", "input"),
    ("bluetooth", "Bluetooth adapters", "hci"),
    ("network_interfaces", "Network interfaces", "eth"),
)


def section(devices):
    return {"status": "detected" if devices else "none_detected",
            "informational": True, "devices": devices}


class SystemCheckPeripheralSummaryContract(unittest.TestCase):
    def setUp(self):
        self.report = FIXTURE.synthetic()
        self.report.setdefault("details", {})

    def render(self, report=None):
        report = self.report if report is None else report
        return SC.render_summary_text(report, bundle_dir_display="synthetic-bundle")

    def summary(self, report=None):
        text = self.render(report)
        start = text.index("Peripherals (informational):\n")
        return text[start:].split("\n\n", 1)[0]

    def test_counts_devices_unbound_drivers_and_display_states(self):
        peripherals = {}
        for key, _, prefix in DRIVER_CATEGORIES:
            peripherals[key] = section([
                {prefix if key != "network_interfaces" else "interface": prefix + "0",
                 "driver": "synthetic_driver", "bound": True},
                {prefix if key != "network_interfaces" else "interface": prefix + "1",
                 "driver": None, "bound": False},
            ])
        peripherals["display_connectors"] = section([
            {"connector": "card0-DP-1", "status": "connected", "enabled": True},
            {"connector": "card0-DP-2", "status": "connected", "enabled": False},
            {"connector": "card0-DP-3", "status": "disconnected", "enabled": False},
            {"connector": "card0-DP-4", "status": "unknown", "enabled": None},
        ])
        self.report["details"]["peripherals"] = peripherals
        original = copy.deepcopy(self.report)
        self.assertEqual(self.summary(), "\n".join([
            "Peripherals (informational):",
            "  - Webcams: 2 detected, 1 without a bound driver",
            "  - Input devices: 2 detected, 1 without a bound driver",
            "  - Bluetooth adapters: 2 detected, 1 without a bound driver",
            "  - Network interfaces: 2 detected, 1 without a bound driver",
            "  - Storage devices: missing",
            "  - HID devices: missing",
            "  - Display connectors: 2 connected, 1 disconnected, 1 unknown",
        ]))
        self.assertEqual(self.report, original)

    def test_distinguishes_empty_missing_unavailable_and_unreadable(self):
        self.report["details"]["peripherals"] = {
            "webcams": section([]),
            "bluetooth": {"status": "unavailable", "devices": []},
            "network_interfaces": {"status": "unreadable", "devices": []},
            "display_connectors": section([]),
        }
        self.assertEqual(self.summary(), "\n".join([
            "Peripherals (informational):",
            "  - Webcams: none detected",
            "  - Input devices: missing",
            "  - Bluetooth adapters: unavailable",
            "  - Network interfaces: unreadable",
            "  - Storage devices: missing",
            "  - HID devices: missing",
            "  - Display connectors: none detected",
        ]))

    def test_older_reports_show_missing_data(self):
        for details in (None, {}, {"peripherals": None}):
            with self.subTest(details=details):
                report = copy.deepcopy(self.report)
                if details is None:
                    report.pop("details", None)
                else:
                    report["details"] = details
                lines = self.summary(report).splitlines()[1:]
                self.assertEqual(len(lines), 7)
                self.assertTrue(all(line.endswith(": missing") for line in lines))

    def test_unknown_or_malformed_data_is_not_reported_as_empty(self):
        invalid = [
            [],
            {"status": "unexpected", "devices": []},
            {"status": [], "devices": []},
            {"status": "detected", "devices": []},
            {"status": "none_detected", "devices": [{"driver": None}]},
            {"status": "detected", "devices": "invalid"},
            {"status": "detected", "devices": [None]},
        ]
        for data in invalid:
            with self.subTest(data=data):
                self.report["details"]["peripherals"] = {"webcams": data, "display_connectors": data}
                summary = self.summary()
                self.assertIn("  - Webcams: unknown", summary)
                self.assertIn("  - Display connectors: unknown", summary)

        self.report["details"]["peripherals"] = {
            "webcams": section([
                {"video": "video0"},
                {"video": "video1", "driver": None, "bound": True},
                {"video": "video2", "driver": "synthetic_driver"},
            ]),
            "display_connectors": section([{"connector": "card0-DP-1"}]),
        }
        summary = self.summary()
        self.assertIn("  - Webcams: 3 detected, 0 without a bound driver, 2 with unknown driver", summary)
        self.assertIn("  - Display connectors: 0 connected, 0 disconnected, 1 unknown", summary)

    def test_skipped_peripheral_section_is_not_reported_as_empty(self):
        for status, expected in (("skip", "skipped"), ("not_installed", "unavailable"),
                                 ("unavailable", "unavailable"), ("unreadable", "unreadable"),
                                 ("unknown", "unknown")):
            with self.subTest(status=status):
                self.report["details"]["peripherals"] = {
                    "status": status,
                    "webcams": section([]),
                }
                self.assertIn(f"  - Webcams: {expected}", self.summary())

    def test_summary_omits_identifiers_and_scrubs_new_section(self):
        private = {
            "name": "PrivateDeviceName",
            "serial": "PrivateDeviceSerial",
            "address": "02:00:00:00:00:01",
            "ssid": "PrivateWifiNetwork",
        }
        self.report["details"]["peripherals"] = {
            "webcams": section([dict(private, video="video0", driver="PrivateDriver", bound=True)]),
            "network_interfaces": section([dict(private, interface="eth0", driver=None, bound=False)]),
            "display_connectors": section([dict(private, connector="card0-DP-1", status="PrivateStatus")]),
            "bluetooth": {"status": "PrivateStatus\nInjected line", "devices": []},
        }
        summary = self.summary()
        for value in (*private.values(), "PrivateDriver", "PrivateStatus", "Injected line",
                      "video0", "eth0", "card0-DP-1"):
            self.assertNotIn(value, summary)

        with mock.patch.object(SC, "_runtime_pii_tokens", return_value=("Webcams",)):
            self.assertIn("  - <redacted>: 1 detected", self.summary())

    def test_saved_bundle_contains_summary_and_preserves_report(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            sysfs, dev, proc = root / "sys", root / "dev", root / "proc"
            firmware, output = root / "firmware", root / "output"
            for path in (sysfs, dev, proc, firmware, output):
                path.mkdir()
            (proc / "modules").write_text("", encoding="utf-8")
            webcam = sysfs / "class/video4linux/video0"
            webcam.mkdir(parents=True)
            (webcam / "name").write_text("PrivateCameraName\n", encoding="utf-8")
            (sysfs / "class/bluetooth").mkdir(parents=True)

            def run(timestamp):
                return SC.run_system_check(
                    out_dir=output, usb_mounts=(), media_roots=(), desktop_dir=root,
                    tmp_dir=root, timestamp_utc=timestamp, sysfs_root=sysfs,
                    proc_root=proc, dev_root=dev, firmware_root=firmware,
                    allow_live_dmesg=False,
                )

            scrubbed_before_render = []
            original_scrub = SC.scrub_obj

            def capture_scrubbed(*args, **kwargs):
                report = original_scrub(*args, **kwargs)
                scrubbed_before_render.append(copy.deepcopy(report))
                return report

            with mock.patch.object(SC, "scrub_obj", side_effect=capture_scrubbed):
                first = run("20261227T120000Z")
            bundle = Path(first["bundle_dir"])
            saved = json.loads((bundle / "report.json").read_text(encoding="utf-8"))
            text = (bundle / "summary.txt").read_text(encoding="utf-8")
            self.assertEqual(saved, first["report"])
            self.assertTrue(scrubbed_before_render)
            self.assertEqual(saved, scrubbed_before_render[-1])
            self.assertIn("  - Webcams: 1 detected, 1 without a bound driver", text)
            self.assertIn("  - Bluetooth adapters: none detected", text)
            self.assertIn("  - Input devices: unavailable", text)
            self.assertNotIn("PrivateCameraName", text)
            self.assertIn(f"Overall Status: {saved['overall_status'].upper()}", text)
            self.assertEqual({p.name for p in bundle.iterdir()}, {"report.json", "summary.txt"})

            # Compare both renderings of the same report so changing host data,
            # such as free disk space, cannot affect the result.
            original = copy.deepcopy(saved)
            rendered = self.render(saved)
            with mock.patch.object(SC, "_render_peripheral_summary", return_value=[]):
                without_peripherals = self.render(saved)
            peripheral_section = self.summary(saved) + "\n"
            self.assertIn(peripheral_section, rendered)
            self.assertEqual(rendered.replace(peripheral_section, "", 1), without_peripherals)
            self.assertEqual(saved, original)


if __name__ == "__main__":
    unittest.main()
