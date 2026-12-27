# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for informational display connector diagnostics."""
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


FIXTURE = load("display_contract_compare_fixture", ROOT / "kernel/tests/test_system_check_compare_contract.py")
SC = load("display_contract_system_check", ROOT / "kernel/systemd-image/wcos_system_check.py")


class SystemCheckDisplayConnectorsContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.sysfs = self.root / "sys"
        self.dev = self.root / "dev"
        self.drm = self.sysfs / "class/drm"
        self.drm.mkdir(parents=True)
        self.dev.mkdir()

    def add_connector(self, name, status="connected", enabled="enabled"):
        node = self.sysfs / "devices" / "synthetic-gpu" / name
        node.mkdir(parents=True)
        if status is not None:
            (node / "status").write_text(status + "\n", encoding="utf-8")
        if enabled is not None:
            (node / "enabled").write_text(enabled + "\n", encoding="utf-8")
        (node / "edid").write_bytes(b"PrivateMonitorEDID")
        (node / "name").write_text("PrivateMonitorName\n", encoding="utf-8")
        (node / "serial").write_text("PrivateMonitorSerial\n", encoding="utf-8")
        (node / "ddc").symlink_to(node, target_is_directory=True)
        (self.drm / name).symlink_to(node, target_is_directory=True)
        return node

    def set_connector(self, name, status, enabled):
        node = self.drm / name
        (node / "status").write_text(status + "\n", encoding="utf-8")
        (node / "enabled").write_text(enabled + "\n", encoding="utf-8")

    def displays(self):
        return self.inspect()["display_connectors"]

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

    def test_records_connectors_and_reads_only_status_and_enabled(self):
        self.add_connector("card10-DP-1", "disconnected", "disabled")
        self.add_connector("card2-eDP-1", "unknown", "disabled")
        self.add_connector("card0-HDMI-A-1", "connected", "enabled")
        self.add_connector("card0-Writeback-1", "disconnected", "disabled")
        for skipped in ("card0", "card2", "card10", "renderD128", "controlD64"):
            node = self.drm / skipped
            node.mkdir()
            (node / "status").write_text("connected\n", encoding="utf-8")
            (node / "enabled").write_text("enabled\n", encoding="utf-8")
        (self.drm / "version").write_text("drm 1.1.0\n", encoding="utf-8")

        opened = []
        original = os.open

        def tracking_open(path, flags, *args, **kwargs):
            opened.append(Path(path))
            self.assertEqual(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC), 0)
            return original(path, flags, *args, **kwargs)

        with mock.patch.object(SC.os, "open", side_effect=tracking_open):
            data = SC._inspect_display_connectors(self.sysfs)
        expected = {
            "status": "detected",
            "informational": True,
            "devices": [
                {"connector": "card0-HDMI-A-1", "status": "connected", "enabled": True},
                {"connector": "card0-Writeback-1", "status": "disconnected", "enabled": False},
                {"connector": "card2-eDP-1", "status": "unknown", "enabled": False},
                {"connector": "card10-DP-1", "status": "disconnected", "enabled": False},
            ],
        }
        self.assertEqual(data, expected)
        self.assertEqual(
            set(opened),
            {self.drm / d["connector"] / attr
             for d in expected["devices"] for attr in ("status", "enabled")},
        )
        peripherals = self.inspect()
        self.assertEqual(peripherals["display_connectors"], expected)
        encoded = json.dumps(peripherals)
        for value in ("PrivateMonitorEDID", "PrivateMonitorName", "PrivateMonitorSerial"):
            self.assertNotIn(value, encoded)

    def test_distinguishes_empty_unavailable_and_unreadable(self):
        (self.drm / "card0").mkdir()
        (self.drm / "renderD128").mkdir()
        empty = self.report()
        self.assertEqual(empty["details"]["peripherals"]["display_connectors"],
                         {"status": "none_detected", "informational": True, "devices": []})
        original = os.listdir

        def denied(path):
            if Path(path) == self.drm:
                raise PermissionError("synthetic denial")
            return original(path)

        with mock.patch.object(SC.os, "listdir", side_effect=denied):
            unreadable = self.report()
        self.assertEqual(unreadable["details"]["peripherals"]["display_connectors"]["status"], "unreadable")

        shutil.rmtree(self.drm)
        unavailable = self.report()
        self.assertEqual(unavailable["details"]["peripherals"]["display_connectors"]["status"], "unavailable")

        other = self.root / "other"
        other.mkdir()
        self.drm.symlink_to(other, target_is_directory=True)
        self.assertEqual(self.displays()["status"], "unavailable")

        self.assertEqual(self.compare(empty, empty)["drivers"]["display_connectors"]["change"], "unchanged")
        for report, status in ((unreadable, "unreadable"), (unavailable, "unavailable")):
            with self.subTest(status=status):
                self.assertEqual(self.compare(empty, report)["drivers"]["display_connectors"], {
                    "change": "unknown", "informational": True, "devices": [],
                    "before": "none_detected", "after": status,
                })

    def test_unreadable_connector_does_not_hide_other_connectors(self):
        denied = self.add_connector("card0-DP-1")
        self.add_connector("card0-DP-2", None, "enabled")
        self.add_connector("card0-DP-3", "connected", None)
        linked = self.add_connector("card0-DP-4")
        (linked / "status").unlink()
        (linked / "status").symlink_to(linked / "edid")
        self.add_connector("card0-DP-5", "PrivateMonitorName", "enabled")
        removed = self.add_connector("card0-DP-6")
        shutil.rmtree(removed)
        fifo = self.add_connector("card0-DP-7")
        (fifo / "enabled").unlink()
        os.mkfifo(fifo / "enabled")
        self.add_connector("card0-HDMI-A-1")

        original = os.open

        def deny(path, flags, *args, **kwargs):
            if Path(path) == self.drm / denied.name / "enabled":
                raise PermissionError("synthetic denial")
            return original(path, flags, *args, **kwargs)

        with mock.patch.object(SC.os, "open", side_effect=deny):
            data = self.displays()
            report = self.report()
        self.assertEqual(data["status"], "detected")
        self.assertEqual(
            data["devices"],
            [{"connector": f"card0-DP-{i}", "status": "unknown", "enabled": None}
             for i in range(1, 8)]
            + [{"connector": "card0-HDMI-A-1", "status": "connected", "enabled": True}],
        )
        comparison = self.compare(report, report)["drivers"]["display_connectors"]
        self.assertEqual(comparison["change"], "unknown")
        self.assertEqual([d["change"] for d in comparison["devices"]], ["unknown"] * 7)

    def test_comparison_reports_changes_additions_and_removals(self):
        self.add_connector("card0-HDMI-A-1", "disconnected", "disabled")
        self.add_connector("card0-DP-1", "connected", "disabled")
        removed = self.add_connector("card0-DP-2")
        self.add_connector("card0-eDP-1")
        before = self.report()

        self.set_connector("card0-HDMI-A-1", "connected", "enabled")
        self.set_connector("card0-DP-1", "connected", "enabled")
        shutil.rmtree(removed)
        (self.drm / "card0-DP-2").unlink()
        self.add_connector("card1-Virtual-1")
        after = self.report()
        doc = self.compare(before, after)
        self.assertEqual(doc["drivers"]["display_connectors"], {
            "change": "changed",
            "informational": True,
            "devices": [
                {"device": {"connector": "card0-DP-1"}, "change": "changed",
                 "before": {"status": "connected", "enabled": False},
                 "after": {"status": "connected", "enabled": True}},
                {"device": {"connector": "card0-DP-2"}, "change": "removed",
                 "before": {"status": "connected", "enabled": True}, "after": None},
                {"device": {"connector": "card0-HDMI-A-1"}, "change": "changed",
                 "before": {"status": "disconnected", "enabled": False},
                 "after": {"status": "connected", "enabled": True}},
                {"device": {"connector": "card1-Virtual-1"}, "change": "added",
                 "before": None, "after": {"status": "connected", "enabled": True}},
            ],
        })
        self.assertEqual(doc["overall_status"]["change"], "unchanged")
        self.assertEqual(doc["checks"], {})
        self.assertEqual(doc["drivers"]["change"], "unchanged")

        reordered = copy.deepcopy(after)
        reordered["details"]["peripherals"]["display_connectors"]["devices"].reverse()
        self.assertEqual(self.compare(after, reordered)["drivers"]["display_connectors"],
                         {"change": "unchanged", "informational": True, "devices": []})

    def test_unknown_connector_is_not_treated_as_a_known_change(self):
        self.add_connector("card0-DP-1")
        self.add_connector("card0-DP-2")
        before = self.report()
        self.set_connector("card0-DP-1", "unknown", "disabled")
        after = self.report()
        # The enabled state is known on both sides and changed.
        self.assertEqual(self.compare(before, after)["drivers"]["display_connectors"]["devices"][0]["change"],
                         "changed")
        self.set_connector("card0-DP-1", "unknown", "enabled")
        after = self.report()
        self.assertEqual(self.compare(before, after)["drivers"]["display_connectors"], {
            "change": "unknown", "informational": True,
            "devices": [{
                "device": {"connector": "card0-DP-1"}, "change": "unknown",
                "before": {"status": "connected", "enabled": True},
                "after": {"status": "unknown", "enabled": True},
            }],
        })
        self.set_connector("card0-DP-2", "disconnected", "disabled")
        mixed = self.compare(before, self.report())["drivers"]["display_connectors"]
        self.assertEqual(mixed["change"], "changed")
        self.assertEqual([d["change"] for d in mixed["devices"]], ["unknown", "changed"])

    def test_older_reports_are_unknown(self):
        self.add_connector("card0-HDMI-A-1")
        current = self.report()
        old = copy.deepcopy(current)
        del old["details"]["peripherals"]["display_connectors"]
        for legacy in (old, FIXTURE.synthetic()):
            for before, after, left, right in (
                (legacy, legacy, "unknown", "unknown"),
                (legacy, current, "unknown", "detected"),
                (current, legacy, "detected", "unknown"),
            ):
                with self.subTest(left=left, right=right):
                    self.assertEqual(self.compare(before, after)["drivers"]["display_connectors"], {
                        "change": "unknown", "informational": True, "devices": [],
                        "before": left, "after": right,
                    })
        partial = copy.deepcopy(current)
        del partial["details"]["peripherals"]["display_connectors"]["devices"][0]["enabled"]
        self.assertEqual(self.compare(current, partial)["drivers"]["display_connectors"]["change"], "unknown")

    def test_comparison_omits_extra_monitor_information(self):
        self.add_connector("card0-HDMI-A-1", "disconnected", "disabled")
        before = self.report()
        self.set_connector("card0-HDMI-A-1", "connected", "enabled")
        after = self.report()
        after["details"]["peripherals"]["display_connectors"]["devices"][0].update({
            "edid": "PrivateMonitorEDID",
            "name": "PrivateMonitorName",
            "serial": "PrivateMonitorSerial",
        })
        encoded = json.dumps(self.compare(before, after))
        for value in ("PrivateMonitorEDID", "PrivateMonitorName", "PrivateMonitorSerial",
                      '"edid"', '"serial"', '"name"'):
            self.assertNotIn(value, encoded)
        self.assertEqual(json.loads((self.root / "before.json").read_text()), before)
        self.assertEqual(json.loads((self.root / "after.json").read_text()), after)

    def test_full_system_check_keeps_display_connectors_informational(self):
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
        self.add_connector("card0-HDMI-A-1")
        present = run("20261227T120001Z")
        self.assertEqual(empty["overall_status"], present["overall_status"])
        self.assertEqual(
            {k: v["status"] for k, v in empty["checks"].items()},
            {k: v["status"] for k, v in present["checks"].items()},
        )
        self.assertEqual(present["details"]["peripherals"]["display_connectors"]["devices"],
                         [{"connector": "card0-HDMI-A-1", "status": "connected", "enabled": True}])
        encoded = json.dumps(present)
        for value in ("PrivateMonitorEDID", "PrivateMonitorName", "PrivateMonitorSerial"):
            self.assertNotIn(value, encoded)
        self.assertEqual(self.compare(empty, present)["drivers"]["display_connectors"]["change"], "changed")

    def test_invalid_display_data_is_rejected(self):
        self.add_connector("card0-HDMI-A-1")
        valid = self.report()
        device = {"connector": "card0-HDMI-A-1", "status": "connected", "enabled": True}
        invalid = [
            None,
            [],
            {"status": "unexpected", "devices": []},
            {"status": "detected", "devices": []},
            {"status": "detected", "devices": [dict(device, connector="PrivateMonitorName")]},
            {"status": "detected", "devices": [device, device]},
            {"status": "detected", "devices": [dict(device, status="PrivateMonitorName")]},
            {"status": "detected", "devices": [dict(device, status=[])]},
            {"status": "detected", "devices": [dict(device, enabled="enabled")]},
        ]
        for data in invalid:
            with self.subTest(data=data):
                bad = copy.deepcopy(valid)
                bad["details"]["peripherals"]["display_connectors"] = data
                result = self.run_cli(valid, bad)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertIn("ERROR", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertNotIn("PrivateMonitorName", result.stderr)


if __name__ == "__main__":
    unittest.main()
