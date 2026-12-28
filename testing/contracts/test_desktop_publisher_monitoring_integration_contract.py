#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: desktop status publisher to the desktop Security Center reader."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


publisher_tests = load(
    "wcos_publisher_integration_fixture",
    ROOT / "kernel/tests/test_desktop_security_status_monitoring_contract.py")
gate_tests = load(
    "wcos_publisher_integration_gate",
    ROOT / "security/scanner-proto/tests/test_open_gate_monitoring_health_contract.py")
desktop_tests = load(
    "wcos_publisher_integration_desktop",
    ROOT / "shell/native/tests/test_shell_security_monitoring_safety_contract.py")
og = gate_tests.og


class DesktopPublisherMonitoringIntegrationContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        desktop = desktop_tests.SecurityMonitoringContractTest
        cls.addClassCleanup(desktop.doClassCleanups)
        desktop.setUpClass()
        cls.reader = desktop.binary

    def setUp(self):
        p = publisher_tests.DesktopSecurityStatusMonitoring(
            "test_default_ignores_existing_health_record")
        self.addCleanup(p.doCleanups)
        p.setUp()
        self.p = p

        g = gate_tests.OpenGateMonitoringHealthContract("test_disabled_by_default")
        self.addCleanup(g.doCleanups)
        g.setUp()
        g.base.chmod(0o700)
        self.g = g
        private = g.base / "private-document.txt"
        g.data.rename(private)
        g.data = private
        g.health = p.health

    def start_gate(self):
        g = self.g.gate(events_health=str(self.p.health))
        self.assertTrue(self.p.health.is_file(), self.g.err.getvalue())
        self.g.send(g)
        g.event_output.flush()
        self.assertEqual([row["path"] for row in self.g.rows()], [str(self.g.data)])
        return g

    def wait_health(self, predicate):
        deadline = time.monotonic() + 5
        last = None
        while time.monotonic() < deadline:
            try:
                last = og._decode_monitoring_health(self.p.health.read_bytes())[1]
            except ValueError:
                last = None
            if last is not None and predicate(last):
                return last
            time.sleep(0.01)
        self.fail(f"open gate did not write expected health record: {last}")

    def assert_private(self, text):
        p = self.p
        for secret in (
            p.guest_path, os.path.dirname(p.guest_path), "wcos-private-monitor",
            str(p.root), str(p.fixture.tmp), str(self.g.base), str(ROOT),
            "private-document", "health.json", "events.jsonl",
            "/opt/example/app", "synthetic document",
        ):
            self.assertNotIn(secret, text)

    def read(self, enabled=True):
        p = self.p
        before = p.health.read_bytes() if p.health.exists() else None
        result = p.enabled() if enabled else p.publish()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        output = p.fixture.output
        raw = output.read_text(encoding="utf-8")
        self.assert_private(raw)
        self.assert_private(result.stdout + result.stderr)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o640)

        if before is None:
            self.assertFalse(p.health.exists())
        else:
            self.assertEqual(p.health.read_bytes(), before)

        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["WCOS_SECURITY_STATUS_FILE"] = str(output)
        reader = subprocess.run(
            [str(self.reader), "--env"], env=env, capture_output=True,
            text=True, timeout=20, check=False)
        self.assertEqual(reader.returncode, 0, reader.stderr)
        lines = reader.stdout.splitlines()
        self.assertTrue(lines, reader.stderr)
        display = [bytes.fromhex(line).decode("utf-8") for line in lines[1:]]
        self.assert_private("\n".join(display))
        self.assertEqual(output.read_text(encoding="utf-8"), raw)
        return json.loads(raw), lines[0], display

    def without_time(self, report):
        result = dict(report)
        result.pop("generated_at", None)
        return result

    def test_disabled_default_ignores_monitoring(self):
        initial, kind, display = self.read(enabled=False)
        self.assertNotIn("monitoring", initial)
        self.assertEqual((kind, display), ("legacy", []))
        self.assertFalse(self.p.health.exists())

        g = self.start_gate()
        g._handle_event(og.FanEvent(og.FAN_Q_OVERFLOW, -1, 0))
        self.wait_health(lambda h: h["dropped_events"] == 1)
        default, kind, display = self.read(enabled=False)
        self.assertEqual(self.without_time(default), self.without_time(initial))
        self.assertEqual((kind, display), ("legacy", []))

        service = (self.p.root / "etc/systemd/system/wcos-security-status.service").read_text()
        self.assertNotIn("--monitoring-health", service)
        self.assertEqual(og.GateConfig.parse(b"{}").events_health, "")

        # Returning to the default removes monitoring from an earlier enabled report.
        _, kind, _ = self.read(enabled=True)
        self.assertEqual(kind, "degraded")
        default, kind, display = self.read(enabled=False)
        self.assertEqual(self.without_time(default), self.without_time(initial))
        self.assertEqual((kind, display), ("legacy", []))

    def test_enabled_monitoring_reaches_desktop(self):
        g = self.start_gate()
        report, kind, display = self.read()
        self.assertEqual(report["monitoring"]["status"], "ok")
        self.assertEqual(report["monitoring"]["state"], "running")
        self.assertEqual(kind, "ok", display)
        self.assertIn("Dropped events: 0", display)
        self.assertTrue(any("Monitoring is healthy" in line for line in display), display)

        g._handle_event(og.FanEvent(og.FAN_Q_OVERFLOW, -1, 0))
        self.wait_health(lambda h: h["dropped_events"] == 1)
        report, kind, display = self.read()
        self.assertEqual(report["overall"], "degraded")
        self.assertEqual(report["monitoring"]["dropped_events"], 1)
        self.assertIn("monitoring_events_dropped", report["reasons"])
        self.assertEqual(kind, "degraded", display)
        self.assertIn("Dropped events: 1", display)
        self.assertNotIn("healthy", "\n".join(display))

        g._test_close()
        report, kind, display = self.read()
        self.assertEqual(report["monitoring"]["state"], "stopped")
        self.assertEqual(kind, "degraded", display)
        self.assertIn("Event monitoring state: stopped.", display)

        cleanup = self.p.fixture.publish("cleanup")
        self.assertEqual(cleanup.returncode, 0, cleanup.stdout + cleanup.stderr)
        self.assertFalse(self.p.fixture.output.exists())
        self.assertTrue(self.p.health.is_file())

    def test_missing_health_record_reaches_desktop_and_recovers(self):
        def check_missing():
            report, kind, display = self.read()
            self.assertEqual(report["overall"], "degraded")
            self.assertEqual(report["monitoring"]["status"], "degraded")
            self.assertIn("monitoring_health_missing", report["monitoring"]["reasons"])
            self.assertEqual(kind, "degraded", display)
            text = "\n".join(display)
            self.assertIn("missing", text)
            self.assertIn("unknown", text)
            self.assertNotIn("healthy", text)
            self.assertNotIn("Dropped events:", text)

        check_missing()
        g = self.start_gate()
        self.assertEqual(self.read()[1], "ok")
        saved = self.p.health.with_name("private-saved-health")
        self.p.health.rename(saved)
        try:
            check_missing()
            report, kind, display = self.read(enabled=False)
            self.assertNotIn("monitoring", report)
            self.assertEqual((kind, display), ("legacy", []))
        finally:
            saved.rename(self.p.health)
        report, kind, display = self.read()
        self.assertEqual(report["monitoring"]["status"], "ok")
        self.assertEqual(kind, "ok", display)
        g._test_close()


if __name__ == "__main__":
    unittest.main()
