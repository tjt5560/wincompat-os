#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: open-gate health through staged status to the desktop reader.

The open gate receives synthetic fanotify events. Clean files and EICAR generated at
runtime are checked by the real security broker. The desktop publisher is not used.
"""
from __future__ import annotations

import asyncio
import contextlib
import errno
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SP = ROOT / "security/scanner-proto"
STAGER = ROOT / "kernel/systemd-image/desktop/stage_security_status.py"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


gate_tests = load("wcos_staged_health_gate_fixture",
                  SP / "tests/test_open_gate_monitoring_health_contract.py")
desktop_tests = load("wcos_staged_health_desktop_fixture",
                     ROOT / "shell/native/tests/test_shell_security_monitoring_safety_contract.py")
og = gate_tests.og
if str(SP) not in sys.path:
    sys.path.insert(0, str(SP))
import wcos_dbus as wd  # noqa: E402


class StagedMonitoringHealthIntegrationContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        td = tempfile.TemporaryDirectory(prefix="wcos-health-", dir="/tmp")
        cls.addClassCleanup(td.cleanup)
        cls.shared = Path(td.name).resolve()
        cls.env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        cls.env.update(HOME=str(cls.shared), TMPDIR=str(cls.shared),
                       PYTHONDONTWRITEBYTECODE="1")
        cls.env.pop("WCOS_SECURITY_STATUS_FILE", None)

        root = cls.shared / "rootfs"
        (root / "etc/wcos/security").mkdir(parents=True)
        gid = os.getgid()
        (root / "etc/group").write_text(
            f"wcos-users:x:{gid}:wcos-user\nwcos-app:x:{gid + 1}:\n", encoding="utf-8")
        (root / "etc/passwd").write_text(
            f"wcos-user:x:1002:{gid}::/:/bin/false\n"
            f"wcos-app:x:1001:{gid + 1}::/:/bin/false\n", encoding="utf-8")
        shutil.copyfile(SP / "dbus/broker.guest.json", root / "etc/wcos/security/broker.json")
        result = subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", str(STAGER), str(root)],
            cwd=cls.shared, env=cls.env, capture_output=True, text=True, timeout=60, check=False)
        if result.returncode:
            raise AssertionError(result.stdout + result.stderr)
        # Use a relocated copy so the status command cannot rely on the original staging location.
        moved = cls.shared / "relocated"
        (root / "usr/lib/wcos/security").rename(moved)
        cls.status = moved / "security_center_status.py"

        desktop = desktop_tests.SecurityMonitoringContractTest
        cls.addClassCleanup(desktop.doClassCleanups)
        desktop.setUpClass()
        cls.reader = desktop.binary

        cls.loop = asyncio.new_event_loop()
        cls.thread = threading.Thread(target=cls.loop.run_forever, daemon=True)
        cls.thread.start()
        cls.addClassCleanup(cls.stop_loop)
        broker_status = cls.shared / "broker-status"
        broker_status.mkdir()
        cls.socket = cls.shared / "gate.sock"
        cls.service = wd.SecurityService(wd.Config(status_dir=str(broker_status),
                                                   gate_socket=str(cls.socket)))
        logs = io.StringIO()
        with contextlib.redirect_stdout(logs), contextlib.redirect_stderr(logs):
            asyncio.run_coroutine_threadsafe(cls.service.start_gate_socket(), cls.loop).result(30)
        cls.addClassCleanup(
            lambda: asyncio.run_coroutine_threadsafe(cls.service.stop(), cls.loop).result(30))

    @classmethod
    def stop_loop(cls):
        cls.loop.call_soon_threadsafe(cls.loop.stop)
        cls.thread.join(timeout=10)
        cls.loop.close()

    def setUp(self):
        f = gate_tests.OpenGateMonitoringHealthContract("test_disabled_by_default")
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.f = f
        f.base.chmod(0o700)
        self.private = f.base / "private-document.txt"
        f.data.rename(self.private)
        f.data = self.private
        self.eicar = b"".join([
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
            b"EICAR-STANDARD-ANTIVIRUS-",
            b"TEST-FILE!$H+H*",
        ])
        self.bad = f.base / "private-detected.bin"
        self.bad.write_bytes(b"MZ\x90\x00" + self.eicar)
        self.clean = f.base / "private-clean.bin"
        self.clean.write_bytes(b"MZ\x90\x00" + b"harmless" * 16)
        self.report = f.base / "report.json"

    def gate(self, **kw):
        g = self.f.gate(events_health=str(self.f.health), **kw)
        g.cfg.broker_socket = str(self.socket)
        g.cfg.deadline_s = 10.0
        self.assertTrue(self.f.health.is_file(), self.f.err.getvalue())
        return g

    def write(self, g, path=None):
        self.f.send(g, path=path or self.private)
        g.event_output.flush()

    def health(self, predicate=lambda doc: True):
        deadline = time.monotonic() + 5
        last = None
        while time.monotonic() < deadline:
            try:
                last = og._decode_monitoring_health(self.f.health.read_bytes())[1]
            except ValueError:
                last = None
            if last is not None and predicate(last):
                return last
            time.sleep(0.01)
        self.fail(f"open gate did not write expected health record: {last}")

    def assert_private(self, text):
        for secret in (str(self.f.base), str(self.shared), str(ROOT), "private-",
                       "health.json", "events.jsonl", "/opt/example/app",
                       "synthetic document", "synthetic failure"):
            self.assertNotIn(secret, text)
        self.assertNotIn(self.eicar.decode("ascii"), text)

    def cli(self, *args):
        extra = []
        for flag in ("broker-status", "defs-dir", "keys-dir", "quarantine-dir",
                     "alerts-log", "exclusions-file"):
            extra += ["--" + flag, str(self.f.base / ("private-unused-" + flag))]
        return subprocess.run(
            [sys.executable, "-I", "-B", "-W", "error::ResourceWarning",
             str(self.status), *extra, *map(str, args)],
            cwd=self.f.base, env=self.env, capture_output=True, text=True,
            timeout=30, check=False)

    def read_desktop(self):
        env = dict(self.env, WCOS_SECURITY_STATUS_FILE=str(self.report))
        r = subprocess.run([str(self.reader), "--env"], env=env, capture_output=True,
                           text=True, timeout=20, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = r.stdout.splitlines()
        self.assertTrue(lines, r.stderr)
        return lines[0], [bytes.fromhex(line).decode("utf-8") for line in lines[1:]]

    def publish(self):
        f = self.f
        before = f.health.read_bytes() if f.health.exists() else None
        r = self.cli("--monitoring-health", f.health, "--output", self.report)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(r.stderr, "")
        raw = self.report.read_text(encoding="utf-8")
        self.assert_private(raw)
        self.assert_private(r.stdout)
        if before is None:
            self.assertFalse(f.health.exists())
        else:
            self.assertEqual(f.health.read_bytes(), before)
        doc = json.loads(raw)
        kind, lines = self.read_desktop()
        self.assert_private("\n".join(lines))
        self.assertIn("monitoring", doc)
        return doc, kind, lines

    def assert_scanning(self, g):
        f = self.f
        denied = len(g.denied_events)
        for path, expected in ((self.clean, og.FAN_ALLOW), (self.bad, og.FAN_DENY)):
            start = len(f.responses)
            fd = os.open(path, os.O_RDONLY)
            link = f.proc / "self" / "fd" / str(fd)
            if link.is_symlink():
                link.unlink()
            link.symlink_to(path)
            size = og.EVENT_STRUCT.size
            event = og.EVENT_STRUCT.pack(size, og.FANOTIFY_METADATA_VERSION, 0, size,
                                         og.FAN_OPEN_PERM, fd, gate_tests.PID)
            os.write(g._test_write, event)
            deadline = time.monotonic() + 10
            while len(f.responses) == start and time.monotonic() < deadline:
                g.step(timeout=0.02)
            self.assertEqual(f.responses[start:], [expected], path.name)
        reasons = [(d.get("path"), d.get("reason")) for d in g.denied_events[denied:]]
        self.assertEqual(reasons, [(str(self.bad), "malicious")])

    def assert_degraded(self, result, reason):
        doc, kind, lines = result
        self.assertEqual(doc["overall"], "degraded")
        self.assertEqual(doc["monitoring"]["status"], "degraded")
        self.assertIn(reason, doc["reasons"])
        self.assertIn(reason, doc["monitoring"]["reasons"])
        self.assertEqual(kind, "degraded", lines)
        self.assertNotIn("healthy", "\n".join(lines))
        return doc["monitoring"], lines

    def test_healthy_monitoring_and_default_report(self):
        f = self.f
        g = self.gate(events_rotation=True, events_segments=3)
        self.write(g)
        self.assertEqual([r["path"] for r in f.rows()], [str(self.private)])
        self.assert_scanning(g)
        doc, kind, lines = self.publish()
        self.assertEqual(kind, "ok", lines)
        self.assertEqual(doc["monitoring"]["status"], "ok")
        self.assertEqual(doc["monitoring"]["state"], "running")
        self.assertIn("Dropped events: 0", lines)
        self.assertIn("Output failures: 0", lines)
        self.assertTrue(any("Monitoring is healthy" in line for line in lines), lines)

        default = self.cli("--output", self.report)
        self.assertEqual(default.returncode, 0, default.stdout + default.stderr)
        self.assertNotIn("monitoring", json.loads(self.report.read_text()))
        self.assertEqual(self.read_desktop(), ("legacy", []))
        self.assertEqual(og.GateConfig.parse(b"{}").events_health, "")

        g._test_close()
        doc, kind, lines = self.publish()
        self.assertEqual(doc["monitoring"]["state"], "stopped")
        self.assertEqual(kind, "ok", lines)
        self.assertIn("Event monitoring state: stopped.", lines)
        self.assertNotIn("Monitoring is healthy", "\n".join(lines))

    def test_dropped_events_reach_desktop(self):
        f = self.f
        g = self.gate()
        self.write(g)
        self.assertEqual(self.publish()[1], "ok")
        g._handle_event(og.FanEvent(og.FAN_Q_OVERFLOW, -1, 0))
        f.send(g, pid=9999)
        self.health(lambda h: h["dropped_events"] == 2)
        monitoring, lines = self.assert_degraded(self.publish(), "monitoring_events_dropped")
        self.assertEqual(monitoring["dropped_events"], 2)
        self.assertEqual(monitoring["output_failures"], 0)
        self.assertIn("Dropped events: 2", lines)
        self.assert_scanning(g)
        g._test_close()
        monitoring, lines = self.assert_degraded(self.publish(), "monitoring_events_dropped")
        self.assertEqual(monitoring["state"], "stopped")
        self.assertIn("Dropped events: 2", lines)

    def test_rotation_loss_reaches_desktop(self):
        f = self.f
        patcher = mock.patch.object(og, "EVENT_MAX_FILE", 900)
        patcher.start()
        self.addCleanup(patcher.stop)
        g = self.gate(events_rotation=True, events_segments=2)
        for _ in range(15):
            self.write(g)
        fd = os.open(str(f.out) + ".rotation", os.O_RDONLY)
        try:
            meta = og._rotation_read(fd)[1]
        finally:
            os.close(fd)
        lost_events = meta["segments"][0]["start"]
        lost_segments = meta["lost_segments"]
        self.assertGreater(lost_events, 0)
        self.assertGreater(lost_segments, 0)
        self.health(lambda h: h.get("rotation_lost_events") == lost_events)
        monitoring, lines = self.assert_degraded(self.publish(), "monitoring_rotation_loss")
        self.assertEqual(monitoring["rotation_lost_events"], lost_events)
        self.assertEqual(monitoring["rotation_lost_segments"], lost_segments)
        self.assertIn(
            f"Rotation loss: {lost_events} unread events in {lost_segments} removed event files.",
            lines)
        self.assert_scanning(g)
        g._test_close()
        monitoring, _ = self.assert_degraded(self.publish(), "monitoring_rotation_loss")
        self.assertEqual(monitoring["rotation_lost_events"], lost_events)

    def test_output_failure_reaches_desktop(self):
        f = self.f
        g = self.gate()
        self.write(g)
        original = os.write

        def fail(fd, data):
            if fd == g.event_output._fd:
                raise OSError(errno.EIO, "synthetic failure " + str(f.out))
            return original(fd, data)

        f.send(g)
        with mock.patch.object(og.os, "write", side_effect=fail):
            g.event_output.flush()
        self.health(lambda h: h["output_failures"] == 1)
        monitoring, lines = self.assert_degraded(self.publish(), "monitoring_output_failed")
        self.assertEqual(monitoring["output_failures"], 1)
        self.assertEqual(monitoring["last_output_failure"], "write_failed")
        self.assertIn("Output failures: 1", lines)
        self.assertIn("Last output failure: Writing monitoring events failed.", lines)
        self.assert_scanning(g)

    def test_missing_and_damaged_records_replace_healthy_report(self):
        f = self.f
        g = self.gate()
        self.write(g)
        self.assertEqual(self.publish()[1], "ok")
        g._test_close()
        g = self.gate()
        self.assertEqual(self.publish()[1], "ok")

        saved = f.base / "private-saved-health"
        f.health.rename(saved)
        try:
            _, lines = self.assert_degraded(self.publish(), "monitoring_health_missing")
            self.assertIn("missing", "\n".join(lines))
            self.assertIn("unknown", "\n".join(lines))
            self.assert_scanning(g)
        finally:
            saved.rename(f.health)
        self.assertEqual(self.publish()[1], "ok")

        original = f.health.read_bytes()
        damaged_cases = [
            b"damaged " + str(self.private).encode(),
            (b"damaged " + str(self.private).encode()).ljust(2048, b"x"),
        ]
        try:
            for damaged in damaged_cases:
                with self.subTest(size=len(damaged)):
                    f.health.write_bytes(original)
                    self.assertEqual(self.publish()[1], "ok")
                    f.health.write_bytes(damaged)
                    _, lines = self.assert_degraded(self.publish(), "monitoring_health_malformed")
                    self.assertIn("damaged", "\n".join(lines))
                    self.assertIn("unknown", "\n".join(lines))
                    self.assertNotIn("Dropped events:", "\n".join(lines))
                    self.assert_scanning(g)
        finally:
            f.health.write_bytes(original)
        self.assertEqual(self.publish()[1], "ok")

        before = f.health.read_bytes()
        refused = self.cli("--monitoring-health", f.health, "--output", f.health)
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(f.health.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
