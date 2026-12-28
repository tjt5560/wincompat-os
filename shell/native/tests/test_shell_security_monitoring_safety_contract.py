#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: Security Status shows optional event monitoring health.
Suggested smoke ID: shell.security-monitoring-safety-contract
Covers shell/native/src/security_panel.rs."""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"
PANEL = SRC / "security_panel.rs"
PROTO = REPO / "security/scanner-proto"

HARNESS = r"""
fn hex(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let result = if args[1] == "--env" {
        monitoring_health::from_env()
    } else {
        monitoring_health::load(std::path::Path::new(&args[1]))
    };
    match result {
        None => println!("legacy"),
        Some(section) => {
            println!("{}", if section.degraded { "degraded" } else { "ok" });
            for line in section.lines {
                println!("{}", hex(&line));
            }
        }
    }
}
"""


def write_health(path: Path, **changes):
    doc = {
        "schema": "wcos.security.monitoring-health.v1",
        "generation": 1,
        "dropped_events": 0,
        "output_failures": 0,
        "last_output_failure": "",
        "pending_events": 0,
        "state": "running",
    }
    doc.update(changes)
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("ascii")
    doc["checksum"] = hashlib.sha256(canonical).hexdigest()
    slot = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("ascii")
    assert len(slot) <= 1024
    slot = slot.ljust(1024, b" ")
    path.write_bytes(slot + slot)
    path.chmod(0o600)


ROTATION = {
    "rotation_lost_segments": 2,
    "rotation_lost_events": 17,
    "rotation_stream": "0" * 32,
    "rotation_stream_segments": 2,
    "rotation_stream_events": 17,
}


class SecurityMonitoringContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="wcos-sec-monitoring-")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.base = Path(cls._tmp.name).resolve()
        cls.base.chmod(0o700)
        sys.path.insert(0, str(PROTO))
        cls.addClassCleanup(sys.path.remove, str(PROTO))
        spec = importlib.util.spec_from_file_location(
            "security_center_status", PROTO / "security_center_status.py")
        cls.sc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.sc)
        cls.health = cls.base / "health.json"

        src = PANEL.read_text(encoding="utf-8")
        permissions = src[src.index("// BEGIN app permissions reader"):
                          src.index("// END app permissions reader")]
        monitoring = src[src.index("// BEGIN monitoring health reader"):
                         src.index("// END monitoring health reader")]
        harness = cls.base / "harness.rs"
        harness.write_text(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n"
            f"#[path = {json.dumps(str(SRC / 'json.rs'))}]\nmod json;\n"
            f"#[path = {json.dumps(str(SRC / 'text.rs'))}]\nmod text;\n"
            + permissions + "\n" + monitoring + "\n" + HARNESS,
            encoding="utf-8",
        )
        cls.binary = cls.base / "harness"
        if shutil.which("rustc") is None:
            raise AssertionError("rustc is required")
        cmd = ["rustc", "--edition=2021", "-o", str(cls.binary), str(harness)]
        if shutil.which("nice"):
            cmd = ["nice", "-n", "19"] + cmd
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode:
            raise AssertionError(result.stderr)

    def setUp(self):
        self.path = self.base / "status.json"

    def report(self, **changes):
        write_health(self.health, **changes)
        return self.sc.build_status(monitoring_health_path=str(self.health), now_fn=lambda: 100)

    def run_path(self, path, env=None):
        r = subprocess.run([str(self.binary), str(path)], capture_output=True,
                           text=True, timeout=20, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = r.stdout.splitlines()
        return lines[0], [bytes.fromhex(line).decode("utf-8") for line in lines[1:]]

    def read(self, data):
        self.path.write_text(data if isinstance(data, str) else json.dumps(data),
                             encoding="utf-8")
        return self.run_path(self.path)

    def assert_invalid(self, data):
        kind, lines = self.read(data)
        self.assertEqual(kind, "degraded", lines)
        text = "\n".join(lines)
        self.assertIn("Monitoring health is unknown", text)
        self.assertNotIn("healthy", text)
        self.assertNotIn("Dropped events:", text)
        return text

    def test_01_older_reports_and_healthy_monitoring(self):
        legacy = self.sc.build_status(now_fn=lambda: 100)
        self.assertNotIn("monitoring", legacy)
        self.assertEqual(self.read(legacy), ("legacy", []))
        self.assertEqual(self.read({"engine": "ready"}), ("legacy", []))

        healthy = self.report()
        before = self.health.read_bytes()
        kind, lines = self.read(healthy)
        self.assertEqual(kind, "ok", lines)
        self.assertIn("Dropped events: 0", lines)
        self.assertIn("Output failures: 0", lines)
        self.assertIn("Rotation loss: not reported.", lines)
        self.assertTrue(any("Monitoring is healthy" in line for line in lines))
        self.assertEqual(self.health.read_bytes(), before)

        env = dict(os.environ)
        env.pop("WCOS_SECURITY_STATUS_FILE", None)
        self.assertEqual(self.run_path("--env", env), ("legacy", []))
        env["WCOS_SECURITY_STATUS_FILE"] = str(self.path)
        self.assertEqual(self.run_path("--env", env)[0], "ok")

        kind, lines = self.read(self.report(state="stopped"))
        self.assertEqual(kind, "ok", lines)
        self.assertIn("Event monitoring state: stopped.", lines)
        self.assertNotIn("Monitoring is healthy", "\n".join(lines))

        zero = dict(ROTATION, rotation_lost_segments=0, rotation_lost_events=0)
        kind, lines = self.read(self.report(**zero))
        self.assertEqual(kind, "ok", lines)
        self.assertIn("Rotation loss: 0 unread events in 0 removed event files.", lines)

        # Another component can degrade the overall report without invalidating monitoring.
        other = self.report()
        other["overall"] = "degraded"
        other["reasons"] = ["definitions_missing"]
        self.assertEqual(self.read(other)[0], "ok")

    def test_02_dropped_events_output_failures_and_rotation_loss(self):
        kind, lines = self.read(self.report(dropped_events=3))
        self.assertEqual(kind, "degraded", lines)
        self.assertIn("Dropped events: 3", lines)

        failures = {
            "output_unavailable": "The event output was unavailable.",
            "output_full": "The event output was full.",
            "write_failed": "Writing monitoring events failed.",
            "shutdown_timeout": "Monitoring timed out while shutting down.",
        }
        for code, message in failures.items():
            with self.subTest(code=code):
                pending = 4 if code == "shutdown_timeout" else 0
                kind, lines = self.read(self.report(
                    output_failures=2, last_output_failure=code, pending_events=pending))
                self.assertEqual(kind, "degraded", lines)
                self.assertIn("Output failures: 2", lines)
                self.assertIn("Last output failure: " + message, lines)
                if pending:
                    self.assertIn("Events still pending at shutdown: 4", lines)

        kind, lines = self.read(self.report(**ROTATION))
        self.assertEqual(kind, "degraded", lines)
        self.assertIn("Rotation loss: 17 unread events in 2 removed event files.", lines)

        combined = self.report(dropped_events=3, output_failures=1,
                               last_output_failure="output_full", **ROTATION)
        kind, lines = self.read(combined)
        self.assertEqual(kind, "degraded", lines)
        self.assertIn("Security status: degraded.", lines)
        self.assertIn("Dropped events: 3", lines)
        self.assertIn("Output failures: 1", lines)
        self.assertIn("Rotation loss: 17 unread events in 2 removed event files.", lines)
        self.assertNotIn("healthy", "\n".join(lines))
        self.assertNotIn(str(self.base), "\n".join(lines))

    def test_03_unavailable_health_records_show_unknown_counts(self):
        missing = self.base / "missing-health.json"
        cases = [(missing, "missing")]
        for path, expected in cases:
            kind, lines = self.read(self.sc.build_status(
                monitoring_health_path=str(path), now_fn=lambda: 100))
            self.assertEqual(kind, "degraded")
            self.assertIn(expected, "\n".join(lines))

        self.health.write_bytes(b"damaged")
        self.health.chmod(0o600)
        damaged = self.sc.build_status(monitoring_health_path=str(self.health),
                                       now_fn=lambda: 100)
        write_health(self.health)
        self.health.chmod(0o644)
        public = self.sc.build_status(monitoring_health_path=str(self.health),
                                      now_fn=lambda: 100)
        invalid_path = self.sc.build_status(monitoring_health_path="relative",
                                            now_fn=lambda: 100)
        for data, expected in (
            (damaged, "damaged"),
            (public, "private access settings"),
            (invalid_path, "not allowed"),
        ):
            with self.subTest(expected=expected):
                kind, lines = self.read(data)
                text = "\n".join(lines)
                self.assertEqual(kind, "degraded", lines)
                self.assertIn(expected, text)
                self.assertIn("unknown", text)
                self.assertNotIn("healthy", text)
                self.assertNotIn(str(self.base), text)

        unreadable = self.sc.build_status(monitoring_health_path=str(missing),
                                          now_fn=lambda: 100)
        unreadable["monitoring"]["reasons"] = ["monitoring_health_unreadable"]
        unreadable["reasons"] = [
            "monitoring_health_unreadable" if r == "monitoring_health_missing" else r
            for r in unreadable["reasons"]
        ]
        kind, lines = self.read(unreadable)
        self.assertEqual(kind, "degraded")
        self.assertIn("could not be read", "\n".join(lines))

    def test_04_invalid_or_contradictory_data_is_never_healthy(self):
        healthy = self.report()
        for value in (None, [], "ok", 0, True, {}):
            with self.subTest(monitoring=value):
                data = copy.deepcopy(healthy)
                data["monitoring"] = value
                self.assert_invalid(data)

        for key in healthy["monitoring"]:
            with self.subTest(missing=key):
                data = copy.deepcopy(healthy)
                del data["monitoring"][key]
                self.assert_invalid(data)

        changes = [
            ("dropped_events", -1), ("dropped_events", True),
            ("dropped_events", "0"), ("dropped_events", None),
            ("dropped_events", 2 ** 63), ("dropped_events", 1),
            ("output_failures", 1), ("output_failures", []),
            ("pending_events", -1), ("pending_events", 2),
            ("last_output_failure", "/private/secret"),
            ("last_output_failure", "write_failed"),
            ("state", "unknown"), ("status", "healthy"),
            ("status", "degraded"), ("reasons", None),
            ("reasons", [1]), ("reasons", ["monitoring_unknown"]),
            ("rotation_lost_segments", 0), ("rotation_lost_events", 0),
            ("unexpected", "<b>private</b>"),
        ]
        for key, value in changes:
            with self.subTest(key=key, value=value):
                data = copy.deepcopy(healthy)
                data["monitoring"][key] = value
                text = self.assert_invalid(data)
                self.assertNotIn("/private/secret", text)
                self.assertNotIn("<b>private</b>", text)

        degraded = self.report(dropped_events=3, **ROTATION)
        for field, value in (
            ("overall", "protected"), ("reasons", []), ("reasons", "bad"),
            ("schema", "other"), ("schema_version", 2),
            ("telemetry_enabled", True), ("network_io", True),
        ):
            with self.subTest(root=field):
                data = copy.deepcopy(degraded)
                data[field] = value
                self.assert_invalid(data)

        data = copy.deepcopy(degraded)
        data["monitoring"]["status"] = "ok"
        self.assert_invalid(data)
        data = copy.deepcopy(degraded)
        del data["monitoring"]
        self.assert_invalid(data)

        data = copy.deepcopy(degraded)
        data["monitoring"]["reasons"].append("monitoring_events_dropped")
        self.assert_invalid(data)

        data = copy.deepcopy(healthy)
        data["monitoring"].update(rotation_lost_segments=0, rotation_lost_events=1)
        self.assert_invalid(data)

        unavailable = self.sc.build_status(
            monitoring_health_path=str(self.base / "missing"), now_fn=lambda: 100)
        unavailable["monitoring"]["dropped_events"] = 0
        self.assert_invalid(unavailable)

        raw = json.dumps(healthy)
        duplicate = raw[:-1] + ', "monitoring": ' + json.dumps(healthy["monitoring"]) + "}"
        # Unreadable reports are reported by the existing app permissions section.
        self.assertEqual(self.read(duplicate), ("legacy", []))
        self.assertEqual(self.read(raw.replace('"dropped_events": 0',
                                               '"dropped_events": 0.0')), ("legacy", []))

    def test_05_display_is_read_only_plain_text(self):
        src = PANEL.read_text(encoding="utf-8")
        render = src.split("fn render(&self, state: &ClientState)", 1)[1]
        render = render.split("const MAX_SNAPSHOT_BYTES", 1)[0]
        display = render.split("// BEGIN monitoring health display", 1)[1].split(
            "// END monitoring health display", 1)[0]
        self.assertIn("monitoring_health::from_env()", display)
        self.assertIn("Event monitoring (read-only)", display)
        self.assertIn("plain_label(", display)
        for forbidden in ("gtk::Button", "gtk::Switch", "gtk::CheckButton", "set_markup"):
            self.assertNotIn(forbidden, display)
        reader = src.split("// BEGIN monitoring health reader", 1)[1].split(
            "// END monitoring health reader", 1)[0]
        for pattern in (r"\bunsafe\b", r"\.unwrap\s*\(", r"\.expect\s*\(", r"\bstd::net\b",
                        r"https?://", r"\.write\s*\(", r"fs::write", r"Command::"):
            self.assertIsNone(re.search(pattern, reader), pattern)
        for path in (PANEL, Path(__file__)):
            self.assertIn("SPDX-License-Identifier: MPL-2.0",
                          "\n".join(path.read_text(encoding="utf-8").splitlines()[:3]))


if __name__ == "__main__":
    unittest.main()
