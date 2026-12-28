# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for optional monitoring health in the desktop status publisher."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


base = load("wcos_monitoring_publisher_fixture",
            ROOT / "kernel/tests/test_desktop_security_status_staging_contract.py")


class DesktopSecurityStatusMonitoring(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = base.DesktopSecurityStatusStaging("test_publishes_degraded_report_and_cleans_up")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.fixture.stage_ok()
        self.root = self.fixture.root
        self.guest_path = "/var/lib/wcos-private-monitor/health.json"
        self.health = self.root / self.guest_path.lstrip("/")
        self.health.parent.mkdir(parents=True, mode=0o700)
        os.chmod(self.health.parent, 0o700)
        self.status = self.root / "usr/lib/wcos/security/security_center_status.py"

    def write_health(self, **changes) -> None:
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
        canonical = json.dumps(doc, sort_keys=True, separators=(",", ":"),
                               allow_nan=False).encode("ascii")
        doc["checksum"] = hashlib.sha256(canonical).hexdigest()
        block = json.dumps(doc, sort_keys=True).encode("ascii").ljust(1024, b" ")
        self.health.write_bytes(block + block)
        os.chmod(self.health, 0o600)

    def publish(self, *extra: str):
        return self.fixture.publish("run", "--once", *extra)

    def enabled(self):
        return self.publish("--monitoring-health", self.guest_path)

    def report(self, result) -> dict:
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        text = self.fixture.output.read_text(encoding="utf-8")
        for private in (self.guest_path, os.path.dirname(self.guest_path), str(self.health)):
            self.assertNotIn(private, text)
            self.assertNotIn(private, result.stdout + result.stderr)
        return json.loads(text)

    def test_default_ignores_existing_health_record(self) -> None:
        self.write_health(dropped_events=3)
        report = self.report(self.publish())
        self.assertNotIn("monitoring", report)
        self.assertNotIn("monitoring_events_dropped", report["reasons"])
        publisher = load("wcos_monitoring_publisher", self.fixture.publisher)
        self.assertFalse(any(arg.startswith("--monitoring-health")
                             for arg in publisher.Publisher(self.root, True).command()))
        service = (self.root / "etc/systemd/system/wcos-security-status.service").read_text()
        self.assertNotIn("--monitoring-health", service)

    def test_forwards_healthy_and_degraded_records_to_staged_status(self) -> None:
        self.write_health()
        report = self.report(self.enabled())
        self.assertEqual(report["monitoring"]["status"], "ok")
        self.assertEqual(report["monitoring"]["dropped_events"], 0)

        self.write_health(
            generation=2, dropped_events=3, output_failures=2,
            last_output_failure="write_failed",
            rotation_lost_segments=1, rotation_lost_events=4,
            rotation_stream="a" * 32, rotation_stream_segments=2, rotation_stream_events=5,
        )
        before = self.health.read_bytes()
        report = self.report(self.enabled())
        monitoring = report["monitoring"]
        self.assertEqual(monitoring["status"], "degraded")
        self.assertEqual(monitoring["dropped_events"], 3)
        self.assertEqual(monitoring["output_failures"], 2)
        self.assertEqual(monitoring["last_output_failure"], "write_failed")
        self.assertEqual(monitoring["rotation_lost_segments"], 1)
        self.assertEqual(monitoring["rotation_lost_events"], 4)
        self.assertEqual(report["overall"], "degraded")
        self.assertEqual(self.health.read_bytes(), before)

        default = self.report(self.publish())
        self.assertNotIn("monitoring", default)

    def test_missing_unsafe_and_malformed_records_are_degraded(self) -> None:
        def check(reason):
            report = self.report(self.enabled())
            self.assertEqual(report["overall"], "degraded")
            self.assertEqual(report["monitoring"]["status"], "degraded")
            self.assertIn(reason, report["monitoring"]["reasons"])

        check("monitoring_health_missing")
        self.write_health()
        os.chmod(self.health, 0o644)
        check("monitoring_health_not_private")
        self.health.write_bytes(b"invalid")
        os.chmod(self.health, 0o600)
        check("monitoring_health_malformed")
        target = self.health.parent / "target.json"
        self.health.rename(target)
        self.health.symlink_to(target)
        check("monitoring_health_unreadable")

    def test_rejects_invalid_paths_without_disclosing_them(self) -> None:
        for value in (
            "", "private-monitor/health.json", "/var/lib/private-monitor/../health.json",
            "/var/lib/private-monitor/", "/var/lib/private-monitor/a\nb",
            "/run/wcos/security-status/status.json",
        ):
            with self.subTest(value=value):
                result = self.publish("--monitoring-health=" + value)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.fixture.output.exists())
                self.assertIn("monitoring health path", result.stderr)
                if value:
                    self.assertNotIn(value, result.stderr)

    def wrap_status(self, action: str) -> None:
        original = self.status.with_name("original_security_center_status.py")
        self.status.rename(original)
        self.status.write_text(
            "import json, subprocess, sys\n"
            f"original = {str(original)!r}\n"
            "result = subprocess.run([sys.executable, '-B', original, *sys.argv[1:]])\n"
            "if result.returncode:\n"
            "    raise SystemExit(result.returncode)\n"
            "health = next((a.split('=', 1)[1] for a in sys.argv[1:] "
            "if a.startswith('--monitoring-health=')), '')\n"
            "output = next(a.split('=', 1)[1] for a in sys.argv[1:] if a.startswith('--output='))\n"
            + action,
            encoding="utf-8",
        )

    def test_removes_report_and_redacts_errors_containing_private_path(self) -> None:
        self.write_health()
        self.wrap_status(
            "with open(output, encoding='utf-8') as f:\n"
            "    report = json.load(f)\n"
            "report['monitoring']['detail'] = health\n"
            "with open(output, 'w', encoding='utf-8') as f:\n"
            "    json.dump(report, f)\n"
            "print('error reading ' + health, file=sys.stderr)\n"
        )
        result = self.enabled()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.fixture.output.exists())
        self.assertIn("private monitoring path", result.stderr)
        self.assertIn("error reading <private>", result.stderr)
        self.assertNotIn(str(self.health), result.stdout + result.stderr)
        self.assertNotIn(self.guest_path, result.stdout + result.stderr)

        self.assertFalse((self.root / "run/wcos/.wcos-monitoring-status").exists())

    def test_checks_monitoring_report_before_publishing(self) -> None:
        self.write_health()
        self.wrap_status(
            f"public = {str(self.fixture.output)!r}\n"
            "assert output != public\n"
            "assert not __import__('os').path.exists(public)\n"
            "assert __import__('os').stat(__import__('os').path.dirname(output)).st_mode & 0o077 == 0\n"
        )
        self.report(self.enabled())
        self.report(self.enabled())
        self.assertFalse((self.root / "run/wcos/.wcos-monitoring-status").exists())


if __name__ == "__main__":
    unittest.main()
