#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: the same simulated firewall states in System Check and Security Center."""
from __future__ import annotations

import configparser
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SYSTEM = ROOT / "security/scanner-proto/security_system_check.py"
CENTER = ROOT / "security/scanner-proto/security_center_status.py"
SERVICE = ROOT / "kernel/systemd-image/desktop/wcos-security-status.service"
READ = ["list", "table", "inet", "wcos_fw"]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


FIXTURE = load(
    "firewall_reports_fixture",
    ROOT / "security/scanner-proto/tests/test_security_system_check_firewall_live_contract.py")


class FirewallLiveReportsIntegrationContract(unittest.TestCase):
    def setUp(self):
        self.f = FIXTURE.FirewallLiveContract("test_matching_ignores_counters_and_nft_formatting")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.output = self.f.base / "published.json"
        self.policy = self.f.policy.read_bytes()
        self.live = None

    def tearDown(self):
        self.assertEqual(self.f.policy.read_bytes(), self.policy)
        if self.live is not None:
            self.assertEqual(self.f.fixture.read_bytes(), self.live)

    def calls(self):
        if not self.f.log.exists():
            return []
        return [json.loads(line) for line in self.f.log.read_text(encoding="utf-8").splitlines()]

    def set_live(self, stdout="", stderr="", code=0):
        self.f.set_live(stdout, stderr, code)
        self.live = self.f.fixture.read_bytes()

    def run_cli(self, script, *args):
        env = self.f.env()
        env["HOME"] = str(self.f.base / "home")
        env["XDG_STATE_HOME"] = str(self.f.base / "state")
        return subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", str(script), *map(str, args)],
            cwd=self.f.base, env=env, capture_output=True, text=True, timeout=30, check=False)

    def reports(self, enabled):
        options = [
            "--firewall-live", "--firewall-policy", str(self.f.policy),
            "--firewall-cgroup-root", str(self.f.cgroups),
        ] if enabled else []
        before = len(self.calls())
        system = self.run_cli(SYSTEM, "--json", *options)
        self.assertIn(system.returncode, (0, 1), system.stderr)
        self.assertEqual(system.stderr, "")
        self.assertEqual(self.calls()[before:], [READ] if enabled else [])

        before = len(self.calls())
        self.output.unlink(missing_ok=True)
        center = self.run_cli(CENTER, *options, "--output", str(self.output))
        self.assertEqual(center.returncode, 0, center.stderr)
        self.assertEqual(center.stdout, "")
        self.assertEqual(center.stderr, "")
        self.assertEqual(self.calls()[before:], [READ] if enabled else [])
        published = self.output.read_text(encoding="utf-8")
        return json.loads(system.stdout), json.loads(published), published

    def cases(self):
        expected = self.f.expected
        private = "192.0.2.44 private-comment " + str(self.f.base)
        changed = expected.replace(
            "\tchain output {",
            '\tchain output {\n\t\tip daddr 192.0.2.44 accept comment "private-comment"')
        self.assertNotEqual(changed, expected)
        reduced = "\n".join(
            line for line in expected.splitlines() if '"in:loopback"' not in line) + "\n"
        self.assertNotEqual(reduced, expected)
        return [
            ("matching", "policy_matches", dict(stdout=expected)),
            ("fallback", "builtin_fallback", dict(stdout=self.f.generate("generate-fallback"))),
            ("fallback", "last_resort_fallback", dict(stdout=FIXTURE.LAST_RESORT)),
            ("missing", "table_missing",
             dict(stderr="Error: No such file or directory\nlist table inet wcos_fw\n", code=1)),
            ("missing", "rules_missing", dict(stdout=reduced)),
            ("changed", "rules_changed", dict(stdout=changed)),
            ("unknown", "permission_denied",
             dict(stderr="Error: Operation not permitted (you must be root) " + private, code=1)),
            ("unknown", "rules_unreadable", dict(stderr="unexpected failure " + private, code=1)),
            ("unknown", "rules_unrecognized", dict(stdout="garbage " + private)),
        ]

    def assert_private(self, text):
        for secret in ("192.0.2.44", "private-comment", "privateapp", "wcos.slice",
                       str(self.f.base), "ip daddr", "Operation not permitted"):
            self.assertNotIn(secret, text)

    def test_both_reports_agree_on_each_simulated_state(self):
        for state, reason, data in self.cases():
            with self.subTest(state=state, reason=reason):
                self.set_live(**data)
                system, center, published = self.reports(enabled=True)
                live = system["firewall_live"]
                self.assertEqual(center["firewall_live"], live)
                self.assertEqual(live["schema"], "wcos.security_firewall_live.v1")
                self.assertEqual((live["state"], live["reason"]), (state, reason))
                expected_status = (
                    "pass" if state == "matching" else "unknown" if state == "unknown" else "warn")
                self.assertEqual(live["status"], expected_status)
                self.assertLessEqual(set(live), {"schema", "status", "state", "reason", "counts"})
                for value in live.get("counts", {}).values():
                    self.assertIs(type(value), int)
                    self.assertGreaterEqual(value, 0)
                if state == "unknown":
                    self.assertNotIn("counts", live)
                self.assert_private(json.dumps(live))
                self.assert_private(published)

                firewall_reasons = [r for r in center["reasons"] if r.startswith("firewall_live_")]
                if state == "matching":
                    self.assertEqual(firewall_reasons, [])
                else:
                    self.assertEqual(firewall_reasons, ["firewall_live_" + state])
                    self.assertNotEqual(center["overall"], "protected")
                if state in ("missing", "changed", "unknown"):
                    self.assertEqual(center["overall"], "degraded")

    def test_defaults_do_not_run_nft_for_any_simulated_state(self):
        for state, reason, data in self.cases():
            with self.subTest(state=state, reason=reason):
                self.set_live(**data)
                system, center, _ = self.reports(enabled=False)
                self.assertNotIn("firewall_live", system)
                self.assertNotIn("firewall_live", center)
                self.assertFalse(any(r.startswith("firewall_live_") for r in center["reasons"]))
                self.assertEqual(self.calls(), [])

        self.set_live(stdout=self.f.expected)
        default_system, default_center, _ = self.reports(enabled=False)
        # System Check also uses --firewall-policy for its offline policy check.
        same_policy = self.run_cli(SYSTEM, "--json", "--firewall-policy", str(self.f.policy))
        self.assertIn(same_policy.returncode, (0, 1), same_policy.stderr)
        self.assertEqual(same_policy.stderr, "")
        self.assertEqual(self.calls(), [])
        default_system = json.loads(same_policy.stdout)
        self.assertNotIn("firewall_live", default_system)

        system, center, _ = self.reports(enabled=True)
        self.assertEqual(system.pop("firewall_live")["state"], "matching")
        self.assertEqual(center.pop("firewall_live")["state"], "matching")
        self.assertEqual(system, default_system)
        for report in (center, default_center):
            self.assertIsInstance(report.pop("generated_at"), str)
        self.assertEqual(center, default_center)

    def test_default_desktop_service_keeps_network_restrictions(self):
        publisher_tests = load(
            "firewall_reports_publisher_fixture",
            ROOT / "kernel/tests/test_desktop_security_status_monitoring_contract.py")
        p = publisher_tests.DesktopSecurityStatusMonitoring(
            "test_default_ignores_existing_health_record")
        self.addCleanup(p.doCleanups)
        p.setUp()
        installed = p.root / "etc/systemd/system/wcos-security-status.service"
        self.assertEqual(installed.read_bytes(), SERVICE.read_bytes())

        for path in (SERVICE, installed):
            with self.subTest(service=str(path.relative_to(ROOT)) if path == SERVICE else "installed"):
                parser = configparser.ConfigParser(interpolation=None, strict=False)
                parser.optionxform = str
                text = path.read_text(encoding="utf-8")
                parser.read_string(text)
                service = parser["Service"]
                self.assertEqual(service["PrivateNetwork"], "yes")
                self.assertEqual(service["RestrictAddressFamilies"], "AF_UNIX")
                self.assertEqual(
                    service["ExecStart"],
                    "/usr/bin/python3 -B /usr/libexec/wcos/wcos_security_status_publisher.py run")
                self.assertNotIn("--firewall-live", text)
                self.assertNotIn("firewall_live", text)

        for directory in (SERVICE.parent, p.root / "etc/systemd/system",
                          p.root / "usr/lib/systemd/system"):
            dropins = directory / "wcos-security-status.service.d"
            if dropins.is_dir():
                for dropin in sorted(dropins.iterdir()):
                    text = dropin.read_text(encoding="utf-8")
                    for option in ("PrivateNetwork", "RestrictAddressFamilies", "--firewall-live"):
                        self.assertNotIn(option, text)

        publisher = load("firewall_reports_publisher", p.fixture.publisher)
        command = publisher.Publisher(p.root, True).command()
        self.assertFalse(any(arg.startswith("--firewall") for arg in command))
        report = p.report(p.publish())
        self.assertNotIn("firewall_live", report)
        self.assertFalse(any(r.startswith("firewall_live_") for r in report["reasons"]))


if __name__ == "__main__":
    unittest.main()
