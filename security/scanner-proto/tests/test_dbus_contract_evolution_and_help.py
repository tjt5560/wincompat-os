#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Phase 6 Areas 5 & 6 parity test: org.wcos.Security1 contract evolution & contextual help.

Verifies:
1. org.wcos.Security1 backwards-compatibility against docs/contracts/security-broker.md
   (bus name, object path, Version=1, all 6 methods, 3 properties, 4 signals, and
   the fail-closed "only verdict=clean allows" rule).
2. Safe rejection of unknown config/exclusion/firewall keys (fail-closed) alongside
   forward-compatible handling of additive optional fields in GetStatus/status dicts.
3. Offline plain-language contextual help for every blocked-file verdict and every
   firewall-alert state (fail-closed, quiet when healthy, zero jargon, zero PII/secrets).
4. Static AST zero-network imports on security_center_status.py and this test.
"""

from __future__ import annotations

import ast
import json
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCANNER_DIR = TESTS_DIR.parent
SECURITY_DIR = SCANNER_DIR.parent
REPO_ROOT = SECURITY_DIR.parent
FIREWALL_DIR = SECURITY_DIR / "firewall"
CONTRACT_DOC = REPO_ROOT / "docs" / "contracts" / "security-broker.md"

for d in (str(SCANNER_DIR), str(FIREWALL_DIR)):
    if d not in sys.path:
        sys.path.insert(0, d)

import fw_policy  # noqa: E402
import secret_leak_audit as sla  # noqa: E402
import security_center_status as scs  # noqa: E402
import wcos_dbus  # noqa: E402

EXPECTED_METHODS = ("Scan", "ScanPath", "ScanMemfd", "ScanBuffer", "ReportEvent", "GetStatus")
EXPECTED_PROPERTIES = ("Version", "Capabilities", "State")
EXPECTED_SIGNALS = ("Degraded", "DefinitionsChanged", "BehaviouralAlert", "StatusChanged")

FORBIDDEN_JARGON = (
    "nftables",
    "cgroupv2",
    "fanotify",
    "d-bus",
    "dbus",
    "errno",
    "traceback",
    "sha256",
    "json",
)

FORBIDDEN_NET_MODULES = frozenset({
    "http",
    "urllib",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "requests",
    "httpx",
    "aiohttp",
})


class DbusContractEvolutionAndHelpTests(unittest.TestCase):
    def test_security1_backwards_compatibility_matches_broker_contract(self) -> None:
        doc = CONTRACT_DOC.read_text(encoding="utf-8")
        self.assertIn("org.wcos.Security1", doc)
        self.assertIn("/org/wcos/Security1", doc)
        self.assertIn("Only a well-formed reply with `verdict` = `clean` allows anything.", doc)

        self.assertEqual(wcos_dbus.NAME, "org.wcos.Security1")
        self.assertEqual(wcos_dbus.IFACE, "org.wcos.Security1")
        self.assertEqual(wcos_dbus.PATH, "/org/wcos/Security1")
        self.assertEqual(wcos_dbus.VERSION, 1)

        xml = wcos_dbus.INTROSPECTION
        for method in EXPECTED_METHODS:
            self.assertIn(f"`{method}`", doc)
            self.assertIn(f'<method name="{method}"', xml)
        for prop in EXPECTED_PROPERTIES:
            self.assertIn(f"`{prop}`", doc)
            self.assertIn(f'<property name="{prop}"', xml)
        for sig in EXPECTED_SIGNALS:
            self.assertIn(f"`{sig}`", doc)
            self.assertIn(f'<signal name="{sig}"', xml)

    def test_unknown_config_keys_rejected_fail_closed_and_additive_status_fields_tolerated(self) -> None:
        # Unknown keys in broker config, exclusions, and firewall policy fail closed
        with self.assertRaises(ValueError):
            wcos_dbus.normalize_exclusions({"paths": [], "future_unknown_knob": True})

        with self.assertRaises(fw_policy.PolicyError):
            fw_policy.parse_policy(b'version = 1\nunknown_section_key = true\n[outbound]\ndefault = "allow"\n')

        # Additive optional fields in GetStatus / broker status are tolerated without breaking v1 consumers
        evolved_broker_status = {
            "state": "ready",
            "scanner": "ok",
            "future_optional_metric_v2": 42,
            "future_nested_hint": {"label": "harmless"},
        }
        st = scs.build_status(broker_status=evolved_broker_status, now_fn=lambda: 1_798_000_000.0)
        self.assertFalse(st["telemetry_enabled"])
        self.assertFalse(st["network_io"])
        self.assertEqual(st["protection"]["state"], "ready")

        views = scs.build_progressive_views(
            {"overall": "protected", "reasons": [], "future_optional_field": "ignored"},
        )
        self.assertTrue(views["simple_view"]["quiet_when_healthy"])
        self.assertFalse(views["telemetry_enabled"])

    def test_contextual_help_for_all_blocked_file_and_firewall_alert_states(self) -> None:
        for verdict in ("malicious", "infected", "threat", "blocked", "timeout", "error", "unverified", "degraded", "mystery"):
            exp = scs.explain_blocked_file("/tmp/app_setup.exe", verdict, quarantined=(verdict == "malicious"))
            self.assertTrue(exp["file_stays_blocked"])
            self.assertFalse(exp["telemetry_enabled"])
            self.assertTrue(exp["offline_only"])
            self.assertFalse(exp["network_io"])
            self.assertTrue(exp["headline"])
            self.assertTrue(exp["explanation"])
            self.assertTrue(exp["next_action"])
            text_l = (exp["headline"] + " " + exp["explanation"] + " " + exp["next_action"]).lower()
            for word in FORBIDDEN_JARGON:
                self.assertNotIn(word, text_l, f"jargon {word!r} in blocked-file help for {verdict}")

        for alert_type, direction, fallback in (
            ("inbound_blocked", "inbound", False),
            ("app_outbound_blocked", "outbound", False),
            ("wineserver_blocked", "outbound", False),
            ("policy_fallback", "inbound", True),
            ("unexpected_alert", "inbound", False),
        ):
            fw_exp = scs.explain_firewall_alert(
                alert_type,
                app_id="notepadpp",
                direction=direction,
                fallback_active=fallback,
            )
            self.assertEqual(fw_exp["firewall_inbound_default"], "deny")
            self.assertTrue(fw_exp["connection_blocked"])
            self.assertFalse(fw_exp["telemetry_enabled"])
            self.assertTrue(fw_exp["offline_only"])
            self.assertFalse(fw_exp["network_io"])
            self.assertTrue(fw_exp["headline"])
            self.assertTrue(fw_exp["explanation"])
            self.assertTrue(fw_exp["next_action"])
            text_l = (fw_exp["headline"] + " " + fw_exp["explanation"] + " " + fw_exp["next_action"]).lower()
            for word in FORBIDDEN_JARGON:
                self.assertNotIn(word, text_l, f"jargon {word!r} in firewall help for {alert_type}")

    def test_firewall_alert_help_redacts_pii_and_secrets_and_zero_network_imports(self) -> None:
        synth_ghp = "ghp_" + ("Ab12Cd34Ef56" * 3)
        fw_exp = scs.explain_firewall_alert(
            "app_outbound_blocked",
            app_id=f"/home/alice/bin/app_{synth_ghp}",
            direction="outbound",
        )
        serialized = json.dumps(fw_exp, sort_keys=True)
        self.assertNotIn("/home/alice", serialized)
        self.assertNotIn(synth_ghp, serialized)
        self.assertEqual(sla.scan_text_for_secrets(serialized, "firewall_help"), [])

        for mod_path in (SCANNER_DIR / "security_center_status.py", Path(__file__)):
            tree = ast.parse(mod_path.read_text(encoding="utf-8"), filename=str(mod_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{mod_path}: forbidden import {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{mod_path}: forbidden from-import {node.module}")


if __name__ == "__main__":
    unittest.main()
