#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Phase 6 Area 4 parity test: progressive disclosure for Security Status & firewall views.

Verifies:
1. Default Security Status / firewall simple_view stays calm, concise, quiet when
   healthy, and free of technical jargon, while exposing advanced_available=True.
2. Firewall progressive disclosure keeps per-app rules inside advanced_view while
   simple_view shows a single on/backup status with inbound_default='deny'.
3. Degraded, safe-mode, and firewall-fallback states surface clearly without
   changing telemetry_enabled=False or network_io=False.
4. Neither simple_view nor advanced_view leaks raw user home paths, emails, or
   synthesized secret tokens (cross-checked with secret_leak_audit).
5. Static AST zero-network imports on security_center_status.py and this test.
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
FIREWALL_DIR = SECURITY_DIR / "firewall"

for d in (str(SCANNER_DIR), str(FIREWALL_DIR)):
    if d not in sys.path:
        sys.path.insert(0, d)

import fw_policy  # noqa: E402
import secret_leak_audit as sla  # noqa: E402
import security_center_status as scs  # noqa: E402
import wcos_fw  # noqa: E402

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


class ProgressiveDisclosureViewsTests(unittest.TestCase):
    def test_healthy_simple_view_is_calm_concise_quiet_and_jargon_free(self) -> None:
        healthy_status = {
            "overall": "protected",
            "reasons": [],
            "telemetry_enabled": False,
            "network_io": False,
            "protection": {"state": "ready", "degraded": False, "degraded_reason": ""},
            "definitions": {"status": "ok", "active_slot": "a"},
            "quarantine": {"count": 0, "corrupt_count": 0},
            "behavioural_alerts": {"total": 0, "by_severity": {}},
            "exclusions": {"status": "ok", "count": 0},
        }
        views = scs.build_progressive_views(
            healthy_status,
            firewall_policy=wcos_fw.fallback_policy(),
        )
        self.assertEqual(views["schema"], "wcos-security-progressive-views-v1")
        self.assertFalse(views["telemetry_enabled"])
        self.assertTrue(views["offline_only"])
        self.assertFalse(views["network_io"])

        sv = views["simple_view"]
        self.assertEqual(sv["overall"], "protected")
        self.assertTrue(sv["quiet_when_healthy"])
        self.assertTrue(sv["advanced_available"])
        self.assertLessEqual(len(sv["headline"]), 80)
        self.assertLessEqual(len(sv["summary"]), 200)
        self.assertEqual(sv["firewall_simple"]["status"], "on")
        self.assertEqual(sv["firewall_simple"]["inbound_default"], "deny")
        self.assertNotIn("per_app_rules", sv["firewall_simple"])

        simple_text = (
            sv["headline"]
            + " "
            + sv["summary"]
            + " "
            + sv["next_action"]
            + " "
            + sv["firewall_simple"]["label"]
        ).lower()
        for word in FORBIDDEN_JARGON:
            self.assertNotIn(word, simple_text, f"jargon {word!r} leaked into simple_view")

    def test_firewall_per_app_rules_live_in_advanced_view_not_simple_view(self) -> None:
        pol = fw_policy.parse_policy(
            b"""
version = 1

[outbound]
default = "allow"
deny_mode = "reject"

[wineserver]
network = "deny"

[[app]]
id = "notepadpp"
action = "deny"
"""
        )
        views = scs.build_progressive_views(
            {"overall": "protected", "reasons": []},
            firewall_policy=pol,
        )
        self.assertEqual(views["simple_view"]["firewall_simple"]["status"], "on")
        self.assertNotIn("per_app_rules", views["simple_view"]["firewall_simple"])

        fw_adv = views["advanced_view"]["firewall_advanced"]
        self.assertEqual(fw_adv["inbound_default"], "deny")
        self.assertEqual(fw_adv["outbound_default"], "allow")
        self.assertEqual(fw_adv["deny_mode"], "reject")
        self.assertEqual(fw_adv["wineserver_network"], "deny")
        self.assertEqual(fw_adv["per_app_rule_count"], 1)
        self.assertEqual(fw_adv["per_app_rules"], [{"app_id": "notepadpp", "action": "deny"}])

    def test_degraded_safe_mode_and_fallback_surface_clearly_with_full_diagnostics(self) -> None:
        degraded_status = {
            "overall": "degraded",
            "reasons": ["broker_status_missing", "definitions_missing"],
            "protection": {"state": "unavailable", "degraded": True, "degraded_reason": "broker_status_missing"},
            "definitions": {"status": "missing"},
        }
        for kwargs, expected_state in (
            ({"safe_mode": True}, "safe_mode"),
            ({"firewall_fallback_active": True}, "firewall_fallback"),
            ({}, "definitions_degraded"),
        ):
            views = scs.build_progressive_views(degraded_status, **kwargs)
            self.assertEqual(views["simple_view"]["state"], expected_state)
            self.assertFalse(views["simple_view"]["quiet_when_healthy"])
            self.assertFalse(views["telemetry_enabled"])
            self.assertFalse(views["network_io"])
            self.assertIn("broker_status_missing", views["advanced_view"]["reasons"])
            if kwargs.get("firewall_fallback_active"):
                self.assertEqual(views["simple_view"]["firewall_simple"]["status"], "backup_rules")
                self.assertTrue(views["advanced_view"]["firewall_advanced"]["fallback_active"])

    def test_advanced_and_simple_views_leak_zero_user_paths_pii_or_secrets(self) -> None:
        synth_ghp = "ghp_" + ("Ab12Cd34Ef56" * 3)
        synth_stripe = "sk_" + "live_" + ("Xy98Za76Bc54" * 2)
        synth_pem = "-----BEGIN " + "PRIVATE KEY-----"

        dirty_status = {
            "overall": "attention",
            "reasons": ["exclusions_invalid"],
            "protection": {
                "state": "ready",
                "degraded": False,
                "degraded_reason": f"contact alice@example.com {synth_ghp}",
            },
            "exclusions": {
                "status": "invalid",
                "paths": [
                    "/home/alice/Downloads/payroll.exe",
                    "/Users/bob/Desktop/setup.msi",
                    r"C:\Users\charlie\Documents\tax.pdf",
                ],
                "note": f"{synth_stripe} {synth_pem}",
            },
            "quarantine": {
                "count": 1,
                "recent": [{"path": "/home/alice/.cache/evil.exe"}],
            },
        }
        views = scs.build_progressive_views(dirty_status, firewall_policy=wcos_fw.fallback_policy())
        serialized = json.dumps(views, sort_keys=True)
        for forbidden in (
            "/home/alice",
            "/Users/bob",
            "C:\\Users\\charlie",
            "alice@example.com",
            synth_ghp,
            synth_stripe,
            synth_pem,
        ):
            self.assertNotIn(forbidden, serialized)
        self.assertEqual(sla.scan_text_for_secrets(serialized, "progressive_views"), [])

    def test_zero_network_imports(self) -> None:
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
