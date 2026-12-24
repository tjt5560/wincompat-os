#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Phase 6 Areas 2 & 5 parity test: fail-closed recovery & blocked-file explanations.

Verifies:
1. Firewall boot fallback / safe-mode rules stay fail-closed (deny inbound) and
   explain_recovery_state() surfaces clear plain-language guidance with telemetry off.
2. Degraded scanner, missing/corrupt broker status, and missing/corrupt definitions
   keep protection fail-closed, telemetry off, and quiet when healthy.
3. Blocked files stay blocked (file_stays_blocked=True) across malicious, error,
   timeout, quarantined, and unknown verdicts with plain-language next steps.
4. Zero PII (usernames, home paths, emails) and zero secrets leak into explanations.
5. Open-gate fail-closed response encoding (FAN_DENY) and zero-network AST checks.
"""

from __future__ import annotations

import ast
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCANNER_DIR = TESTS_DIR.parent
SECURITY_DIR = SCANNER_DIR.parent
FIREWALL_DIR = SECURITY_DIR / "firewall"

for d in (str(SCANNER_DIR), str(FIREWALL_DIR)):
    if d not in sys.path:
        sys.path.insert(0, d)

import security_center_status as scs  # noqa: E402
import secret_leak_audit as sla  # noqa: E402
import wcos_fw  # noqa: E402
import wcos_open_gate  # noqa: E402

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


class FailClosedRecoveryAndExplanationsTests(unittest.TestCase):
    def test_firewall_fallback_and_safe_mode_stay_deny_inbound_and_fail_closed(self) -> None:
        fb_policy = wcos_fw.fallback_policy()
        fb_script = wcos_fw.fallback_script()

        # Built-in fallback must keep inbound default-deny (ADR-0006 #4)
        self.assertEqual(fb_policy.outbound_default, "allow")
        self.assertIn("chain input", fb_script)
        self.assertIn("policy drop;", fb_script)
        self.assertIn('iifname "lo" counter accept', fb_script)
        self.assertIn("ct state established,related counter accept", fb_script)

        # Both safe-mode and firewall-fallback recovery explanations stay fail-closed
        base_status = scs.build_status(
            broker_status={"state": "ready", "scanner": "ok"},
            now_fn=lambda: 1_798_000_000.0,
        )
        for kwargs, expected_state in (
            ({"safe_mode": True}, "safe_mode"),
            ({"firewall_fallback_active": True}, "firewall_fallback"),
        ):
            exp = scs.explain_recovery_state(base_status, **kwargs)
            self.assertEqual(exp["state"], expected_state)
            self.assertTrue(exp["scanner_fail_closed"])
            self.assertEqual(exp["firewall_inbound_default"], "deny")
            self.assertTrue(exp["user_data_preserved"])
            self.assertFalse(exp["telemetry_enabled"])
            self.assertTrue(exp["offline_only"])
            self.assertFalse(exp["network_io"])
            self.assertFalse(exp["quiet_when_healthy"])
            self.assertTrue(exp["headline"])
            self.assertTrue(exp["explanation"])
            self.assertTrue(exp["next_action"])

    def test_degraded_scanner_and_definitions_stay_fail_closed_and_quiet_when_healthy(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-rec-status-") as td:
            missing_broker = os.path.join(td, "no_broker.json")
            missing_defs = os.path.join(td, "no_defs")
            st_degraded = scs.build_status(
                broker_status_path=missing_broker,
                defs_dir=missing_defs,
                now_fn=lambda: 1_798_000_000.0,
            )
            self.assertEqual(st_degraded["overall"], "degraded")
            self.assertFalse(st_degraded["telemetry_enabled"])
            self.assertFalse(st_degraded["network_io"])

            exp_deg = scs.explain_recovery_state(st_degraded)
            self.assertEqual(exp_deg["state"], "definitions_degraded")
            self.assertTrue(exp_deg["scanner_fail_closed"])
            self.assertEqual(exp_deg["firewall_inbound_default"], "deny")
            self.assertFalse(exp_deg["telemetry_enabled"])
            self.assertFalse(exp_deg["quiet_when_healthy"])

            # Broker-only degraded state
            st_broker_deg = {
                "overall": "degraded",
                "reasons": ["broker_status_missing"],
                "telemetry_enabled": False,
                "network_io": False,
            }
            exp_broker = scs.explain_recovery_state(st_broker_deg)
            self.assertEqual(exp_broker["state"], "broker_unavailable")
            self.assertTrue(exp_broker["scanner_fail_closed"])
            self.assertFalse(exp_broker["telemetry_enabled"])

            # Healthy protected state stays quiet (ADR-0006 #4)
            st_ok = {
                "overall": "protected",
                "reasons": [],
                "telemetry_enabled": False,
                "network_io": False,
            }
            exp_ok = scs.explain_recovery_state(st_ok)
            self.assertEqual(exp_ok["state"], "healthy_protected")
            self.assertTrue(exp_ok["quiet_when_healthy"])
            self.assertFalse(exp_ok["telemetry_enabled"])

    def test_blocked_files_always_stay_blocked_with_plain_language_guidance(self) -> None:
        cases = [
            ("/tmp/sample_installer.exe", "malicious", True, "threat_detected"),
            ("/tmp/sample_installer.exe", "malicious", False, "threat_detected"),
            ("/tmp/archive.zip", "timeout", False, "scanner_fail_closed"),
            ("/tmp/broken.dll", "error", False, "scanner_fail_closed"),
            ("/tmp/mystery.bin", "unexpected_status", False, "unknown_verdict_fail_closed"),
        ]
        for path, verdict, quarantined, expected_code in cases:
            exp = scs.explain_blocked_file(
                path,
                verdict,
                rule_name="WCOS_EICAR_Test_File",
                quarantined=quarantined,
                sha256="a" * 64,
            )
            self.assertTrue(exp["file_stays_blocked"], exp)
            self.assertEqual(exp["reason_code"], expected_code)
            self.assertFalse(exp["telemetry_enabled"])
            self.assertTrue(exp["offline_only"])
            self.assertFalse(exp["network_io"])
            self.assertTrue(exp["headline"])
            self.assertTrue(exp["explanation"])
            self.assertTrue(exp["next_action"])
            # Never offer an unsafe bypass phrase
            lower_all = (exp["headline"] + " " + exp["explanation"] + " " + exp["next_action"]).lower()
            self.assertNotIn("allow anyway", lower_all)
            self.assertNotIn("disable protection", lower_all)

    def test_explanations_leak_zero_pii_and_zero_secrets(self) -> None:
        # Runtime-synthesized secret tokens so no literal secret exists in source
        synth_ghp = "ghp_" + ("Ab12Cd34Ef56" * 3)
        synth_stripe = "sk_" + "live_" + ("Xy98Za76Bc54" * 2)
        synth_pem = "-----BEGIN " + "PRIVATE KEY-----"

        for dirty_path, dirty_rule in (
            ("/home/alice/Downloads/payroll_setup.exe", f"rule_{synth_ghp}"),
            ("/Users/bob/Desktop/invoice.msi", f"contact bob@example.com {synth_stripe}"),
            (r"C:\Users\charlie\AppData\Local\Temp\bad.exe", f"{synth_pem} /home/charlie/secret"),
        ):
            exp = scs.explain_blocked_file(dirty_path, "malicious", rule_name=dirty_rule, quarantined=True)
            serialized = json.dumps(exp, sort_keys=True)
            for forbidden in (
                "/home/alice",
                "/Users/bob",
                "C:\\Users\\charlie",
                "bob@example.com",
                synth_ghp,
                synth_stripe,
                synth_pem,
            ):
                self.assertNotIn(forbidden, serialized)
            # Also verify secret_leak_audit's own detectors find 0 hits on the serialized explanation
            self.assertEqual(sla.scan_text_for_secrets(serialized, "explanation"), [])

    def test_open_gate_deny_response_and_zero_network_imports(self) -> None:
        # OpenGate fail-closed response encodes FAN_DENY (0x02)
        resp_deny = wcos_open_gate.encode_response(7, allow=False)
        self.assertEqual(len(resp_deny), 8)
        self.assertEqual(int.from_bytes(resp_deny[4:8], "little"), wcos_open_gate.FAN_DENY)

        # Static AST check: zero network imports in security_center_status.py and this test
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
