# SPDX-License-Identifier: MPL-2.0
"""Host-only invariant tests for Phase 6 Areas 4 & 6:
advanced-view reachability (<=3 UI steps, no CLI-only knobs), per-app firewall
gating behind the advanced view (ADR-0006 #4), and secret/path/email redaction
across scanner, broker, firewall, and updater error/diagnostic exports.
"""

from __future__ import annotations

import ast
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCANNER_DIR = REPO_ROOT / "security" / "scanner-proto"
FW_DIR = REPO_ROOT / "security" / "firewall"

for _p in (SCANNER_DIR, FW_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import fw_policy  # noqa: E402
import secret_leak_audit  # noqa: E402
import security_center_status as scs  # noqa: E402
import wcos_fw  # noqa: E402
import wcos_update_check as uc  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "http",
        "requests",
        "socket",
        "ftplib",
        "smtplib",
        "aiohttp",
        "httpx",
        "websockets",
    }
)

CLI_ONLY_TOKENS = (
    "sudo ",
    "systemctl ",
    "journalctl ",
    "nft ",
    "chmod ",
    "chown ",
    "bash ",
    "sh -c",
)

TAINTED_SECRETS = (
    "ghp_" + "1234567890abcdef1234567890abcdef1234",
    "github_" + "pat_1234567890abcdef1234567890abcdef",
    "AKIA" + "1234567890ABCDEF",
    "sk_" + "live_1234567890abcdef1234",
    "xoxb" + "-1234567890-abcdef123456",
    "-" * 5 + "BEGIN " + "PRIVATE KEY" + "-" * 5,
)

TAINTED_PATHS_AND_EMAILS = (
    "/home/alice/Documents/tax.pdf",
    "/Users/bob/Desktop/notes.txt",
    r"C:\Users\Carol\Downloads\invoice.exe",
    "alice@example.com",
)


def _healthy_status() -> dict:
    return {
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


class TestAdvancedViewAndRedactionBoundaries(unittest.TestCase):
    def test_advanced_controls_reachable_within_three_steps_without_cli(self) -> None:
        policy = fw_policy.parse_policy((FW_DIR / "examples" / "default-allow.toml").read_bytes())

        scenarios = (
            (_healthy_status(), False, False),
            (
                {
                    **_healthy_status(),
                    "overall": "degraded",
                    "reasons": ["broker_unavailable"],
                    "protection": {"state": "degraded", "degraded": True, "degraded_reason": "timeout"},
                },
                False,
                False,
            ),
            (_healthy_status(), True, False),
            (_healthy_status(), True, True),
        )
        for status, fallback, safe_mode in scenarios:
            views = scs.build_progressive_views(
                status,
                firewall_policy=policy,
                firewall_fallback_active=fallback,
                safe_mode=safe_mode,
            )
            self.assertTrue(views["simple_view"]["advanced_available"])
            # All advanced sections sit directly one level behind simple_view.
            for section in (
                "reasons",
                "protection",
                "definitions",
                "quarantine",
                "behavioural_alerts",
                "exclusions",
                "firewall_advanced",
            ):
                self.assertIn(section, views["advanced_view"])

            next_action = views["simple_view"]["next_action"]
            self.assertLessEqual(next_action.count("->"), 2)
            for tok in CLI_ONLY_TOKENS:
                self.assertNotIn(tok, next_action.lower())

        # Blocked-file and firewall-alert next actions stay <= 3 UI steps and CLI-free.
        for verdict in ("malicious", "error", "timeout", "unknown"):
            for quarantined in (False, True):
                out = scs.explain_blocked_file("/tmp/app.exe", verdict, quarantined=quarantined)
                self.assertLessEqual(out["next_action"].count("->"), 2)
                for tok in CLI_ONLY_TOKENS:
                    self.assertNotIn(tok, out["next_action"].lower())

        for alert in ("inbound_blocked", "app_outbound_blocked", "wineserver_blocked", "policy_fallback"):
            out = scs.explain_firewall_alert(alert, app_id="sample-app")
            self.assertLessEqual(out["next_action"].count("->"), 2)
            for tok in CLI_ONLY_TOKENS:
                self.assertNotIn(tok, out["next_action"].lower())

        # Update controls are all structured (no terminal-only knobs) and documented.
        self.assertEqual(uc.MODES, ("automatic", "manual", "off"))
        doc = (REPO_ROOT / "docs" / "security" / "UPDATE_CHECK.md").read_text(encoding="utf-8")
        for keyword in ("automatic", "manual", "off", "mirror"):
            self.assertIn(keyword, doc)

    def test_per_app_firewall_rules_gated_behind_advanced_view_adr0006(self) -> None:
        policy = fw_policy.parse_policy((FW_DIR / "examples" / "default-allow.toml").read_bytes())
        self.assertGreater(len(policy.apps), 0)

        views = scs.build_progressive_views(_healthy_status(), firewall_policy=policy)
        fw_simple = views["simple_view"]["firewall_simple"]
        fw_adv = views["advanced_view"]["firewall_advanced"]

        # Simple view stays calm and hides per-app rules / low-level firewall internals.
        self.assertEqual(
            set(fw_simple.keys()),
            {"enabled", "status", "label", "inbound_default", "outbound_default"},
        )
        self.assertEqual(fw_simple["inbound_default"], "deny")
        self.assertEqual(fw_simple["outbound_default"], "allow")
        for gated_key in ("per_app_rules", "per_app_rule_count", "deny_mode", "wineserver_network"):
            self.assertNotIn(gated_key, fw_simple)

        # Advanced view exposes per-app rules and policy internals cleanly.
        self.assertEqual(fw_adv["inbound_default"], "deny")
        self.assertEqual(fw_adv["outbound_default"], "allow")
        self.assertEqual(fw_adv["wineserver_network"], "deny")
        self.assertEqual(fw_adv["per_app_rule_count"], len(policy.apps))
        self.assertEqual(len(fw_adv["per_app_rules"]), len(policy.apps))

    def test_diagnostic_and_error_exports_redact_paths_emails_and_tokens(self) -> None:
        tainted_blob = " ".join(TAINTED_PATHS_AND_EMAILS + TAINTED_SECRETS)
        degraded_status = {
            "overall": "degraded",
            "reasons": [f"scanner failed on {tainted_blob}"],
            "telemetry_enabled": False,
            "network_io": False,
            "protection": {
                "state": "degraded",
                "degraded": True,
                "degraded_reason": tainted_blob,
            },
            "definitions": {"status": "corrupt", "detail": tainted_blob},
            "quarantine": {
                "count": 1,
                "corrupt_count": 0,
                "recent": [{"id": "q1", "original_path": "/home/alice/Downloads/payload.exe"}],
            },
            "behavioural_alerts": {
                "total": 1,
                "recent": [{"note": tainted_blob}],
            },
            "exclusions": {"status": "ok", "count": 1, "paths": ["/Users/bob/Games"]},
        }

        exports = [
            scs.build_progressive_views(
                degraded_status,
                firewall_policy=wcos_fw.fallback_policy(),
                firewall_fallback_active=True,
                safe_mode=True,
            ),
            scs.explain_recovery_state(degraded_status, firewall_fallback_active=True, safe_mode=True),
            scs.explain_blocked_file(
                "/home/alice/Downloads/invoice.exe",
                "malicious",
                rule_name=tainted_blob,
                quarantined=True,
            ),
            scs.explain_firewall_alert("app_outbound_blocked", app_id=tainted_blob, direction="outbound"),
        ]

        # Also check redacted updater setting_unreadable error path.
        with tempfile.TemporaryDirectory() as td:
            bad_setting = Path(td) / uc.SETTING_NAME
            bad_setting.write_text("{bad", encoding="utf-8")
            with self.assertRaises(uc.CheckError) as ctx:
                uc.read_setting(td)
            exports.append({"updater_error": scs.redact_explanation_text(str(ctx.exception))})

        for idx, payload in enumerate(exports):
            serialized = json.dumps(payload, sort_keys=True)
            for forbidden in (
                "/home/alice",
                "/Users/bob",
                r"C:\Users\Carol",
                "alice@example.com",
                "ghp_" + "1234567890",
                "github_pat_1234567890",
                "AKIA" + "1234567890ABCDEF",
                "sk_" + "live_1234567890",
                "xoxb-1234567890",
                "BEGIN PRIVATE KEY",
            ):
                self.assertNotIn(
                    forbidden,
                    serialized,
                    f"Sensitive token {forbidden!r} leaked in export[{idx}]",
                )
            self.assertEqual(
                secret_leak_audit.scan_text_for_secrets(f"export-{idx}", serialized),
                [],
            )

    def test_updater_parse_source_and_setting_errors_never_echo_credentials(self) -> None:
        bad_url = (
            "https://alice:SuperSecretPass@internal-host.local/defs"
            "?token=" + "ghp_" + "1234567890abcdef1234567890abcdef1234"
        )
        with self.assertRaises(uc.CheckError) as ctx:
            uc.parse_source(bad_url)
        msg = str(ctx.exception)
        for sensitive in ("alice", "SuperSecretPass", "internal-host.local", "ghp_" + "1234567890"):
            self.assertNotIn(sensitive, msg)
        self.assertEqual(secret_leak_audit.scan_text_for_secrets("parse_source", msg), [])

    def test_zero_network_imports_ast(self) -> None:
        targets = (
            Path(__file__).resolve(),
            SCANNER_DIR / "security_center_status.py",
            SCANNER_DIR / "secret_leak_audit.py",
            FW_DIR / "fw_policy.py",
            FW_DIR / "wcos_fw.py",
        )
        for path in targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(
                            top,
                            FORBIDDEN_NET_MODULES,
                            f"{path.name} imports forbidden network module {top!r}",
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(
                        top,
                        FORBIDDEN_NET_MODULES,
                        f"{path.name} imports from forbidden network module {top!r}",
                    )


if __name__ == "__main__":
    unittest.main()
