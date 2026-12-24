# SPDX-License-Identifier: MPL-2.0
"""Host-only invariant tests for Phase 6 Areas 2, 4 & 5 (ADR-0005 / ADR-0006):
fresh-install privacy defaults, local account default, deny-inbound / allow-outbound
quiet-when-healthy firewall rules, plain-language offline notices, and non-nagging
dismissal semantics.
"""

from __future__ import annotations

import ast
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCANNER_DIR = REPO_ROOT / "security" / "scanner-proto"
FW_DIR = REPO_ROOT / "security" / "firewall"
INSTALLER_DIR = REPO_ROOT / "installer"

for _p in (SCANNER_DIR, FW_DIR, INSTALLER_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import answer_file  # noqa: E402
import fw_policy  # noqa: E402
import secret_leak_audit  # noqa: E402
import security_center_status as scs  # noqa: E402
import wcos_fw  # noqa: E402
import wcos_update_check  # noqa: E402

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

JARGON_TOKENS = (
    "traceback",
    "errno",
    "fanotify_event_metadata",
    "nft_chain",
    "org.wcos.security1",
    "exception:",
)


def _sample_healthy_report() -> dict:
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


def _notice_fingerprint(notice: dict) -> tuple:
    return (
        notice.get("schema", ""),
        notice.get("reason_code", notice.get("verdict", "")),
        notice.get("alert_type", notice.get("state", "")),
        notice.get("direction", ""),
        notice.get("app_id", ""),
        bool(notice.get("connection_blocked", notice.get("quarantined", False))),
    )


class _DismissalTracker:
    """Minimal stateful model of WCOS 'dismiss once, stay quiet until state changes'."""

    def __init__(self) -> None:
        self._dismissed: set[tuple] = set()

    def should_notify(self, notice: dict) -> bool:
        return _notice_fingerprint(notice) not in self._dismissed

    def dismiss(self, notice: dict) -> None:
        self._dismissed.add(_notice_fingerprint(notice))


class TestPrivacyDefaultsAndFirewallQuiet(unittest.TestCase):
    def test_fresh_install_privacy_defaults_and_local_account_adr0005(self) -> None:
        base_answer = {
            "meta": {"schema_version": 1},
            "install": {
                "install_type": "replace_disk",
                "confirm_erase_disk": True,
                "locale": "en_US.UTF-8",
                "timezone": "America/Toronto",
                "keyboard": "us",
            },
            "account": {
                "account_type": "local",
                "username": "wcosuser",
                "full_name": "WCOS User",
                "password_mode": "none",
                "acknowledge_no_password_warning": True,
                "password_hash": "",
            },
            "privacy": {
                "diagnostic_reports": False,
                "security_cloud_lookups": False,
                "security_sample_upload": False,
                "location_services": False,
                "ads_and_promotions": False,
                "bundled_third_party_apps": False,
                "anonymous_update_checks": True,
            },
            "search": {
                "choice": "none",
                "custom_url": "",
            },
        }
        cfg, findings = answer_file.validate_answer_data(
            base_answer, require_privacy_defaults=True
        )
        self.assertEqual(findings, [], f"Expected clean ADR-0005 answer file, got: {findings}")
        self.assertIsNotNone(cfg)
        self.assertEqual(cfg.account_type, "local")
        self.assertFalse(cfg.diagnostic_reports)
        self.assertFalse(cfg.security_cloud_lookups)
        self.assertFalse(cfg.security_sample_upload)
        self.assertFalse(cfg.location_services)
        self.assertFalse(cfg.ads_and_promotions)
        self.assertFalse(cfg.bundled_third_party_apps)

        # Online account must be rejected (local account by default, ADR-0005 #5).
        bad_acct = json.loads(json.dumps(base_answer))
        bad_acct["account"]["account_type"] = "online"
        _, acct_findings = answer_file.validate_answer_data(
            bad_acct, require_privacy_defaults=True
        )
        self.assertTrue(
            any("account.account_type" in f for f in acct_findings),
            f"Expected online account rejection, got: {acct_findings}",
        )

        # Enabling any telemetry, ads, or bundled third-party apps fails strict defaults.
        for flag in (
            "diagnostic_reports",
            "security_cloud_lookups",
            "security_sample_upload",
            "location_services",
            "ads_and_promotions",
            "bundled_third_party_apps",
        ):
            mutated = json.loads(json.dumps(base_answer))
            mutated["privacy"][flag] = True
            _, priv_findings = answer_file.validate_answer_data(
                mutated, require_privacy_defaults=True
            )
            self.assertTrue(
                any(f"privacy.{flag}" in f for f in priv_findings),
                f"Expected strict privacy rejection for {flag}, got: {priv_findings}",
            )

        # Security update checker never contacts an unapproved default server.
        self.assertEqual(wcos_update_check.OFFICIAL_SOURCE, "")

        # ADR-0005 & ADR-0006 are present and document local account + telemetry off.
        adr5 = (REPO_ROOT / "docs" / "adr" / "0005-privacy-defaults.md").read_text(encoding="utf-8")
        adr6 = (REPO_ROOT / "docs" / "adr" / "0006-owner-decisions-2026-12-14.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("Telemetry is off by default", adr5)
        self.assertIn("Local account by default", adr5)
        self.assertIn("deny inbound by default, allow outbound", adr6.lower())
        self.assertIn("quiet when healthy", adr6.lower())

    def test_firewall_defaults_deny_inbound_allow_outbound_and_quiet_when_healthy(self) -> None:
        default_toml = (FW_DIR / "examples" / "default-allow.toml").read_bytes()
        policy = fw_policy.parse_policy(default_toml)
        nft, warnings = wcos_fw.generate(policy)
        self.assertEqual(warnings, [])

        self.assertEqual(policy.outbound_default, "allow")
        self.assertIn("type filter hook input priority 0; policy drop;", nft)
        self.assertIn('iifname "lo" counter accept', nft)
        self.assertIn("ct state established,related counter accept", nft)
        self.assertIn("type filter hook output priority 0; policy accept;", nft)
        self.assertIn("wineserver.scope", nft)

        # Fallback rules keep the exact same deny-inbound / allow-outbound baseline.
        fb = wcos_fw.fallback_script()
        self.assertIn("type filter hook input priority 0; policy drop;", fb)
        self.assertIn('iifname "lo" counter accept', fb)
        self.assertIn("ct state established,related counter accept", fb)
        self.assertIn("type filter hook output priority 0; policy accept;", fb)
        self.assertIn("wineserver.scope", fb)

        # Healthy Security Status progressive view is quiet and telemetry-free.
        views = scs.build_progressive_views(_sample_healthy_report(), firewall_policy=policy)
        simple = views["simple_view"]
        self.assertTrue(simple["quiet_when_healthy"])
        self.assertTrue(views["offline_only"])
        self.assertFalse(views["telemetry_enabled"])
        self.assertFalse(views["network_io"])

        rec = scs.explain_recovery_state(_sample_healthy_report())
        self.assertTrue(rec["quiet_when_healthy"])
        self.assertFalse(rec["telemetry_enabled"])
        self.assertFalse(rec["network_io"])

    def test_blocked_file_and_firewall_notices_plain_language_and_offline(self) -> None:
        dirty_path = "/home/alice/Downloads/setup.exe"
        dirty_secret = "Bearer " + "ghp_" + "1234567890abcdef1234567890abcdef1234"

        for verdict in ("malicious", "suspicious", "error", "timeout", "unknown"):
            notice = scs.explain_blocked_file(
                dirty_path,
                verdict,
                rule_name=dirty_secret,
                quarantined=(verdict == "malicious"),
            )
            self.assertFalse(notice["telemetry_enabled"])
            self.assertFalse(notice["network_io"])
            for field in ("headline", "explanation", "next_action"):
                text = notice[field]
                self.assertIsInstance(text, str)
                self.assertTrue(text.strip(), f"Empty {field} for {verdict}")
                low = text.lower()
                self.assertNotIn("http://", low)
                self.assertNotIn("https://", low)
                self.assertNotIn("/home/alice", text)
                self.assertNotIn("ghp_1234567890", text)
                for tok in JARGON_TOKENS:
                    self.assertNotIn(tok, low, f"Jargon {tok!r} leaked in {field}")
                self.assertEqual(secret_leak_audit.scan_text_for_secrets("notice", text), [])

        for alert_type in (
            "inbound_blocked",
            "app_outbound_blocked",
            "wineserver_blocked",
            "policy_fallback",
            "unknown_alert",
        ):
            alert = scs.explain_firewall_alert(
                alert_type,
                app_id=f"/home/alice/{dirty_secret}",
                direction="outbound" if "outbound" in alert_type else "inbound",
                fallback_active=(alert_type == "policy_fallback"),
            )
            self.assertEqual(alert["firewall_inbound_default"], "deny")
            self.assertTrue(alert["connection_blocked"])
            self.assertFalse(alert["telemetry_enabled"])
            self.assertFalse(alert["network_io"])
            for field in ("headline", "explanation", "next_action"):
                text = alert[field]
                self.assertIsInstance(text, str)
                self.assertTrue(text.strip(), f"Empty {field} for {alert_type}")
                low = text.lower()
                self.assertNotIn("http://", low)
                self.assertNotIn("https://", low)
                self.assertNotIn("/home/alice", text)
                self.assertNotIn("ghp_1234567890", text)
                for tok in JARGON_TOKENS:
                    self.assertNotIn(tok, low, f"Jargon {tok!r} leaked in {field}")
                self.assertEqual(secret_leak_audit.scan_text_for_secrets("notice", text), [])

    def test_dismissed_notices_stay_quiet_unless_state_changes(self) -> None:
        tracker = _DismissalTracker()

        inbound_notice = scs.explain_firewall_alert("inbound_blocked", direction="inbound")
        self.assertTrue(tracker.should_notify(inbound_notice))
        tracker.dismiss(inbound_notice)

        # Identical repeated state stays quiet (no nagging).
        inbound_repeat = scs.explain_firewall_alert("inbound_blocked", direction="inbound")
        self.assertFalse(tracker.should_notify(inbound_repeat))

        # State change to fallback or outbound block re-surfaces once.
        fallback_notice = scs.explain_firewall_alert("policy_fallback", fallback_active=True)
        self.assertTrue(tracker.should_notify(fallback_notice))
        tracker.dismiss(fallback_notice)
        self.assertFalse(tracker.should_notify(fallback_notice))

        blocked_mal = scs.explain_blocked_file("/tmp/test.bin", "malicious", quarantined=True)
        self.assertTrue(tracker.should_notify(blocked_mal))
        tracker.dismiss(blocked_mal)
        self.assertFalse(
            tracker.should_notify(scs.explain_blocked_file("/tmp/test.bin", "malicious", quarantined=True))
        )
        blocked_err = scs.explain_blocked_file("/tmp/test.bin", "error", quarantined=False)
        self.assertTrue(tracker.should_notify(blocked_err))

        # Verify native shell notice deduplication & tray dismissal wiring remain intact.
        notice_rs = (REPO_ROOT / "shell" / "native" / "src" / "notice.rs").read_text(encoding="utf-8")
        tray_rs = (REPO_ROOT / "shell" / "native" / "src" / "tray_flyout.rs").read_text(
            encoding="utf-8"
        )
        self.assertIn("MAX_WAITING", notice_rs)
        self.assertIn("current_card.borrow().as_ref() == Some(&notice.card)", notice_rs)
        self.assertIn("history.borrow_mut().dismiss(id)", tray_rs)

    def test_zero_network_imports_ast(self) -> None:
        targets = (
            Path(__file__).resolve(),
            SCANNER_DIR / "security_center_status.py",
            FW_DIR / "fw_policy.py",
            FW_DIR / "wcos_fw.py",
            INSTALLER_DIR / "answer_file.py",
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
