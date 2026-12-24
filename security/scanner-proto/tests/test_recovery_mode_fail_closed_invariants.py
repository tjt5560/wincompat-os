#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Phase 6 Areas 2 & 6 parity test: safe-mode/recovery & offline-bundle fail-closed invariants.

Verifies:
1. Safe-mode / recovery states preserve fail-closed scanner policy (ADR-0006 #1),
   default-deny inbound firewall rules (ADR-0006 #4), and telemetry off.
2. Offline-bundle verification/extraction fails closed on missing files, symlinks,
   corrupt archives, path-traversal members, and tar symlink members without
   writing partial files.
3. Quarantine store maintains strict 0700 directory and 0600 non-executable item
   permissions, scrambles payloads at rest, and fails closed on symlinked stores.
4. Recovery diagnostics (safe mode, firewall fallback, blocked file, firewall alert)
   leak zero raw user paths, emails, or secrets (cross-checked by secret_leak_audit).
5. Static AST check confirms zero network imports across recovery modules.
"""

from __future__ import annotations

import ast
import io
import json
import os
import stat
import sys
import tarfile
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

import definitions as defs  # noqa: E402
import offline_bundle  # noqa: E402
import quarantine  # noqa: E402
import secret_leak_audit as sla  # noqa: E402
import security_center_status as scs  # noqa: E402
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


class RecoveryModeFailClosedInvariantsTests(unittest.TestCase):
    def test_safe_mode_and_recovery_preserve_fail_closed_scanner_and_deny_inbound_firewall(self) -> None:
        # Built-in boot/recovery firewall fallback enforces inbound default-deny + wineserver block
        fb_policy = wcos_fw.fallback_policy()
        fb_script = wcos_fw.fallback_script()
        self.assertEqual(fb_policy.wineserver_network, "deny")
        self.assertIn("type filter hook input priority 0; policy drop;", fb_script)
        self.assertIn('iifname "lo" counter accept', fb_script)
        self.assertIn("ct state established,related counter accept", fb_script)
        self.assertIn("wineserver.scope", fb_script)

        # OpenGate fail-closed response encodes FAN_DENY
        deny_resp = wcos_open_gate.encode_response(9, allow=False)
        self.assertEqual(int.from_bytes(deny_resp[4:8], "little"), wcos_open_gate.FAN_DENY)

        # Safe-mode & firewall-fallback views stay fail-closed with telemetry off
        degraded_status = {
            "overall": "degraded",
            "reasons": ["broker_status_missing"],
            "telemetry_enabled": False,
            "network_io": False,
        }
        rec = scs.explain_recovery_state(degraded_status, safe_mode=True, firewall_fallback_active=True)
        self.assertTrue(rec["scanner_fail_closed"])
        self.assertEqual(rec["firewall_inbound_default"], "deny")
        self.assertTrue(rec["user_data_preserved"])
        self.assertFalse(rec["telemetry_enabled"])
        self.assertTrue(rec["offline_only"])
        self.assertFalse(rec["network_io"])

        views = scs.build_progressive_views(
            degraded_status,
            firewall_policy=fb_policy,
            firewall_fallback_active=True,
            safe_mode=True,
        )
        self.assertEqual(views["simple_view"]["firewall_simple"]["inbound_default"], "deny")
        self.assertEqual(views["advanced_view"]["firewall_advanced"]["inbound_default"], "deny")
        self.assertTrue(views["advanced_view"]["firewall_advanced"]["fallback_active"])
        self.assertFalse(views["telemetry_enabled"])
        self.assertFalse(views["network_io"])

    def test_offline_bundle_verification_fails_closed_on_unsafe_inputs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-rec-bundle-") as td:
            td_path = Path(td)
            keys_dir = td_path / "keys"
            keys_dir.mkdir()
            dest_dir = td_path / "out"
            dest_dir.mkdir()

            # 1) Missing keys & missing bundle both fail closed
            with self.assertRaises(defs.DefinitionsError):
                offline_bundle.verify_bundle(str(td_path / "missing.tar.gz"), str(keys_dir))
            with self.assertRaises(offline_bundle.BundleError):
                offline_bundle.extract_bundle_safe(str(td_path / "missing.tar.gz"), str(dest_dir))

            # 2) Symlinked bundle fails closed (O_NOFOLLOW)
            real_bad = td_path / "real.tar.gz"
            real_bad.write_bytes(b"not-a-tarball")
            sym_bundle = td_path / "link.tar.gz"
            sym_bundle.symlink_to(real_bad)
            with self.assertRaises(offline_bundle.BundleError):
                offline_bundle.extract_bundle_safe(str(sym_bundle), str(dest_dir))

            # 3) Corrupt/non-tar bytes fail closed
            with self.assertRaises(offline_bundle.BundleError):
                offline_bundle.extract_bundle_safe(str(real_bad), str(dest_dir))

            # 4) Path traversal tar member fails closed without writing to dest
            trav_tar = td_path / "traversal.tar.gz"
            with tarfile.open(trav_tar, "w:gz") as tf:
                info = tarfile.TarInfo(name="../escape.txt")
                payload = b"evil"
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            with self.assertRaises(offline_bundle.BundleError):
                offline_bundle.extract_bundle_safe(str(trav_tar), str(dest_dir))
            self.assertEqual(list(dest_dir.iterdir()), [])
            self.assertFalse((td_path / "escape.txt").exists())

            # 5) Symlink member inside tar fails closed
            sym_tar = td_path / "symlink_member.tar.gz"
            with tarfile.open(sym_tar, "w:gz") as tf:
                info = tarfile.TarInfo(name="manifest.json")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tf.addfile(info)
            with self.assertRaises(offline_bundle.BundleError):
                offline_bundle.extract_bundle_safe(str(sym_tar), str(dest_dir))
            self.assertEqual(list(dest_dir.iterdir()), [])

    def test_quarantine_permissions_and_non_executable_storage_during_recovery(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-rec-quar-") as td:
            td_path = Path(td)
            store = td_path / "quarantine"
            quarantine.ensure_store(str(store))

            # Store dir must be 0700 (owner-only)
            store_mode = stat.S_IMODE(os.stat(store).st_mode)
            self.assertEqual(store_mode, 0o700)

            # Quarantine an executable sample file (synthetic harmless bytes)
            sample = td_path / "sample_tool.exe"
            raw_bytes = b"MZ-SYNTHETIC-NON-MALICIOUS-TEST-PAYLOAD"
            sample.write_bytes(raw_bytes)
            os.chmod(sample, 0o755)

            rec = quarantine.quarantine_file(
                str(sample),
                str(store),
                detections=[{"name": "WCOS_TEST_RECOVERY_RULE"}],
            )
            self.assertFalse(sample.exists())
            qid = rec["id"]

            # All stored quarantine files must be 0600 (no group/other/execute bits)
            found_files = list(store.iterdir())
            self.assertGreaterEqual(len(found_files), 2)
            for item in found_files:
                mode = stat.S_IMODE(os.stat(item).st_mode)
                self.assertEqual(mode & 0o177, 0, f"quarantine file {item.name} has unsafe mode {oct(mode)}")

            # Scrambled payload on disk must not match raw plaintext bytes
            blob_files = [p for p in found_files if p.name.startswith(qid) and not p.name.endswith(".json")]
            self.assertEqual(len(blob_files), 1)
            self.assertNotEqual(blob_files[0].read_bytes(), raw_bytes)

            # Security Center quarantine summary reads cleanly and rejects symlinked store
            q_sum = scs.summarize_quarantine(str(store))
            self.assertEqual(q_sum["count"], 1)
            self.assertEqual(q_sum["corrupt_count"], 0)

            sym_store = td_path / "sym_quarantine"
            sym_store.symlink_to(store)
            q_sym = scs.summarize_quarantine(str(sym_store))
            self.assertEqual(q_sym["count"], 0)

    def test_recovery_diagnostics_leak_zero_secrets_or_user_paths(self) -> None:
        synth_ghp = "ghp_" + ("Ab12Cd34Ef56" * 3)
        synth_stripe = "sk_" + "live_" + ("Xy98Za76Bc54" * 2)
        synth_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        synth_pem = "-----BEGIN " + "PRIVATE KEY-----"

        dirty_status = {
            "overall": "degraded",
            "reasons": ["broker_status_missing"],
            "protection": {"state": "unavailable", "degraded": True, "degraded_reason": f"/home/alice/log {synth_aws}"},
            "exclusions": {"status": "invalid", "paths": [r"C:\Users\charlie\Downloads\app.exe"], "note": synth_pem},
            "quarantine": {"count": 1, "recent": [{"path": f"/Users/bob/Desktop/bad_{synth_ghp}.exe"}]},
        }

        payloads = [
            scs.explain_recovery_state(dirty_status, safe_mode=True, firewall_fallback_active=True),
            scs.build_progressive_views(dirty_status, firewall_policy=wcos_fw.fallback_policy(), firewall_fallback_active=True, safe_mode=True),
            scs.explain_blocked_file("/home/alice/Downloads/setup.exe", "timeout", rule_name=f"alice@example.com {synth_stripe}"),
            scs.explain_firewall_alert("policy_fallback", app_id=f"/Users/bob/bin/{synth_ghp}", fallback_active=True),
        ]
        for idx, doc in enumerate(payloads):
            serialized = json.dumps(doc, sort_keys=True)
            for forbidden in (
                "/home/alice",
                "/Users/bob",
                "C:\\Users\\charlie",
                "alice@example.com",
                synth_ghp,
                synth_stripe,
                synth_aws,
                synth_pem,
            ):
                self.assertNotIn(forbidden, serialized, f"payload[{idx}] leaked {forbidden!r}")
            self.assertEqual(sla.scan_text_for_secrets(serialized, f"recovery_payload_{idx}"), [])

    def test_zero_network_imports_across_recovery_modules(self) -> None:
        modules = (
            SCANNER_DIR / "offline_bundle.py",
            SCANNER_DIR / "quarantine.py",
            SCANNER_DIR / "security_center_status.py",
            FIREWALL_DIR / "wcos_fw.py",
            Path(__file__),
        )
        for mod_path in modules:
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
