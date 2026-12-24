#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit & contract tests for P7-24 app_permissions.py."""

from __future__ import annotations

import ast
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import app_permissions as ap  # noqa: E402
import secret_leak_audit as sla  # noqa: E402

TARGET_MODULE = PROTO_DIR / "app_permissions.py"
FORBIDDEN_NET_IMPORTS = {
    "socket",
    "urllib",
    "urllib3",
    "http",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "ssl",
    "xmlrpc",
}


class AppPermissionsTests(unittest.TestCase):
    def test_deny_by_default_and_explicit_toggle(self) -> None:
        doc = ap.empty_store(timestamp_unix=1766590000)
        rec = ap.register_app(doc, "Notepad.Plus", display_name="Notepad++", origin="wine", timestamp_unix=1766590001)
        self.assertEqual(rec["app_id"], "notepad.plus")
        for cap in ap.CAPABILITIES:
            verdict = ap.check_capability(doc, "notepad.plus", cap)
            self.assertFalse(verdict["allowed"], f"{cap} must be deny-by-default")
            self.assertEqual(verdict["state"], "deny")

        # Unknown app and unknown capability fail closed
        self.assertFalse(ap.check_capability(doc, "never-installed", "microphone")["allowed"])
        self.assertFalse(ap.check_capability(doc, "notepad.plus", "nonexistent")["allowed"])
        self.assertFalse(ap.check_capability(doc, "../bad", "microphone")["allowed"])

        # Explicit allow updates hooks
        ap.set_capability(doc, "notepad.plus", "documents", "allow", timestamp_unix=1766590002)
        ap.set_capability(doc, "notepad.plus", "network", "allow", timestamp_unix=1766590003)
        ap.set_capability(doc, "notepad.plus", "microphone", "ask", timestamp_unix=1766590004)
        self.assertTrue(ap.check_capability(doc, "notepad.plus", "documents")["allowed"])
        self.assertFalse(ap.check_capability(doc, "notepad.plus", "microphone")["allowed"])
        self.assertEqual(ap.check_capability(doc, "notepad.plus", "microphone")["state"], "ask")

        hooks = ap.render_enforcement_hooks(doc, "notepad.plus")
        self.assertEqual(hooks["nftables_egress"], "accept")
        self.assertEqual(hooks["pipewire_devices"]["microphone"], "ask")
        self.assertEqual(hooks["pipewire_devices"]["camera"], "deny")
        allowed_paths = {p["path"] for p in hooks["landlock_allowed_paths"]}
        self.assertIn("$HOME/Documents", allowed_paths)
        self.assertNotIn("$HOME/Downloads", allowed_paths)

    def test_atomic_0640_persistence_symlink_refusal_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-perms-") as td:
            base = Path(td)
            store = base / "perms.json"
            doc = ap.empty_store(timestamp_unix=1766590100)
            synth_tok = "ghp_" + "1234567890abcdef1234567890abcdef1234"
            rec = ap.register_app(
                doc,
                "voice-tool",
                display_name=f"Voice alice@example.test /home/alice/bin {synth_tok}",
                origin="linux",
                timestamp_unix=1766590101,
            )
            self.assertNotIn("alice@example.test", rec["display_name"])
            self.assertNotIn("/home/alice", rec["display_name"])
            self.assertNotIn(synth_tok, rec["display_name"])

            ap.save_store_atomic(store, doc)
            self.assertEqual(stat.S_IMODE(store.stat().st_mode), 0o640)
            loaded = ap.load_store(store)
            self.assertEqual(ap.validate_store(loaded), [])
            summary = ap.export_shell_summary(loaded)
            self.assertEqual(summary["schema"], ap.SCHEMA_ID)
            self.assertFalse(summary["telemetry_enabled"])
            self.assertEqual(len(summary["apps"]), 1)

            # Symlink refusal on both load and save
            sym = base / "sym-perms.json"
            sym.symlink_to(store)
            with self.assertRaises(ValueError):
                ap.load_store(sym)
            with self.assertRaises(ValueError):
                ap.save_store_atomic(sym, doc)

            # Malformed store fails closed
            bad = base / "bad.json"
            bad.write_text("{broken", encoding="utf-8")
            with self.assertRaises(ValueError):
                ap.load_store(bad)

    def test_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-perms-cli-") as td:
            store = Path(td) / "perms.json"
            for cmd in (
                [sys.executable, str(TARGET_MODULE), "--help"],
                [sys.executable, str(TARGET_MODULE), "--store", str(store), "register", "7zip", "--name", "7-Zip", "--origin", "wine"],
                [sys.executable, str(TARGET_MODULE), "--store", str(store), "validate"],
                [sys.executable, str(TARGET_MODULE), "--store", str(store), "export"],
                [sys.executable, str(TARGET_MODULE), "--store", str(store), "render-hooks", "7zip"],
            ):
                r = subprocess.run(cmd, capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 0, f"{cmd}: {r.stderr}")

            # check returns exit 3 when denied, 0 when allowed
            r_deny = subprocess.run(
                [sys.executable, str(TARGET_MODULE), "--store", str(store), "check", "7zip", "network"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_deny.returncode, 3)

            r_set = subprocess.run(
                [sys.executable, str(TARGET_MODULE), "--store", str(store), "set", "7zip", "documents", "allow"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_set.returncode, 0, r_set.stderr)

            r_allow = subprocess.run(
                [sys.executable, str(TARGET_MODULE), "--store", str(store), "check", "7zip", "documents"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_allow.returncode, 0, r_allow.stderr)

    def test_spdx_zero_network_ast_and_secret_hygiene(self) -> None:
        for path in (TARGET_MODULE, Path(__file__).resolve()):
            src = path.read_text(encoding="utf-8")
            self.assertTrue(src.startswith("#!/usr/bin/env python3\n"))
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300])
            self.assertTrue(os.access(path, os.X_OK))
            self.assertEqual(sla.scan_text_for_secrets(path.name, src), [])
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
