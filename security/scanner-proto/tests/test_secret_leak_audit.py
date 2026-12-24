#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Unit tests for security/scanner-proto/secret_leak_audit.py."""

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

PROTO_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = PROTO_DIR.parents[1]
if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import secret_leak_audit as sla  # noqa: E402


class SecretLeakAuditTests(unittest.TestCase):
    def test_live_repo_secret_leak_audit_passes_and_writes_0600_json(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-secleak-live-") as td:
            out_path = Path(td) / "secret-audit.json"
            doc1 = sla.run_secret_leak_audit(REPO_ROOT, out_path=out_path)
            doc2 = sla.run_secret_leak_audit(REPO_ROOT)

            self.assertEqual(doc1["schema"], sla.SCHEMA)
            self.assertTrue(doc1["passed"], doc1)
            self.assertEqual(doc1["findings"], [])
            self.assertEqual(doc1["audit_sha256"], doc2["audit_sha256"])
            self.assertEqual(len(doc1["release_docs_scanned"]), len(sla.PHASE6_RELEASE_DOCS))
            self.assertGreaterEqual(doc1["runtime_scripts_scanned_count"], 50)
            self.assertGreaterEqual(len(doc1["tester_bundle_files_scanned"]), 8)
            self.assertTrue(doc1["gitleaks_full_history_scan_still_required"])

            mode = stat.S_IMODE(os.stat(out_path).st_mode)
            self.assertEqual(mode, 0o600)
            loaded = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["audit_sha256"], doc1["audit_sha256"])

    def test_detectors_catch_synthesized_secrets_without_echoing_values(self) -> None:
        # Synthesize every test secret at runtime so no raw secret pattern is committed
        pem_hdr = "-" * 5 + "BEGIN " + "OPENSSH " + "PRIVATE KEY" + "-" * 5
        aws_key = "AKIA" + "0123456789ABCDEF"
        gh_tok = "ghp_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
        stripe_key = "sk_" + "live_" + "9876543210fedcba987654"
        jwt_tok = "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        cred_url = "https://" + "alice" + ":" + "Sup3rS3cret!" + "@example.invalid/repo"
        hardcoded = 'api_key = "' + "realProdTokenValue998877" + '"'

        samples = [
            ("private-key-pem", pem_hdr),
            ("aws-access-key-id", f"export AWS_ID={aws_key}"),
            ("github-token", f"token={gh_tok}"),
            ("stripe-secret-key", f"key={stripe_key}"),
            ("jwt-token", f"Authorization: Bearer {jwt_tok}"),
            ("credentialed-url", f"remote={cred_url}"),
            ("hardcoded-credential-assignment", hardcoded),
        ]
        for expected_rule, line in samples:
            hits = sla.scan_text_for_secrets("sample.txt", line)
            self.assertEqual(hits, [f"sample.txt:1:{expected_rule}"], (expected_rule, hits))
            # Findings must NEVER echo the matched secret material
            for secret_val in (aws_key, gh_tok, stripe_key, jwt_tok, "Sup3rS3cret!", "realProdTokenValue998877"):
                self.assertNotIn(secret_val, hits[0])

        # Obvious placeholders are allowed
        self.assertEqual(
            sla.scan_text_for_secrets("doc.md", 'api_key = "placeholder_example_value"'),
            [],
        )

    def test_fail_closed_on_tainted_bundle_and_unsafe_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-secleak-neg-") as td:
            bdir = Path(td) / "bundle"
            bdir.mkdir()
            leaked_tok = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4"
            (bdir / "QUICKSTART.md").write_text(f"token={leaked_tok}\n", encoding="utf-8")
            doc = sla.run_secret_leak_audit(REPO_ROOT, staged_bundle_dir=bdir)
            self.assertFalse(doc["passed"])
            self.assertIn("tester-bundle/QUICKSTART.md:1:github-token", doc["findings"])
            self.assertNotIn(leaked_tok, json.dumps(doc))

            # Unsafe --out paths refused fail-closed
            with self.assertRaises(ValueError):
                sla.run_secret_leak_audit(REPO_ROOT, out_path=Path("/dev/null"))
            sym = Path(td) / "sym.json"
            sym.symlink_to(Path(td) / "real.json")
            with self.assertRaises(ValueError):
                sla.run_secret_leak_audit(REPO_ROOT, out_path=sym)

    def test_zero_network_imports_and_cli_execution(self) -> None:
        forbidden = {
            "socket", "urllib", "http", "requests", "httpx",
            "ftplib", "smtplib", "ssl", "xmlrpc", "asyncio",
        }
        src = (PROTO_DIR / "secret_leak_audit.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        found: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in forbidden:
                        found.append(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.split(".")[0] in forbidden:
                    found.append(node.module)
        self.assertEqual(found, [])

        res = subprocess.run(
            [sys.executable, str(PROTO_DIR / "secret_leak_audit.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("PHASE6-SECRET-LEAK-AUDIT: PASS", res.stdout)
        self.assertIn("findings=0", res.stdout)


if __name__ == "__main__":
    unittest.main()
