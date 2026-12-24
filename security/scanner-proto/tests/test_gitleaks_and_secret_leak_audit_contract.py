#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for .gitleaks.toml and secret_leak_audit.py.

Validates:
  1. .gitleaks.toml schema, useDefault=true, tight allowlist hygiene, regex
     compilation, live repo path parity, and non-matching of runtime code.
  2. Full 10-rule synthetic secret detection and zero-echo redaction in
     security/scanner-proto/secret_leak_audit.py.
  3. Placeholder allowlist hygiene and non-bypass of high-confidence token rules.
  4. Fail-closed path/size bounds and synthetic PII detection + redaction via
     testing/privacy/privacy_lint.py (read-only) on an isolated temp repo.
  5. SPDX headers and AST zero-network invariants.
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent
REPO_ROOT = PROTO_DIR.parents[1]

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import secret_leak_audit as sla  # noqa: E402

GITLEAKS_TOML = REPO_ROOT / ".gitleaks.toml"
PRIVACY_LINT = REPO_ROOT / "testing" / "privacy" / "privacy_lint.py"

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

SENSITIVE_RUNTIME_FILES = (
    "security/scanner-proto/wcos_dbus.py",
    "security/scanner-proto/secret_leak_audit.py",
    "security/scanner-proto/wcos_broker.py",
    "security/scanner-proto/engine_worker.py",
    "security/rust-verifier/src/main.rs",
)

BROAD_WILDCARDS = frozenset({".*", ".+", "^.*", "^.+", r"\.py$", r"\.rs$", "security/", "security/.*"})


class GitleaksAndSecretLeakAuditContractTests(unittest.TestCase):
    def test_gitleaks_toml_schema_and_allowlist_hygiene(self) -> None:
        self.assertTrue(GITLEAKS_TOML.is_file(), f"missing {GITLEAKS_TOML}")
        raw = GITLEAKS_TOML.read_text(encoding="utf-8")
        self.assertNotIn("http://", raw)
        self.assertNotIn("https://", raw)
        self.assertEqual(sla.scan_text_for_secrets(".gitleaks.toml", raw), [])

        data = tomllib.loads(raw)
        self.assertTrue(data.get("extend", {}).get("useDefault") is True)
        self.assertNotIn("allowlist", data, "top-level blanket [allowlist] is forbidden")

        allowlists = data.get("allowlists")
        self.assertIsInstance(allowlists, list)
        self.assertGreaterEqual(len(allowlists), 3)

        ls = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "ls-files"],
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        )
        tracked_files = [line for line in ls.stdout.splitlines() if line]

        allowed_vendor_rules = {"generic-api-key", "private-key"}
        allowed_historical_rules = {
            "github-pat",
            "stripe-access-token",
            "generic-api-key",
            "private-key",
        }
        for idx, entry in enumerate(allowlists):
            desc = entry.get("description", "")
            self.assertIsInstance(desc, str)
            self.assertTrue(desc.strip(), f"allowlists[{idx}] missing description")
            for banned_key in ("regexes", "stopwords"):
                self.assertNotIn(
                    banned_key,
                    entry,
                    f"allowlists[{idx}] must not use broad key {banned_key!r}",
                )

            paths = entry.get("paths")
            self.assertIsInstance(paths, list)
            self.assertGreater(len(paths), 0, f"allowlists[{idx}] must declare explicit paths")

            commits = entry.get("commits")
            if commits is not None:
                self.assertEqual(
                    entry.get("condition"),
                    "AND",
                    f"allowlists[{idx}] with commits must set condition = 'AND'",
                )
                self.assertIsInstance(commits, list)
                self.assertGreater(len(commits), 0)
                for sha in commits:
                    self.assertRegex(
                        sha,
                        r"^[0-9a-f]{40}$",
                        f"allowlists[{idx}] commit must be full 40-hex SHA: {sha!r}",
                    )
                target_rules = entry.get("targetRules")
                self.assertIsInstance(target_rules, list)
                self.assertGreater(len(target_rules), 0)
                self.assertTrue(
                    set(target_rules).issubset(allowed_historical_rules),
                    f"unexpected historical targetRules: {target_rules}",
                )

            for pat in paths:
                self.assertIsInstance(pat, str)
                self.assertNotIn(pat.strip(), BROAD_WILDCARDS)
                rx = re.compile(pat)
                for runtime_rel in SENSITIVE_RUNTIME_FILES:
                    self.assertIsNone(
                        rx.search(runtime_rel),
                        f"allowlist regex {pat!r} must not match runtime file {runtime_rel}",
                    )
                self.assertTrue(
                    any(rx.search(rel) for rel in tracked_files),
                    f"stale allowlist regex {pat!r} matched zero files in repo",
                )

            if any("/vendor/" in p for p in paths):
                target_rules = entry.get("targetRules")
                self.assertIsInstance(target_rules, list)
                self.assertGreater(len(target_rules), 0)
                self.assertTrue(
                    set(target_rules).issubset(allowed_vendor_rules),
                    f"unexpected vendor targetRules: {target_rules}",
                )

    def test_secret_leak_audit_all_rules_synthetic_detection_and_redaction(self) -> None:
        rule_ids = [rid for rid, _ in sla.SECRET_RULES]
        self.assertEqual(len(rule_ids), 10)
        self.assertEqual(len(rule_ids), len(set(rule_ids)))

        # Synthesize all test tokens at runtime via concatenation; no real secrets.
        pem_hdr = "-" * 5 + "BEGIN " + "EC " + "PRIVATE KEY" + "-" * 5
        aws_asia = "ASIA" + "9876543210FEDCBA"
        gh_pat = "github_" + "pat_" + "11A2B3C4D5E6F7G8H9I0J1_K2L3M4N5O6P7Q8R9S0T1U2V3"
        slack_tok = "xoxb" + "-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"
        stripe_rk = "rk_" + "test_" + "51N0FakeSyntheticKey9876"
        google_key = "AIza" + "SyA0B1C2D3E4F5G6H7I8J9K0L1M2N3O4P5Q"
        generic_sk = "sk-" + "projSyntheticTokenValue0123456789abcdef"
        jwt_tok = (
            "eyJhbGciOiJFUzI1NiJ9"
            + "."
            + "eyJpc3MiOiJzeW50aC10ZXN0In0"
            + "."
            + "AbCdEf0123456789_syntheticSig"
        )
        cred_url = "http://" + "svc_user" + ":" + "SynthPass9876!" + "@example.invalid/api"
        hardcoded_secret = 'client_secret = "' + "SynthClientSecretValue7766" + '"'

        cases = [
            ("private-key-pem", pem_hdr, pem_hdr),
            ("aws-access-key-id", f"AWS_ACCESS_KEY_ID={aws_asia}", aws_asia),
            ("github-token", f"GH_TOKEN={gh_pat}", gh_pat),
            ("slack-token", f"SLACK_BOT={slack_tok}", slack_tok),
            ("stripe-secret-key", f"STRIPE_KEY={stripe_rk}", stripe_rk),
            ("google-api-key", f"GMAPS={google_key}", google_key),
            ("generic-sk-api-key", f"OPENAI={generic_sk}", generic_sk),
            ("jwt-token", f"Bearer {jwt_tok}", jwt_tok),
            ("credentialed-url", f"url={cred_url}", "SynthPass9876!"),
            ("hardcoded-credential-assignment", hardcoded_secret, "SynthClientSecretValue7766"),
        ]
        self.assertEqual({r for r, _, _ in cases}, set(rule_ids))

        for expected_rule, line, secret_val in cases:
            hits = sla.scan_text_for_secrets("synthetic.cfg", line)
            self.assertEqual(hits, [f"synthetic.cfg:1:{expected_rule}"], (expected_rule, hits))
            self.assertNotIn(secret_val, hits[0])

        with tempfile.TemporaryDirectory(prefix="wcos-gitleaks-sla-") as td:
            bdir = Path(td) / "bundle"
            bdir.mkdir()
            (bdir / "CLEAN.txt").write_text("clean bundle file\n", encoding="utf-8")
            extra = Path(td) / "extra.env"
            extra.write_text(f"SLACK={slack_tok}\nGMAPS={google_key}\n", encoding="utf-8")

            doc = sla.run_secret_leak_audit(
                REPO_ROOT,
                staged_bundle_dir=bdir,
                extra_scan_paths=[extra],
            )
            self.assertFalse(doc["passed"])
            self.assertIn("extra.env:1:slack-token", doc["findings"])
            self.assertIn("extra.env:2:google-api-key", doc["findings"])
            self.assertRegex(doc["audit_sha256"], r"^[0-9a-f]{64}$")
            serialized = json.dumps(doc)
            self.assertNotIn(slack_tok, serialized)
            self.assertNotIn(google_key, serialized)

    def test_secret_leak_audit_placeholder_allowlist_hygiene_and_non_bypass(self) -> None:
        self.assertGreater(len(sla._PLACEHOLDER_SUBSTRINGS), 0)
        for ph in sla._PLACEHOLDER_SUBSTRINGS:
            self.assertIsInstance(ph, str)
            self.assertEqual(ph, ph.lower())
            self.assertTrue(ph.strip())
            if ph.isalnum():
                self.assertGreaterEqual(len(ph), 4, f"placeholder {ph!r} is too short")

        # Placeholders suppress only hardcoded-credential-assignment
        for safe_line in (
            'password = "changeme_local_dev"',
            'api_key = "your_redacted_token"',
            'passwd = "<insert-here>"',
        ):
            self.assertEqual(sla.scan_text_for_secrets("doc.md", safe_line), [])

        # High-confidence token rules MUST NOT be bypassed by embedded placeholder words
        gh_with_ph = "ghp_" + "examplePlaceholderXxxx0123456789abcd"
        aws_with_ph = "AKIA" + "XXXX0123456789AB"
        sk_with_ph = "sk-" + "dummy_example_xxxx_0123456789"
        self.assertEqual(
            sla.scan_text_for_secrets("leak.py", f't="{gh_with_ph}"'),
            ["leak.py:1:github-token"],
        )
        self.assertEqual(
            sla.scan_text_for_secrets("leak.py", f'a="{aws_with_ph}"'),
            ["leak.py:1:aws-access-key-id"],
        )
        self.assertEqual(
            sla.scan_text_for_secrets("leak.py", f'k="{sk_with_ph}"'),
            ["leak.py:1:generic-sk-api-key"],
        )

    def test_fail_closed_limits_and_synthetic_pii_redaction(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-pii-failclosed-") as td:
            tdir = Path(td)
            # 1. secret_leak_audit refuses system paths, symlinks, and oversized files
            for sys_path in (Path("/proc/self/cmdline"), Path("/sys/kernel")):
                with self.assertRaises(ValueError):
                    sla._read_regular_text(sys_path, "sys")

            real_f = tdir / "real.txt"
            real_f.write_text("ok\n", encoding="utf-8")
            sym_f = tdir / "sym.txt"
            sym_f.symlink_to(real_f)
            with self.assertRaises(ValueError):
                sla._read_regular_text(sym_f, "sym")

            big_f = tdir / "oversized.txt"
            with big_f.open("wb") as fh:
                fh.truncate(sla.MAX_SCAN_BYTES + 1)
            with self.assertRaises(ValueError):
                sla._read_regular_text(big_f, "big")

            # 2. privacy_lint.py fails closed and redacts synthetic PII in an isolated temp repo
            self.assertTrue(PRIVACY_LINT.is_file())
            repo = tdir / "synth-repo"
            repo.mkdir()
            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
            pats = tdir / "synth-patterns.txt"
            pats.write_text(
                "synth-name|plain|SyntheticPersonName\n"
                "synth-home|plain|/Users/synthetic_dev/\n"
                "synth-email|plain|alice\\.synth@example\\.invalid\n",
                encoding="utf-8",
            )
            notes = repo / "notes.txt"
            notes.write_text(
                "Owner: SyntheticPersonName\n"
                "Path: /Users/synthetic_dev/project\n"
                "Mail: alice.synth@example.invalid\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "add", "notes.txt"], check=True)

            bad = subprocess.run(
                [
                    sys.executable,
                    str(PRIVACY_LINT),
                    "--repo",
                    str(repo),
                    "--patterns",
                    str(pats),
                    "--no-gitleaks",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(bad.returncode, 1, bad.stdout + bad.stderr)
            self.assertIn("[redacted:synth-name]", bad.stdout)
            self.assertIn("[redacted:synth-home]", bad.stdout)
            self.assertIn("[redacted:synth-email]", bad.stdout)
            self.assertIn("privacy-lint: 3 hits", bad.stdout)
            for raw_pii in (
                "SyntheticPersonName",
                "/Users/synthetic_dev/",
                "alice.synth@example.invalid",
            ):
                self.assertNotIn(raw_pii, bad.stdout)
                self.assertNotIn(raw_pii, bad.stderr)

            # Clean file passes rc=0
            notes.write_text("Owner: tjt5560\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "notes.txt"], check=True)
            good = subprocess.run(
                [
                    sys.executable,
                    str(PRIVACY_LINT),
                    "--repo",
                    str(repo),
                    "--patterns",
                    str(pats),
                    "--no-gitleaks",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(good.returncode, 0, good.stdout + good.stderr)
            self.assertIn("privacy-lint: 0 hits", good.stdout)
            self.assertIn("privacy-lint: OK", good.stdout)

    def test_spdx_and_zero_network_ast(self) -> None:
        for path in (Path(__file__).resolve(), PROTO_DIR / "secret_leak_audit.py"):
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300], str(path))
            tree = ast.parse(src, filename=str(path))
            found: list[str] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.split(".")[0] in FORBIDDEN_NET_IMPORTS:
                            found.append(alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module.split(".")[0] in FORBIDDEN_NET_IMPORTS:
                        found.append(node.module)
            self.assertEqual(found, [], f"network imports in {path}: {found}")


if __name__ == "__main__":
    unittest.main()
