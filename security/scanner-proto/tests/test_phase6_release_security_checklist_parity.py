#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 release security checklist & third-party redistribution parity tests.

Host-only, zero network. Verifies every automated gate in
``docs/security/PHASE6_RELEASE_SECURITY_CHECKLIST.md`` and
``docs/security/THIRD_PARTY_REDISTRIBUTION.md``, including:
  1. Live ``release_security_audit.py`` parity across all 7 chained checks and
     honest preservation of remaining human/CI public-release gates.
  2. GPL/LGPL corresponding-source checklist entries and exact vendored Rust
     crate count + SPDX distribution parity with ``license_inventory.py``.
  3. ``.gitleaks.toml`` vendor allowlist alignment (default rules enabled,
     tightly scoped ``targetRules``, no blanket wildcards, every path regex
     matches real in-tree files).
  4. Fail-closed contracts across ``privacy_lint.py``, ``secret_leak_audit.py``,
     ``license_inventory.py``, and ``release_security_audit.py`` (refusing
     symlinks and ``/dev``/``/proc``/``/sys``, catching synthetic leaks without
     echoing secret values, atomic ``0600`` JSON output, exit code ``2`` on
     rejected output targets).
  5. Static AST zero-network-import check across all audited scripts and this
     test file.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent
REPO_ROOT = PROTO_DIR.parent.parent

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import license_inventory as lic_inv  # noqa: E402
import release_security_audit as rel_audit  # noqa: E402
import secret_leak_audit as sec_leak  # noqa: E402

CHECKLIST_DOC = REPO_ROOT / "docs" / "security" / "PHASE6_RELEASE_SECURITY_CHECKLIST.md"
REDIST_DOC = REPO_ROOT / "docs" / "security" / "THIRD_PARTY_REDISTRIBUTION.md"
GITLEAKS_TOML = REPO_ROOT / ".gitleaks.toml"
PRIVACY_LINT = REPO_ROOT / "testing" / "privacy" / "privacy_lint.py"
PRIVACY_PATTERNS = REPO_ROOT / "testing" / "privacy" / "patterns.txt"

FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket",
        "ssl",
        "http",
        "urllib",
        "ftplib",
        "smtplib",
        "poplib",
        "imaplib",
        "telnetlib",
        "xmlrpc",
        "requests",
        "httpx",
        "aiohttp",
        "websocket",
        "websockets",
        "paramiko",
    }
)


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Phase6ReleaseSecurityChecklistParityTests(unittest.TestCase):
    """Parity and fail-closed contract tests for Phase 6 release security gates."""

    def test_checklist_and_redistribution_doc_gate_parity(self) -> None:
        checklist_txt = CHECKLIST_DOC.read_text(encoding="utf-8")
        redist_txt = REDIST_DOC.read_text(encoding="utf-8")

        # Checklist must reference all three offline security audit modules.
        for ref in (
            "security/scanner-proto/release_security_audit.py",
            "security/scanner-proto/license_inventory.py",
            "security/scanner-proto/secret_leak_audit.py",
            "wcos-phase6-license-inventory-v1",
            "wcos-phase6-secret-leak-audit-v1",
            "docs/security/THIRD_PARTY_REDISTRIBUTION.md",
            "docs/security/LIVE_ISO_VERIFICATION.md",
            "OFFICIAL_SOURCE",
        ):
            self.assertIn(ref, checklist_txt)

        # Shared release-doc inventory must stay identical between release_security_audit
        # and secret_leak_audit, and every listed doc must exist as a regular file.
        self.assertEqual(
            rel_audit.PHASE6_RELEASE_DOCS,
            sec_leak.PHASE6_RELEASE_DOCS,
        )
        for rel_doc in rel_audit.PHASE6_RELEASE_DOCS:
            p = REPO_ROOT / rel_doc
            self.assertTrue(p.is_file(), f"missing release doc: {rel_doc}")
            self.assertFalse(p.is_symlink(), f"symlink release doc refused: {rel_doc}")

        # Live unified release audit must pass all 7 chained checks and honestly
        # keep the remaining human/CI public-release gates flagged True.
        doc = rel_audit.run_release_security_audit(REPO_ROOT)
        self.assertEqual(doc["schema"], "wcos-phase6-release-audit-v1")
        self.assertTrue(doc["passed"], f"release audit failed: {doc}")

        expected_checks = {
            "license_and_spdx",
            "standing_defaults",
            "opt_in_reports_and_offline",
            "phase6_guides_and_scripts",
            "third_party_license_inventory",
            "release_privacy_parity",
            "secret_leak_audit",
            "source_offer_audit",
        }
        self.assertEqual(set(doc["checks"].keys()), expected_checks)
        for name, result in doc["checks"].items():
            self.assertTrue(result["passed"], f"check {name} failed: {result}")

        self.assertTrue(
            doc["checks"]["third_party_license_inventory"][
                "public_release_human_review_still_required"
            ]
        )
        self.assertTrue(
            doc["checks"]["secret_leak_audit"][
                "gitleaks_full_history_scan_still_required"
            ]
        )
        self.assertTrue(
            doc["checks"]["source_offer_audit"][
                "public_release_human_review_still_required"
            ]
        )
        self.assertIn('"public_release_human_review_still_required": true', redist_txt)

    def test_gpl_lgpl_corresponding_source_and_vendor_crate_count_parity(self) -> None:
        checklist_txt = CHECKLIST_DOC.read_text(encoding="utf-8")
        redist_txt = REDIST_DOC.read_text(encoding="utf-8")

        # Every bundled core component in license_inventory.BUNDLED_COMPONENT_SPECS
        # must appear in THIRD_PARTY_REDISTRIBUTION.md with its SPDX licence and
        # corresponding-source / written-offer or dynamic-linking obligations.
        for spec in lic_inv.BUNDLED_COMPONENT_SPECS:
            self.assertIn(spec["spdx"], redist_txt)
        for phrase in (
            "GPL-2.0-only",
            "LGPL-2.1-or-later",
            "MPL-2.0",
            "written offer",
            "corresponding source",
            "dynamically linked",
        ):
            self.assertIn(phrase.lower(), redist_txt.lower())

        # Live offline license inventory must match documented crate counts in both docs.
        inv = lic_inv.run_license_inventory(REPO_ROOT)
        self.assertEqual(inv["schema"], "wcos-phase6-license-inventory-v1")
        self.assertTrue(inv["passed"], f"license inventory failed: {inv}")
        vc = inv["checks"]["vendored_crates"]
        bn = inv["checks"]["bundled_notices"]
        self.assertTrue(vc["passed"])
        self.assertTrue(bn["passed"])
        self.assertEqual(vc["findings"], [])
        self.assertEqual(bn["findings"], [])
        self.assertTrue(bn["mpl_license_parity"])
        self.assertTrue(bn["public_release_human_review_still_required"])

        total_crates = vc["total_vendored_crates"]
        tree_counts = {name: info["crate_count"] for name, info in vc["trees"].items()}
        sec_crates = tree_counts["security-rust-verifier"]
        shell_crates = tree_counts["shell-native"]
        self.assertEqual(sec_crates + shell_crates, total_crates)

        self.assertIn(f"**{total_crates}**", checklist_txt)
        self.assertIn(f"`{sec_crates}` in `security/rust-verifier/vendor/`", checklist_txt)
        self.assertIn(f"`{shell_crates}` in `shell/native/vendor/`", checklist_txt)

        self.assertIn(f"**{sec_crates}** crates", redist_txt)
        self.assertIn(f"**{shell_crates}** crates", redist_txt)
        self.assertIn(f"**{total_crates}**", redist_txt)

        # Parse the SPDX distribution table in THIRD_PARTY_REDISTRIBUTION.md and
        # confirm it sums to total_crates and matches live license_counts.
        table_counts: dict[str, int] = {}
        for line in redist_txt.splitlines():
            m = re.match(r"^\|\s*`([^`]+)`[^|]*\|\s*(\d+)\s*\|$", line.strip())
            if m:
                table_counts[m.group(1)] = int(m.group(2))
        self.assertEqual(sum(table_counts.values()), total_crates)
        self.assertEqual(table_counts, vc["license_histogram"])

        # Fail-closed SPDX validator rejects copyleft/proprietary/empty/unpaired LGPL.
        for bad_expr in (
            "",
            "GPL-2.0-only",
            "GPL-3.0-or-later",
            "AGPL-3.0-only",
            "SSPL-1.0",
            "LGPL-2.1-or-later",
            "MIT WITH Unknown-exception",
            "Proprietary-1.0",
        ):
            ok, _reason = lic_inv.validate_spdx_expression(bad_expr)
            self.assertFalse(ok, f"expected fail-closed rejection for {bad_expr!r}")

        # Permissive OR-alternative paired with LGPL is explicitly permitted.
        ok, _ = lic_inv.validate_spdx_expression("MIT OR Apache-2.0 OR LGPL-2.1-or-later")
        self.assertTrue(ok)

    def test_gitleaks_vendor_allowlist_alignment(self) -> None:
        self.assertTrue(GITLEAKS_TOML.is_file())
        self.assertFalse(GITLEAKS_TOML.is_symlink())
        cfg = tomllib.loads(GITLEAKS_TOML.read_text(encoding="utf-8"))

        # Default gitleaks ruleset must remain enabled.
        self.assertTrue(cfg.get("extend", {}).get("useDefault") is True)

        allowlists = cfg.get("allowlists", [])
        self.assertGreaterEqual(len(allowlists), 3)

        # Collect relative paths of all files under security/ so we can verify
        # every allowlist path regex matches real in-tree files (no stale drift).
        sec_files = sorted(
            str(p.relative_to(REPO_ROOT)).replace(os.sep, "/")
            for root in (
                REPO_ROOT / "security",
                REPO_ROOT / "shell" / "native" / "vendor",
                REPO_ROOT / "compat",
            )
            if root.is_dir()
            for p in root.rglob("*")
            if p.is_file()
        )

        saw_checksum_allowlist = False
        saw_ed25519_allowlist = False
        for entry in allowlists:
            desc = entry.get("description", "").strip()
            paths = entry.get("paths", [])
            self.assertTrue(desc, f"allowlist missing description: {entry}")
            self.assertTrue(paths, f"allowlist missing paths: {entry}")

            for pat in paths:
                # Reject blanket wildcards.
                self.assertNotIn(pat.strip(), (".*", "^.*$", ".+", "^.+$", "*"))
                rx = re.compile(pat)
                matched = [f for f in sec_files if rx.search(f)]
                self.assertTrue(
                    matched,
                    f".gitleaks.toml allowlist regex matched 0 files (stale?): {pat}",
                )

            joined = " ".join(paths)
            if ".cargo-checksum" in joined:
                saw_checksum_allowlist = True
                self.assertEqual(entry.get("targetRules"), ["generic-api-key"])
            if "ed25519" in joined:
                saw_ed25519_allowlist = True
                self.assertEqual(entry.get("targetRules"), ["private-key"])

        self.assertTrue(saw_checksum_allowlist, "missing vendor .cargo-checksum.json allowlist")
        self.assertTrue(saw_ed25519_allowlist, "missing vendor ed25519 rustdoc allowlist")

    def test_privacy_secret_license_and_release_audit_fail_closed_contracts(self) -> None:
        # 1. privacy_lint.py loads patterns.txt cleanly with valid regexes across
        #    expected privacy categories, and release_security_audit privacy parity
        #    catches both synthetic pattern hits and unredacted local user paths.
        pl = _load_module("wcos_test_privacy_lint", PRIVACY_LINT)
        patterns = pl.load_patterns(PRIVACY_PATTERNS)
        self.assertGreater(len(patterns), 0)
        labels = {lbl for lbl, _pat in patterns}
        self.assertTrue(
            {"owner-name", "personal-windows-path", "scratch-path", "hardware-model"}.issubset(
                labels
            )
        )
        for lbl, pat_str in patterns:
            re.compile(pat_str, re.IGNORECASE)  # must compile cleanly
            self.assertTrue(lbl.strip())

        synthetic_pat = [("synthetic-privacy-hit", re.compile(r"SYNTHETIC_PRIVACY_MARKER"))]
        parity_hits = rel_audit._scan_text_privacy_parity(
            "synthetic-doc.md",
            "path=/home/" + "alice_private_test" + "/notes.txt SYNTHETIC_PRIVACY_MARKER",
            synthetic_pat,
        )
        self.assertGreaterEqual(len(parity_hits), 2, f"expected >=2 parity hits: {parity_hits}")

        # 2. secret_leak_audit.py catches synthetic tokens without echoing secret values.
        fake_aws = "AKIA" + "0123456789ABCDEF"
        fake_gh = "ghp_" + ("a1B2c3D4e5" * 4)
        fake_url = "https://" + "deployuser" + ":" + "s3cr3tPass99" + "@mirror.example.invalid/defs"
        fake_pw = 'password = "' + "Sup3rS3cretVal!" + '"'
        sample = "\n".join([fake_aws, fake_gh, fake_url, fake_pw])
        findings = sec_leak.scan_text_for_secrets("synthetic.txt", sample)
        rules_hit = {f.split(":")[-1] for f in findings}
        self.assertTrue(
            {
                "aws-access-key-id",
                "github-token",
                "credentialed-url",
                "hardcoded-credential-assignment",
            }.issubset(rules_hit),
            f"unexpected secret_leak_audit rules hit: {rules_hit}",
        )
        joined_findings = "\n".join(findings)
        for raw_secret in (fake_aws, fake_gh, "s3cr3tPass99", "Sup3rS3cretVal!"):
            self.assertNotIn(raw_secret, joined_findings)

        # 3. All three security audit modules refuse /dev, /proc, /sys, and symlinks.
        with tempfile.TemporaryDirectory(prefix="wcos-p6-parity-") as tmp:
            tmp_path = Path(tmp)
            target = tmp_path / "real.json"
            target.write_text("{}", encoding="utf-8")
            link = tmp_path / "link.json"
            link.symlink_to(target)

            for bad in (Path("/dev/null"), Path("/proc/self/environ"), Path("/sys/kernel"), link):
                with self.assertRaises(ValueError):
                    sec_leak._check_safe_path(bad, "test")
                with self.assertRaises(ValueError):
                    lic_inv._check_safe_path(bad, "test")
                with self.assertRaises(rel_audit.ReleaseAuditError):
                    rel_audit._check_safe_path(bad, "test")

            # 4. CLI exit code contract: 0 + atomic 0600 JSON on valid --out,
            #    exit code 2 on symlink --out target.
            out_json = tmp_path / "audit.json"
            proc_ok = subprocess.run(
                [
                    sys.executable,
                    str(PROTO_DIR / "release_security_audit.py"),
                    "--repo-root",
                    str(REPO_ROOT),
                    "--out",
                    str(out_json),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            self.assertTrue(out_json.is_file())
            self.assertEqual(stat.S_IMODE(out_json.stat().st_mode), 0o600)
            loaded = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(loaded["passed"])

            proc_bad = subprocess.run(
                [
                    sys.executable,
                    str(PROTO_DIR / "release_security_audit.py"),
                    "--repo-root",
                    str(REPO_ROOT),
                    "--out",
                    str(link),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_bad.returncode, 2)

    def test_zero_network_imports_ast(self) -> None:
        targets = (
            Path(__file__).resolve(),
            PROTO_DIR / "release_security_audit.py",
            PROTO_DIR / "license_inventory.py",
            PROTO_DIR / "secret_leak_audit.py",
            PRIVACY_LINT,
        )
        for py_path in targets:
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            found: list[str] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.split(".", 1)[0] in FORBIDDEN_NET_MODULES:
                            found.append(alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module.split(".", 1)[0] in FORBIDDEN_NET_MODULES:
                        found.append(node.module)
            self.assertEqual(found, [], f"forbidden network imports in {py_path}: {found}")


if __name__ == "__main__":
    unittest.main()
