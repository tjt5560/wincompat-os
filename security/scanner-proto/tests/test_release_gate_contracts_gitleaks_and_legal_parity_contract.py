#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract test: docs/contracts/{security-broker.md,verifier-cli.md},
docs/security/PHASE6_RELEASE_SECURITY_CHECKLIST.md, .gitleaks.toml, and
legal/README.md release-gate and contract parity (fail-closed/offline defaults,
checklist references, .gitleaks.toml rule hygiene, SPDX parity).
"""

from __future__ import annotations

import re
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HOST_HOME_RE = re.compile(r"/home/(?!wcos-user\b|<user>\b)[A-Za-z0-9._-]+")


def _assert_no_broken_md_links(tc: unittest.TestCase, rel_path: str) -> str:
    path = REPO_ROOT / rel_path
    tc.assertTrue(path.is_file(), f"missing doc: {rel_path}")
    text = path.read_text(encoding="utf-8")
    tc.assertTrue(text.strip(), f"empty doc: {rel_path}")
    tc.assertIsNone(HOST_HOME_RE.search(text), f"unexpected host /home path in {rel_path}")
    for target in MD_LINK_RE.findall(text):
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        resolved = (path.parent / target).resolve()
        tc.assertTrue(resolved.exists(), f"broken relative link in {rel_path}: {target}")
    return text


class TestReleaseGateContractsGitleaksAndLegalParityContract(unittest.TestCase):
    def test_gitleaks_toml_spdx_schema_and_scoped_allowlists(self) -> None:
        gl_path = REPO_ROOT / ".gitleaks.toml"
        self.assertTrue(gl_path.is_file())
        raw = gl_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", raw[:256])

        data = tomllib.loads(raw)
        self.assertIs(data.get("extend", {}).get("useDefault"), True)

        allowlists = data.get("allowlists", [])
        self.assertTrue(allowlists, ".gitleaks.toml must define explicit allowlists")

        for idx, entry in enumerate(allowlists):
            desc = entry.get("description", "")
            self.assertTrue(isinstance(desc, str) and desc.strip(), f"allowlist[{idx}] missing description")
            paths = entry.get("paths", [])
            self.assertTrue(isinstance(paths, list) and paths, f"allowlist[{idx}] must scope explicit paths")
            for pat in paths:
                self.assertNotIn(pat.strip(), {".*", "^.*$", ".+"}, f"overly broad allowlist regex: {pat}")
                re.compile(pat)
            commits = entry.get("commits", [])
            if commits:
                self.assertEqual(
                    entry.get("condition"),
                    "AND",
                    f"historical commit allowlist[{idx}] must require condition='AND'",
                )
                self.assertTrue(entry.get("targetRules"), f"historical allowlist[{idx}] must scope targetRules")
                for sha in commits:
                    self.assertRegex(sha, HEX40_RE, f"invalid commit SHA in allowlist[{idx}]: {sha}")

        # Verify key non-historical allowlist targets exist in the tree.
        for must_exist in (
            "security/scanner-proto/tests/test_definitions.py",
            "security/rust-verifier/vendor/ed25519-2.2.3/src/pkcs8.rs",
            "security/rust-verifier/vendor/ed25519-dalek-2.2.0/src/lib.rs",
        ):
            self.assertTrue((REPO_ROOT / must_exist).is_file(), f"stale .gitleaks.toml target: {must_exist}")

    def test_security_broker_and_verifier_cli_contracts_fail_closed_parity(self) -> None:
        broker_doc = _assert_no_broken_md_links(self, "docs/contracts/security-broker.md")
        verifier_doc = _assert_no_broken_md_links(self, "docs/contracts/verifier-cli.md")

        self.assertIn("org.wcos.Security1", broker_doc)
        self.assertIn("`verdict` = `clean`", broker_doc)
        self.assertIn("testing/contracts/test_security_broker_contract.py", broker_doc)
        self.assertTrue((REPO_ROOT / "testing/contracts/test_security_broker_contract.py").is_file())
        self.assertIn(
            "org.wcos.Security1",
            (REPO_ROOT / "security/scanner-proto/wcos_dbus.py").read_text(encoding="utf-8"),
        )

        self.assertIn("wcos-verify", verifier_doc)
        self.assertIn("Any non-zero exit is a failure for the caller", verifier_doc)
        self.assertIn("testing/contracts/test_verifier_cli_contract.py", verifier_doc)
        self.assertTrue((REPO_ROOT / "testing/contracts/test_verifier_cli_contract.py").is_file())
        self.assertIn(
            "wcos-verify",
            (REPO_ROOT / "security/rust-verifier/src/main.rs").read_text(encoding="utf-8"),
        )

    def test_phase6_release_security_checklist_references_and_defaults_parity(self) -> None:
        checklist = _assert_no_broken_md_links(self, "docs/security/PHASE6_RELEASE_SECURITY_CHECKLIST.md")

        referenced_paths = (
            "LICENSES/MPL-2.0.txt",
            "LICENSE",
            "CONTRIBUTING.md",
            "security/scanner-proto/release_security_audit.py",
            "security/scanner-proto/license_inventory.py",
            "security/scanner-proto/release_security_preflight.py",
            "security/scanner-proto/secret_leak_audit.py",
            "security/scanner-proto/phase5_security_verify.py",
            "security/scanner-proto/wcos_update_check.py",
            "compat/apps/compat_report.py",
            "shell/native/src/compat_report.rs",
            "docs/security/LIVE_ISO_VERIFICATION.md",
            "docs/security/THIRD_PARTY_REDISTRIBUTION.md",
            "docs/shell/THEME_AUTHORING.md",
        )
        for rel in referenced_paths:
            self.assertTrue((REPO_ROOT / rel).is_file(), f"checklist referenced file missing: {rel}")

        self.assertEqual(
            (REPO_ROOT / "LICENSES/MPL-2.0.txt").read_bytes(),
            (REPO_ROOT / "LICENSE").read_bytes(),
            "LICENSES/MPL-2.0.txt must match root LICENSE byte-for-byte",
        )

        rv_vendor = sum(1 for p in (REPO_ROOT / "security/rust-verifier/vendor").iterdir() if p.is_dir())
        sh_vendor = sum(1 for p in (REPO_ROOT / "shell/native/vendor").iterdir() if p.is_dir())
        self.assertEqual(rv_vendor, 31)
        self.assertEqual(sh_vendor, 94)
        self.assertIn("**125**", checklist)

        upd_src = (REPO_ROOT / "security/scanner-proto/wcos_update_check.py").read_text(encoding="utf-8")
        self.assertIn('OFFICIAL_SOURCE = ""', upd_src, "OFFICIAL_SOURCE must remain empty offline default")

    def test_legal_readme_links_and_json_rs_byte_parity(self) -> None:
        legal_doc = _assert_no_broken_md_links(self, "legal/README.md")
        for must_ref in (
            "docs/CLEAN_ROOM_AND_IP_GUIDELINES.md",
            "docs/LEGAL_CLEANROOM.md",
            ".github/pull_request_template.md",
            "docs/OPEN_SOURCE.md",
            "CONTRIBUTING.md",
        ):
            self.assertIn(must_ref, legal_doc)
            self.assertTrue((REPO_ROOT / must_ref).is_file())

        self.assertEqual(
            (REPO_ROOT / "security/rust-verifier/src/json.rs").read_bytes(),
            (REPO_ROOT / "shell/native/src/json.rs").read_bytes(),
            "security and shell json.rs must remain byte-identical",
        )


if __name__ == "__main__":
    unittest.main()
