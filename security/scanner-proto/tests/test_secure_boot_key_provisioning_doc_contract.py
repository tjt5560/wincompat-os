#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract: the offline Secure Boot / release-key provisioning runbook stays complete and honest.

Checks that docs/security/SECURE_BOOT_KEY_PROVISIONING.md covers offline generation, storage,
enrollment, revocation and the never-commit list; that the commands and flags it names match the
real verifier CLI and key-id derivation; and that it carries no key material or personal paths.
"""
from __future__ import annotations

import base64
import hashlib
import os
import re
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
TESTS = os.path.dirname(os.path.abspath(__file__))
PROTO = os.path.dirname(TESTS)
REPO = os.path.dirname(os.path.dirname(PROTO))
DOC = os.path.join(REPO, "docs", "security", "SECURE_BOOT_KEY_PROVISIONING.md")
CHECKLIST = os.path.join(REPO, "docs", "security", "PHASE6_RELEASE_SECURITY_CHECKLIST.md")
VERIFY = os.path.join(PROTO, "phase5_security_verify.py")
DEFS = os.path.join(PROTO, "definitions.py")
GITIGNORE = os.path.join(REPO, ".gitignore")


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class TestSecureBootKeyProvisioningDoc(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = _read(DOC)

    def test_header_and_status(self) -> None:
        self.assertTrue(self.doc.startswith("<!-- SPDX-License-Identifier: MPL-2.0 -->\n"))
        self.assertIn("No production keys exist yet", self.doc)
        self.assertIn("PHASE6_RELEASE_SECURITY_CHECKLIST.md", self.doc)
        self.assertIn("Production Secure Boot & Release Signing Keys", _read(CHECKLIST))
        self.assertIn("tjt5560", self.doc)

    def test_required_sections(self) -> None:
        for heading in ("## 1. Keys this runbook creates", "## 2. Before you start",
                        "## 3. Generate the keys (offline)", "## 4. Store the keys",
                        "## 5. Enroll the keys", "### 5.1 Default path: shim + MOK",
                        "### 5.2 Optional owned-firmware path (PK, KEK, db)",
                        "### 5.3 Release signing and verification", "## 6. Revocation plan",
                        "## 7. What never gets committed", "## 8. Ceremony record"):
            self.assertIn(heading, self.doc)

    def test_offline_and_separation_rules(self) -> None:
        flat = " ".join(self.doc.split()).lower()
        for phrase in ("umask 077", "offline machine", "two encrypted usb drives",
                       "**separate keys**", "developer test keys are never promoted",
                       "release ci only ever verifies; it never signs",
                       "never by copying private keys to a networked machine",
                       "per-build ephemeral key", "goes through kernel"):
            self.assertTrue(phrase in flat, f"missing phrase: {phrase!r}")

    def test_enrollment_tools_named(self) -> None:
        for tool in ("sbsign --key", "sbverify --cert", "mokutil --import", "mokutil --list-enrolled",
                     "cert-to-efi-sig-list", "sign-efi-sig-list", "openssl genpkey -algorithm ed25519"):
            self.assertIn(tool, self.doc)
        order = [self.doc.index(s) for s in ("enroll `db.auth`", "then `KEK.auth`", "then `PK.auth` last")]
        self.assertEqual(order, sorted(order))

    def test_revocation_plan_covers_each_key(self) -> None:
        section = self.doc.split("## 6. Revocation plan", 1)[1].split("## 7.", 1)[0]
        for phrase in ("<key_id>.revoked", "mokutil --delete", "SBAT generation", "`dbx` update",
                       "KEK or PK exposed", "Planned expiry"):
            self.assertIn(phrase, section)
        self.assertIn("<key_id>.revoked", _read(os.path.join(REPO, "docs", "security", "DEFINITIONS_UPDATE.md"))
                      .replace("`<key_id>.revoked`", "<key_id>.revoked"))

    def test_never_commit_list_matches_gitignore(self) -> None:
        section = self.doc.split("## 7. What never gets committed", 1)[1].split("## 8.", 1)[0]
        ignore = _read(GITIGNORE).splitlines()
        for pattern in ("*.key", "*.pem", "*.pfx", "*.p12"):
            self.assertIn(f"`{pattern}`", section)
            self.assertIn(pattern, ignore)
        for phrase in ("Passphrases", "one-time passwords", "PK.auth", "owner GUID"):
            self.assertIn(phrase, section)

    def test_verifier_cli_flags_exist(self) -> None:
        src = _read(VERIFY)
        for sub in ("sign-iso", "verify-iso"):
            self.assertIn(f'"{sub}"', src)
            self.assertIn(f"phase5_security_verify.py {sub}", self.doc)
        for flag in ("--iso", "--sig", "--keys", "--privkey-pem", "--out-sig",
                     "--require-signature", "--require-authenticode"):
            self.assertIn(f'"{flag}"', src)
            self.assertIn(flag, self.doc)
        for field in ('"signature_verified"', '"all_efi_authenticode_present"'):
            self.assertIn(field, src)
            self.assertIn(field + ": true", self.doc)

    def test_key_id_derivation_matches_code(self) -> None:
        self.assertIn("first 16 hex characters of SHA-256 over the 32 raw public-key bytes", self.doc)
        self.assertIn("hashlib.sha256(pub_raw).hexdigest()[:16]", _read(VERIFY))
        self.assertIn("hashlib.sha256(pub).digest()[:8].hex()", _read(DEFS))
        self.assertIn("printf 'ed25519 %s\\n'", self.doc)
        self.assertIn("sha256sum \"/tmp/$name.raw\" | cut -c1-16", self.doc)
        raw = bytes(range(32))
        self.assertEqual(hashlib.sha256(raw).hexdigest()[:16], hashlib.sha256(raw).digest()[:8].hex())
        self.assertEqual(len(base64.b64encode(raw)), 44)

    def test_no_key_material_or_personal_data(self) -> None:
        banned = ["-----" + "BEGIN", "PRIVATE " + "KEY-----", "/home/", "/Users/", "C:\\Users",
                  "/root/", "/workspace/"]
        for b in banned:
            self.assertNotIn(b, self.doc)
        self.assertIsNone(re.search(r"\bed25519 [A-Za-z0-9+/]{43}=", self.doc))
        self.assertIsNone(re.search(r"\b[0-9a-f]{64}\b", self.doc))

    def test_doc_is_tracked_or_staged(self) -> None:
        # The runbook must be part of the tree, not a stray local file.
        res = subprocess.run(["git", "-C", REPO, "ls-files", "--error-unmatch", "--",
                              "docs/security/SECURE_BOOT_KEY_PROVISIONING.md"],
                             capture_output=True, text=True, timeout=60, check=False)
        if res.returncode != 0 and "not a git repository" in res.stderr:
            self.skipTest("not a git checkout")
        self.assertEqual(res.returncode, 0, res.stderr)


if __name__ == "__main__":
    unittest.main()
