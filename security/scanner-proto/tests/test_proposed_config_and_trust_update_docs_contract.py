#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for security-suite.proposed.config and trust/update docs.

Covers:
  - docs/security/security-suite.proposed.config vs kernel/config/wcos.config
  - docs/security/AB_SLOT_TRUST.md
  - docs/security/DEFINITIONS_UPDATE.md
  - docs/security/LIVE_ISO_VERIFICATION.md
  - docs/security/LIVE_USB_TRUST.md
  - docs/security/THIRD_PARTY_REDISTRIBUTION.md
  - docs/security/UPDATE_CHECK.md
"""

from __future__ import annotations

import ast
import re
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent
REPO_ROOT = PROTO_DIR.parents[1]

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import secret_leak_audit as sla  # noqa: E402
import wcos_update_check as wuc  # noqa: E402

DOCS_SEC = REPO_ROOT / "docs" / "security"
PROPOSED_CFG = DOCS_SEC / "security-suite.proposed.config"
WCOS_CFG = REPO_ROOT / "kernel" / "config" / "wcos.config"

DOC_AB_SLOT = DOCS_SEC / "AB_SLOT_TRUST.md"
DOC_DEFS_UPD = DOCS_SEC / "DEFINITIONS_UPDATE.md"
DOC_LIVE_ISO = DOCS_SEC / "LIVE_ISO_VERIFICATION.md"
DOC_LIVE_USB = DOCS_SEC / "LIVE_USB_TRUST.md"
DOC_THIRD_PARTY = DOCS_SEC / "THIRD_PARTY_REDISTRIBUTION.md"
DOC_UPD_CHECK = DOCS_SEC / "UPDATE_CHECK.md"

ALL_TRUST_DOCS = (
    DOC_AB_SLOT,
    DOC_DEFS_UPD,
    DOC_LIVE_ISO,
    DOC_LIVE_USB,
    DOC_THIRD_PARTY,
    DOC_UPD_CHECK,
)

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


def _parse_kconfig(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for ln in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^(CONFIG_[A-Z0-9_]+)=(.+)$", ln.strip())
        if m:
            out[m.group(1)] = m.group(2)
    return out


class ProposedConfigAndTrustUpdateDocsContractTests(unittest.TestCase):
    def test_proposed_config_exact_symbol_parity_with_wcos_config(self) -> None:
        prop = _parse_kconfig(PROPOSED_CFG)
        wcos = _parse_kconfig(WCOS_CFG)

        self.assertGreaterEqual(len(prop), 32)
        mismatches = [
            (k, v, wcos.get(k))
            for k, v in prop.items()
            if wcos.get(k) != v
        ]
        self.assertEqual(mismatches, [], f"proposed.config != wcos.config: {mismatches}")

        for req_k, req_v in (
            ("CONFIG_FANOTIFY_ACCESS_PERMISSIONS", "y"),
            ("CONFIG_BPF_LSM", "y"),
            ("CONFIG_NF_TABLES", "y"),
            ("CONFIG_SECURITY_LANDLOCK", "y"),
        ):
            self.assertEqual(prop.get(req_k), req_v)
            self.assertEqual(wcos.get(req_k), req_v)
        self.assertNotIn("m", prop.values())

    def test_trust_and_redistribution_docs_invariants(self) -> None:
        expected = {
            DOC_AB_SLOT: ("ed25519", "sha-256", "fail-closed", "rollback"),
            DOC_DEFS_UPD: (
                "dm-verity",
                "ed25519",
                "sha-256",
                "offline",
                "fail-closed",
                "rollback",
                "sequence",
                "wcos-verify",
            ),
            DOC_LIVE_ISO: ("ed25519", "sha-256", "offline", "fail-closed"),
            DOC_LIVE_USB: ("ed25519", "sha-256", "fail-closed"),
            DOC_THIRD_PARTY: ("sha-256", "offline", "fail-closed"),
            DOC_UPD_CHECK: ("sha-256", "offline"),
        }
        for doc, tokens in expected.items():
            self.assertTrue(doc.is_file(), f"missing {doc}")
            low = doc.read_text(encoding="utf-8").lower()
            for tok in tokens:
                self.assertIn(tok, low, f"missing {tok!r} in {doc.name}")

        # Empty official source invariant: no hardcoded update server until owner approves
        self.assertEqual(wuc.OFFICIAL_SOURCE, "")

    def test_local_relative_markdown_links_resolve(self) -> None:
        link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
        for doc in ALL_TRUST_DOCS:
            txt = doc.read_text(encoding="utf-8")
            for raw_target in link_re.findall(txt):
                target = raw_target.strip().split("#", 1)[0]
                if not target or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", target):
                    continue
                resolved = (doc.parent / target).resolve()
                self.assertTrue(
                    resolved.is_relative_to(REPO_ROOT),
                    f"link escapes repo in {doc.name}: {raw_target}",
                )
                self.assertTrue(
                    resolved.exists(),
                    f"broken relative link in {doc.name}: {raw_target} -> {resolved}",
                )

    def test_zero_secrets_and_pii_across_config_and_docs(self) -> None:
        for p in (PROPOSED_CFG, *ALL_TRUST_DOCS):
            txt = p.read_text(encoding="utf-8")
            self.assertEqual(sla.scan_text_for_secrets(p.name, txt), [], f"secret hit in {p}")

    def test_spdx_headers_and_zero_network_ast(self) -> None:
        self_path = Path(__file__).resolve()
        src = self_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:120])

        wuc_head = (PROTO_DIR / "wcos_update_check.py").read_text(encoding="utf-8")[:160]
        self.assertIn("SPDX-License-Identifier:", wuc_head)

        tree = ast.parse(src, filename=str(self_path))
        found: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in FORBIDDEN_NET_IMPORTS:
                        found.append(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.split(".")[0] in FORBIDDEN_NET_IMPORTS:
                    found.append(node.module)
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
