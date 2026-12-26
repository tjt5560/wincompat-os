#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract test: docs/security/, security/firewall/guest/README.md, and
legal/README.md offline parity, 100% MPL-2.0 SPDX, cross-references, and
zero host-path/PII hygiene.
"""

from __future__ import annotations

import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")
REQUIRED_CROSS_REFS = (
    "docs/CLEAN_ROOM_AND_IP_GUIDELINES.md",
    "docs/LEGAL_CLEANROOM.md",
    "docs/LICENSE_ALLOWLIST.md",
    "docs/OPEN_SOURCE.md",
    "docs/contracts/security-broker.md",
    "docs/contracts/verifier-cli.md",
    "security/firewall/fw_policy.py",
    "security/firewall/wcos_fw.py",
    "security/firewall/guest/boot.sh",
    "security/firewall/guest/build.sh",
    "security/firewall/guest/fwprobe.c",
    "security/scanner-proto/wcos_scan.py",
)


def _audited_files() -> list[str]:
    out = subprocess.check_output(
        [
            "git",
            "-C",
            str(REPO_ROOT),
            "ls-files",
            "docs/security/",
            "security/firewall/guest/README.md",
            "legal/README.md",
        ],
        text=True,
    )
    return [line for line in out.splitlines() if line]


class TestDocsSecurityFirewallReadmeAndLegalParityContract(unittest.TestCase):
    def test_all_docs_security_firewall_and_legal_spdx_links_and_host_hygiene(self) -> None:
        files = _audited_files()
        self.assertGreaterEqual(len(files), 24)
        host_token = "/home/" + "box"
        for rel in files:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"missing file: {rel}")
            text = path.read_text(encoding="utf-8")
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                text[:512],
                f"missing MPL-2.0 SPDX header in {rel}",
            )
            self.assertNotIn(host_token, text, f"host path leaked in {rel}")
            if rel.endswith(".md"):
                for target in MD_LINK_RE.findall(text):
                    if target.startswith(("http://", "https://", "mailto:")):
                        continue
                    resolved = (path.parent / target).resolve()
                    self.assertTrue(
                        resolved.exists(),
                        f"broken relative markdown link in {rel}: {target}",
                    )

    def test_firewall_and_security_cross_references_and_json_rs_parity(self) -> None:
        for rel in REQUIRED_CROSS_REFS:
            self.assertTrue((REPO_ROOT / rel).is_file(), f"missing cross-referenced path: {rel}")

        fw_doc = (REPO_ROOT / "docs/security/FIREWALL.md").read_text(encoding="utf-8").lower()
        self.assertIn("nftables", fw_doc)
        self.assertIn("inbound", fw_doc)
        self.assertIn("outbound", fw_doc)

        guest_readme = (REPO_ROOT / "security/firewall/guest/README.md").read_text(encoding="utf-8")
        self.assertIn("boot.sh", guest_readme)
        self.assertIn("fwprobe.c", guest_readme)

        legal_readme = (REPO_ROOT / "legal/README.md").read_text(encoding="utf-8")
        self.assertIn("CLEAN_ROOM_AND_IP_GUIDELINES.md", legal_readme)
        self.assertIn("LEGAL_CLEANROOM.md", legal_readme)

        self.assertEqual(
            (REPO_ROOT / "security/rust-verifier/src/json.rs").read_bytes(),
            (REPO_ROOT / "shell/native/src/json.rs").read_bytes(),
            "security and shell json.rs must remain byte-identical",
        )


if __name__ == "__main__":
    unittest.main()
