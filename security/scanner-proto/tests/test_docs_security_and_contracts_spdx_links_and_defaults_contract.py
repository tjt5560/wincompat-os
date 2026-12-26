#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract test: docs/security/ (all 22 tracked files) and docs/contracts/
(README.md, security-broker.md, verifier-cli.md) MPL-2.0 SPDX coverage,
valid relative links, offline privacy/security default consistency, and
zero host-path/PII hygiene.
"""

from __future__ import annotations

import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")


def _tracked_scope() -> list[str]:
    out = subprocess.check_output(
        [
            "git",
            "-C",
            str(REPO_ROOT),
            "ls-files",
            "docs/security/",
            "docs/contracts/",
        ],
        text=True,
    )
    return [line for line in out.splitlines() if line]


class TestDocsSecurityAndContractsSpdxLinksAndDefaultsContract(unittest.TestCase):
    def test_all_25_docs_security_and_contracts_files_spdx_modes_links_and_zero_host_paths(self) -> None:
        files = _tracked_scope()
        self.assertGreaterEqual(len(files), 25)
        host_token = "/home/" + "box"

        for rel in files:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"missing file: {rel}")
            self.assertEqual(path.stat().st_mode & 0o777, 0o644, f"unexpected mode on {rel}")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(host_token, text, f"host path leaked in {rel}")

            top = text.splitlines()[:5]
            if rel.endswith(".md"):
                self.assertTrue(
                    any("<!-- SPDX-License-Identifier: MPL-2.0 -->" in ln for ln in top),
                    f"missing MPL-2.0 HTML SPDX header in {rel}",
                )
                self.assertTrue(
                    any(ln.startswith("# ") for ln in top),
                    f"missing top # heading in {rel}",
                )
                for target in MD_LINK_RE.findall(text):
                    if target.startswith(("http://", "https://", "mailto:")):
                        continue
                    resolved = (path.parent / target).resolve()
                    self.assertTrue(resolved.exists(), f"broken relative link in {rel}: {target}")
            else:
                self.assertIn(
                    "# SPDX-License-Identifier: MPL-2.0",
                    top[0],
                    f"missing line-1 MPL-2.0 SPDX header in {rel}",
                )

    def test_contracts_index_and_boundary_invariants(self) -> None:
        readme = (REPO_ROOT / "docs/contracts/README.md").read_text(encoding="utf-8")
        self.assertIn("security-broker.md", readme)
        self.assertIn("verifier-cli.md", readme)

        broker = (REPO_ROOT / "docs/contracts/security-broker.md").read_text(encoding="utf-8")
        self.assertIn("org.wcos.Security1", broker)
        self.assertIn("wcos_dbus.py", broker)
        self.assertIn("engine_worker.py", broker)
        self.assertTrue((REPO_ROOT / "security/scanner-proto/wcos_dbus.py").is_file())
        self.assertTrue((REPO_ROOT / "security/scanner-proto/engine_worker.py").is_file())

        verifier = (REPO_ROOT / "docs/contracts/verifier-cli.md").read_text(encoding="utf-8")
        self.assertIn("wcos-verify", verifier)

    def test_offline_privacy_and_security_default_consistency(self) -> None:
        fw_doc = (REPO_ROOT / "docs/security/FIREWALL.md").read_text(encoding="utf-8").lower()
        self.assertIn("inbound", fw_doc)
        self.assertIn("deny", fw_doc)

        upd_doc = (REPO_ROOT / "docs/security/UPDATE_CHECK.md").read_text(encoding="utf-8").lower()
        self.assertIn("no personal data", upd_doc)
        self.assertIn("no_server_chosen", upd_doc)

        arch_doc = (REPO_ROOT / "docs/security/SECURITY_SUITE_ARCHITECTURE.md").read_text(encoding="utf-8").lower()
        self.assertIn("offline", arch_doc)
        self.assertIn("telemetry", arch_doc)

        self.assertEqual(
            (REPO_ROOT / "security/rust-verifier/src/json.rs").read_bytes(),
            (REPO_ROOT / "shell/native/src/json.rs").read_bytes(),
            "security and shell json.rs must remain byte-identical",
        )


if __name__ == "__main__":
    unittest.main()
