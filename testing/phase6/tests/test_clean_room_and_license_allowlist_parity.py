# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only parity guard keeping docs/CLEAN_ROOM_AND_IP_GUIDELINES.md,
docs/LICENSE_ALLOWLIST.md, docs/OPEN_SOURCE.md, CONTRIBUTING.md,
LICENSES/MPL-2.0.txt, LICENSE, and check_phase6_exits.py --strict-spdx aligned.
"""

from __future__ import annotations

import ast
import hashlib
import re
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
CLEAN_ROOM_MD = REPO_ROOT / "docs" / "CLEAN_ROOM_AND_IP_GUIDELINES.md"
ALLOWLIST_MD = REPO_ROOT / "docs" / "LICENSE_ALLOWLIST.md"
OPEN_SOURCE_MD = REPO_ROOT / "docs" / "OPEN_SOURCE.md"
CONTRIBUTING_MD = REPO_ROOT / "CONTRIBUTING.md"
LICENSE_ROOT = REPO_ROOT / "LICENSE"
MPL2_FILE = REPO_ROOT / "LICENSES" / "MPL-2.0.txt"

EXPECTED_MPL2_SHA256 = (
    "66a3107d5ad6a058aab753eaac2047ccb2ed0e39465dd0fe5844da3e300d5172"
)

sys.path.insert(0, str(REPO_ROOT / "testing" / "phase6"))
import check_phase6_exits as p6  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "socket",
        "ftplib",
        "smtplib",
        "ssl",
        "xmlrpc",
    }
)

PERSONAL_PATH_RE = re.compile(
    r"(?i)(?:C:\\Users\\|/Users/|/home/box\b)"
)
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]+)?\)")


class CleanRoomAndLicenseAllowlistParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.clean_room_text = CLEAN_ROOM_MD.read_text(encoding="utf-8")
        cls.allowlist_text = ALLOWLIST_MD.read_text(encoding="utf-8")
        cls.open_source_text = OPEN_SOURCE_MD.read_text(encoding="utf-8")
        cls.contributing_text = CONTRIBUTING_MD.read_text(encoding="utf-8")

    def test_license_and_mpl2_text_match_byte_for_byte(self) -> None:
        self.assertTrue(LICENSE_ROOT.is_file(), "Missing root LICENSE file")
        self.assertTrue(MPL2_FILE.is_file(), "Missing LICENSES/MPL-2.0.txt")
        root_sha = hashlib.sha256(LICENSE_ROOT.read_bytes()).hexdigest()
        mpl_sha = hashlib.sha256(MPL2_FILE.read_bytes()).hexdigest()
        self.assertEqual(root_sha, mpl_sha, "LICENSE must match LICENSES/MPL-2.0.txt")
        self.assertEqual(root_sha, EXPECTED_MPL2_SHA256)

    def test_clean_room_allowlist_open_source_and_contributing_sync(self) -> None:
        self.assertIn("## 2. Allowed and forbidden sources", self.clean_room_text)
        self.assertIn("## 5. UI and asset rules", self.clean_room_text)
        self.assertIn("## 10. Licensing recommendations", self.clean_room_text)

        self.assertIn("## 1. Policy", self.allowlist_text)
        self.assertIn("## 2. Vendored crates", self.allowlist_text)
        self.assertIn("## 6. Enforcement with cargo-deny", self.allowlist_text)
        self.assertIn("MPL-2.0", self.allowlist_text)

        self.assertIn("## 2. Proposed licenses per component", self.open_source_text)
        self.assertIn("## 3. Contributor terms", self.open_source_text)
        self.assertIn("MPL-2.0", self.open_source_text)

        self.assertIn("## 2. Licence and sign-off (DCO)", self.contributing_text)
        self.assertIn("Signed-off-by", self.contributing_text)
        self.assertIn("Mozilla Public License 2.0", self.contributing_text)
        self.assertIn("CLEAN_ROOM_AND_IP_GUIDELINES.md", self.contributing_text)

        for doc in (CLEAN_ROOM_MD, ALLOWLIST_MD, OPEN_SOURCE_MD, CONTRIBUTING_MD):
            txt = doc.read_text(encoding="utf-8")
            self.assertIsNone(
                PERSONAL_PATH_RE.search(txt),
                f"Personal path leak found in {doc.relative_to(REPO_ROOT)}",
            )

    def test_zero_broken_relative_links_across_ip_and_license_docs(self) -> None:
        for doc in (CLEAN_ROOM_MD, ALLOWLIST_MD, OPEN_SOURCE_MD, CONTRIBUTING_MD):
            txt = doc.read_text(encoding="utf-8")
            for target in MD_LINK_RE.findall(txt):
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (doc.parent / target).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"Broken relative link in {doc.relative_to(REPO_ROOT)}: {target!r}",
                )

    def test_strict_spdx_exit3_passes_and_exit4_stays_fail_closed(self) -> None:
        rep = p6.evaluate_phase6(REPO_ROOT, dry_run=False, strict_spdx=True)
        by_exit = {e["exit"]: e for e in rep["exits"]}
        exit3 = by_exit[3]
        self.assertTrue(exit3["passed"], msg=exit3)
        audit = exit3.get("spdx_audit", {})
        self.assertEqual(audit.get("missing_count"), 0, msg=audit)
        self.assertGreaterEqual(audit.get("total_source_files", 0), 545, msg=audit)
        self.assertIn("missing=0", exit3.get("detail", ""), msg=exit3)
        self.assertFalse(
            by_exit[4]["passed"],
            "Exit 4 must stay fail-closed without --feedback-evidence",
        )

    def test_zero_network_imports_ast(self) -> None:
        tree = ast.parse(
            Path(__file__).read_text(encoding="utf-8"), filename=str(Path(__file__))
        )
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".")[0])
        self.assertEqual(sorted(roots & FORBIDDEN_NET_MODULES), [])


if __name__ == "__main__":
    unittest.main()
