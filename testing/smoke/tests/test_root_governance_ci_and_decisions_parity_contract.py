#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract test for root governance/CI files, ADR-0006, docs/decisions/, and docs/reviews/README.md."""

import re
import stat
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

ROOT_AND_GOV_FILES = (
    "README.md",
    "CONTRIBUTING.md",
    "Makefile",
    ".gitleaks.toml",
    ".gitignore",
    "LICENSE",
    "LICENSES/MPL-2.0.txt",
    ".github/workflows/ci.yml",
    "docs/adr/0006-owner-decisions-2026-12-14.md",
    "docs/reviews/README.md",
)

LICENSE_TEXT_FILES = {"LICENSE", "LICENSES/MPL-2.0.txt"}

FORBIDDEN_HOST_PATTERNS = (
    re.compile(r"/home/" + "box", re.IGNORECASE),
    re.compile(r"/workspace/" + "wincompat-os", re.IGNORECASE),
    re.compile(r"C:\\" + "Users" + r"\\", re.IGNORECASE),
    re.compile(r"C:/" + "Users/", re.IGNORECASE),
)

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def _all_target_files() -> list[str]:
    decisions_dir = REPO_ROOT / "docs/decisions"
    decisions = sorted(
        str(p.relative_to(REPO_ROOT))
        for p in decisions_dir.iterdir()
        if p.is_file()
    )
    return list(ROOT_AND_GOV_FILES) + decisions


class TestRootGovernanceCiAndDecisionsParityContract(unittest.TestCase):
    def test_license_and_mpl_copy_are_byte_identical(self) -> None:
        lic = (REPO_ROOT / "LICENSE").read_bytes()
        mpl = (REPO_ROOT / "LICENSES/MPL-2.0.txt").read_bytes()
        self.assertGreater(len(lic), 10000)
        self.assertEqual(lic, mpl, "LICENSE and LICENSES/MPL-2.0.txt must be byte-identical")
        self.assertIn(b"Mozilla Public License Version 2.0", lic)

    def test_spdx_modes_links_and_zero_host_path_hygiene(self) -> None:
        targets = _all_target_files()
        self.assertGreaterEqual(len(targets), 49)
        for rel in targets:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"Missing target file: {rel}")
            mode = stat.S_IMODE(path.stat().st_mode)
            self.assertEqual(mode, 0o644, f"{rel} mode must be 0644, got {oct(mode)}")
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertTrue(lines, f"{rel} is empty")
            if rel not in LICENSE_TEXT_FILES:
                self.assertTrue(
                    any("SPDX-License-Identifier:" in l for l in lines[:10]),
                    f"{rel} missing SPDX header",
                )
            for pat in FORBIDDEN_HOST_PATTERNS:
                self.assertIsNone(
                    pat.search(text),
                    f"{rel} matched forbidden host/PII pattern {pat.pattern}",
                )
            if rel.endswith(".md"):
                for match in MD_LINK_RE.finditer(text):
                    link = match.group(1).strip()
                    if not link or link.startswith(("http://", "https://", "mailto:", "#")):
                        continue
                    target = link.split("#", 1)[0]
                    if target:
                        self.assertTrue(
                            (path.parent / target).exists(),
                            f"{rel} has broken relative link: {link}",
                        )

    def test_gitleaks_toml_and_ci_workflow_invariants(self) -> None:
        gitleaks_data = tomllib.loads((REPO_ROOT / ".gitleaks.toml").read_text(encoding="utf-8"))
        self.assertIn("extend", gitleaks_data)
        ci_text = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("testing/ci/container/run-job.sh", ci_text)
        self.assertIn("check_phase7_exits.py --dry-run --strict-spdx", ci_text)


if __name__ == "__main__":
    unittest.main()
