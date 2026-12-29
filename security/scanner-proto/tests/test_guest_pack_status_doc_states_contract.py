#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Doc contract: GUEST_PACK_STATUS.md explains the five pack-status states and matches the code."""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[3]
DOC = REPO_ROOT / "docs" / "security" / "GUEST_PACK_STATUS.md"
WCOS_DEFS = REPO_ROOT / "security" / "scanner-proto" / "wcos_defs.py"
SC_STATUS = REPO_ROOT / "security" / "scanner-proto" / "security_center_status.py"
STAGER = REPO_ROOT / "kernel" / "systemd-image" / "desktop" / "stage_security_status.py"
SECTION = "## Reading the pack-status result in desktop images"
STATES = ("absent", "valid", "mismatch", "skipped", "invalid")


def _section(text: str, heading: str) -> str:
    start = text.index(heading)
    nxt = text.find("\n## ", start + len(heading))
    return text[start:] if nxt == -1 else text[start:nxt]


def _table_rows(section: str) -> dict[str, list[str]]:
    rows: dict[str, list[str]] = {}
    for line in section.splitlines():
        m = re.match(r"^\| `([a-z]+)` \|(.*)\|$", line)
        if m:
            rows[m.group(1)] = [c.strip() for c in m.group(2).split("|")]
    return rows


class TestGuestPackStatusDocStates(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = DOC.read_text(encoding="utf-8")
        cls.section = _section(cls.doc, SECTION)
        cls.rows = _table_rows(cls.section)
        cls.defs_src = WCOS_DEFS.read_text(encoding="utf-8")
        cls.sc_src = SC_STATUS.read_text(encoding="utf-8")

    def test_header_and_section_present(self) -> None:
        self.assertTrue(self.doc.startswith("<!-- SPDX-License-Identifier: MPL-2.0 -->"))
        self.assertIn("ee65733d", self.doc)
        self.assertIn("wcos.defs.pack_status.v1", self.section)
        self.assertIn("off by default", self.section)

    def test_all_five_states_in_table(self) -> None:
        self.assertEqual(set(self.rows), set(STATES))
        for state in STATES:
            self.assertEqual(len(self.rows[state]), 3, state)

    def test_reason_codes_exist_in_wcos_defs(self) -> None:
        for state in STATES:
            for code in re.findall(r"`([a-z0-9_]+)`", self.rows[state][0]):
                self.assertIn(f'"{code}"', self.defs_src, f"{state}: {code}")
            self.assertRegex(self.defs_src, rf'status="?{state}"?|"status": "{state}"')

    def test_effect_column_matches_security_center_mapping(self) -> None:
        self.assertIn('if pk_status not in ("valid", "absent"):', self.sc_src)
        self.assertIn('attention_reasons.append(f"pack_status_{pk_status}")', self.sc_src)
        for state in ("absent", "valid"):
            self.assertIn("No reason added", self.rows[state][2])
        for state in ("mismatch", "skipped", "invalid"):
            self.assertIn(f"`pack_status_{state}`", self.rows[state][2])
        self.assertIn("`pack_status_unknown`", self.section)
        self.assertIn("never degrades core protection", self.section)

    def test_unknown_reasons_exist_in_security_center(self) -> None:
        for code in ("pack_status_module_unavailable", "definitions_unavailable", "pack_status_error"):
            self.assertIn(code, self.section)
            self.assertIn(f'"{code}"', self.sc_src)

    def test_staging_claim_matches_stager(self) -> None:
        src = STAGER.read_text(encoding="utf-8")
        modules = re.search(r"MODULES = \((.*?)\)", src, re.S)
        self.assertIsNotNone(modules)
        names = set(re.findall(r'"([a-z_]+)"', modules.group(1)))
        self.assertIn("wcos_defs", names)
        self.assertIn("precompiled_rules", names)


if __name__ == "__main__":
    unittest.main()
