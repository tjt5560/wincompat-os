#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Every licence exception in testing/rust/deny.toml must be pinned to one crate version and
have a matching approval row in docs/LICENSE_ALLOWLIST.md section 3."""
import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def problems(deny_text, allowlist_text):
    section = re.search(r"^## 3\b.*?(?=^## |\Z)", allowlist_text, re.M | re.S)
    rows = set()
    for line in (section.group(0) if section else "").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if line.startswith("|") and len(cells) >= 3 and "Coordinator" in cells[2]:
            rows.add((cells[0], cells[1]))
    found = []
    for exc in tomllib.loads(deny_text)["licenses"].get("exceptions", []):
        spec = exc.get("crate", exc.get("name", ""))
        pinned = re.fullmatch(r"([A-Za-z0-9_-]+)@(\d+\.\d+\.\d+)", spec)
        if not pinned:
            found.append(f"{spec!r} is not pinned to one exact version")
            continue
        for licence in exc["allow"]:
            if (f"{pinned[1]} {pinned[2]}", licence) not in rows:
                found.append(f"{spec} ({licence}) has no approval row in section 3")
    return found


class DenyExceptions(unittest.TestCase):
    DOC = "## 3. Approvals\n| foo 1.2.3 | X-1 | Coordinator, 2026-12-22 | note |\n"

    @staticmethod
    def deny(crate, licence="X-1"):
        return f'[licenses]\nexceptions = [{{ allow = ["{licence}"], crate = "{crate}" }}]\n'

    def test_repo_exceptions_are_approved(self):
        self.assertEqual([], problems((ROOT / "testing/rust/deny.toml").read_text(),
                                      (ROOT / "docs/LICENSE_ALLOWLIST.md").read_text()))

    def test_approved_exception_passes(self):
        self.assertEqual([], problems(self.deny("foo@1.2.3"), self.DOC))

    def test_unpinned_other_version_and_other_licence_fail(self):
        for text in (self.deny("foo"), self.deny("foo@1.2.4"), self.deny("foo@1.2.3", "Y-1")):
            self.assertEqual(1, len(problems(text, self.DOC)), text)


if __name__ == "__main__":
    unittest.main()
