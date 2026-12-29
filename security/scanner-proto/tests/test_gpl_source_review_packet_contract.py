#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Doc contract: the Gate #2 GPL/LGPL review packet matches the offline audit and bundle tools."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO = REPO_ROOT / "security" / "scanner-proto"
PACKET = REPO_ROOT / "docs" / "security" / "GPL_SOURCE_REVIEW_PACKET.md"


def _run(args: list[str]) -> None:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    p = subprocess.run([sys.executable, "-B", *args], capture_output=True, text=True,
                       env=env, timeout=120, check=False, cwd=str(REPO_ROOT))
    if p.returncode != 0:
        raise AssertionError(p.stdout + p.stderr)


class TestGplSourceReviewPacket(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = PACKET.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory(prefix="wcos-gpl-packet-") as td:
            audit, checklist, manifest = (Path(td) / n for n in ("audit.json", "checklist.json", "manifest.json"))
            _run([str(PROTO / "source_offer_audit.py"), "--repo-root", str(REPO_ROOT),
                  "--out", str(audit), "--checklist-out", str(checklist)])
            _run([str(PROTO / "source_bundle_manifest.py"), "--repo-root", str(REPO_ROOT), "--out", str(manifest)])
            cls.audit = json.loads(audit.read_text(encoding="utf-8"))
            cls.checklist = json.loads(checklist.read_text(encoding="utf-8"))
            cls.manifest = json.loads(manifest.read_text(encoding="utf-8"))
        cls.rows: dict[str, list[str]] = {}
        for line in cls.text.splitlines():
            m = re.match(r"^\| `([a-z0-9-]+)` \|(.*)\|$", line)
            if m:
                cls.rows[m.group(1)] = [c.strip() for c in m.group(2).split("|")]

    def test_header(self) -> None:
        self.assertTrue(self.text.startswith("<!-- SPDX-License-Identifier: MPL-2.0 -->"))

    def test_component_list_matches_audit_and_manifest(self) -> None:
        self.assertEqual(set(self.rows), set(self.audit["components"]))
        self.assertEqual(set(self.rows), set(self.manifest["components"]))
        for name in self.rows:
            self.assertIn(f"### `{name}`", self.text)

    def test_versions_licences_and_sources_match(self) -> None:
        for name, cells in self.rows.items():
            comp = self.manifest["components"][name]
            self.assertEqual(cells[0], f"`{comp['version']}`", name)
            self.assertEqual(cells[1], f"`{comp['spdx']}`", name)
            self.assertEqual(self.audit["components"][name]["spdx"], comp["spdx"], name)
            self.assertIn(comp["upstream_url"], cells[3], name)
            self.assertIn(comp["source_archive"]["bundle_path"], cells[3], name)
            self.assertIn(f"`{comp['source_archive']['status']}`", cells[3], name)
            self.assertIn(comp["version_record"]["path"], cells[4], name)
            for lic in comp["licence"]["files"]:
                rel = lic["bundle_path"].split("/", 2)[2]
                self.assertIn(f"`{rel}`", self.text, f"{name}: {rel}")

    def test_still_pending_and_nothing_approved(self) -> None:
        self.assertEqual(self.audit["findings"], [])
        self.assertTrue(self.manifest["public_release_human_review_still_required"])
        self.assertFalse(self.manifest["signed"])
        self.assertFalse(self.manifest["source_offer_bundle_packaged"])
        pending = [i["id"] for i in self.checklist["items"] if i["human_signoff_required"]]
        self.assertTrue(pending)
        for item_id in pending:
            self.assertIn(f"`{item_id}`", self.text)
        self.assertIn("PENDING_HUMAN_SIGNOFF", self.text)
        self.assertNotRegex(self.text, r"\[[xX]\]")
        self.assertGreaterEqual(self.text.count("- [ ] Yes / [ ] No:"), 12)
        self.assertIn("Nothing here is approved", self.text)

    def test_privacy(self) -> None:
        for bad in ("/home/", "/workspace/", "/Users/", "@gmail"):
            self.assertNotIn(bad, self.text)


if __name__ == "__main__":
    unittest.main()
