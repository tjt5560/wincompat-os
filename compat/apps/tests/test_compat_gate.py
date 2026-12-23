#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests for compat/apps/compat_gate.py."""

from __future__ import annotations

import json
import re
import pathlib
import shutil
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))

import compat_gate as cg  # noqa: E402


class CompatGateTests(unittest.TestCase):
    def _copy_fixtures(self, td: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
        c = td / "corpus.toml"
        cc = td / "compat_center.json"
        doc = td / "COMPATIBILITY_STATUS.md"
        shutil.copyfile(cg.DEFAULT_CORPUS, c)
        shutil.copyfile(cg.DEFAULT_COMPAT_CENTER, cc)
        shutil.copyfile(cg.DEFAULT_STATUS_DOC, doc)
        return c, cc, doc

    def test_live_repo_passes_gate_24_entries(self) -> None:
        res = cg.run_gate()
        self.assertTrue(res["ok"], res["errors"])
        self.assertEqual(res["entry_count"], 24)
        self.assertEqual(res["works_count"], 23)
        self.assertEqual(res["unstable_count"], 1)
        self.assertEqual(res["errors"], [])

    def test_rejects_unstable_or_unverified_recommended_alternative(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-gate-alt-") as td:
            c, cc, doc = self._copy_fixtures(pathlib.Path(td))
            data = json.loads(cc.read_text(encoding="utf-8"))
            # Point a working app's alternative at Unstable sqlitebrowser-3.13.1-x86
            data["apps"][0]["alternative"] = {
                "id": "sqlitebrowser-3.13.1-x86",
                "name": "DB Browser for SQLite",
                "reason": "Bad recommendation for test.",
            }
            cc.write_text(json.dumps(data, indent=2), encoding="utf-8")
            res = cg.run_gate(corpus_path=c, compat_center_path=cc, status_doc_path=doc)
            self.assertFalse(res["ok"])
            self.assertTrue(any("not verified Works" in e for e in res["errors"]), res["errors"])

    def test_rejects_sha256_arch_license_and_gpu_badge_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-gate-parity-") as td:
            c, cc, doc = self._copy_fixtures(pathlib.Path(td))
            data = json.loads(cc.read_text(encoding="utf-8"))
            data["apps"][0]["sha256"] = "0" * 64
            data["apps"][0]["arch"] = "arm64"
            data["apps"][0]["min_gpu_tier"] = "Full"
            cc.write_text(json.dumps(data, indent=2), encoding="utf-8")

            # Also blank out a license in corpus.toml
            c_txt = re.sub(r'^license = "[^"]+"', 'license = ""', c.read_text(encoding="utf-8"), count=1, flags=re.MULTILINE)
            c.write_text(c_txt, encoding="utf-8")

            res = cg.run_gate(corpus_path=c, compat_center_path=cc, status_doc_path=doc)
            self.assertFalse(res["ok"])
            joined = "\n".join(res["errors"])
            self.assertIn("sha256 mismatch", joined)
            self.assertIn("arch mismatch", joined)
            self.assertIn("GPU badge mismatch", joined)
            self.assertIn("clean-room license", joined)

    def test_rejects_missing_unstable_open_issue_note(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-gate-unstable-") as td:
            c, cc, doc = self._copy_fixtures(pathlib.Path(td))
            # Strip the sqlitebrowser Open issues bullet
            lines = [
                ln
                for ln in doc.read_text(encoding="utf-8").splitlines(keepends=True)
                if not ln.startswith("- `sqlitebrowser-3.13.1-x86`:")
            ]
            doc.write_text("".join(lines), encoding="utf-8")
            res = cg.run_gate(corpus_path=c, compat_center_path=cc, status_doc_path=doc)
            self.assertFalse(res["ok"])
            self.assertTrue(any("Open issues" in e for e in res["errors"]), res["errors"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
