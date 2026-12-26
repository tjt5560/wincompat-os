#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline docs/compat/ and compat/apps/ cross-reference, corpus, and honesty parity contract test."""

from __future__ import annotations

import json
import pathlib
import py_compile
import re
import subprocess
import tempfile
import tomllib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
DOCS_COMPAT = REPO / "docs/compat"
COMPAT_APPS = REPO / "compat/apps"
CORPUS_TOML = COMPAT_APPS / "corpus.toml"
COMPAT_CENTER_JSON = COMPAT_APPS / "compat_center.json"

REQUIRED_DOCS = [
    "COMPATIBILITY_LIST.md",
    "COMPATIBILITY_STATUS.md",
    "COMPATIBILITY_CENTER.md",
    "PE_COVERAGE_REPORT.md",
    "GPU_TIER_COMPATIBILITY.md",
    "LAUNCHER.md",
    "SCAN_HOOK.md",
    "OFFLINE_FIRST_BOOT.md",
    "PHASE7_SETUP_AND_CONTROLLER_CONTRACT.md",
]

BACKTICK_REPO_PATH_RE = re.compile(
    r"`((?:compat|docs/compat)/[A-Za-z0-9_./-]+\.(?:py|sh|c|h|toml|json|md|service|sha256))`"
)
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


class TestDocsCompatAndAppsCrossReferenceParityContract(unittest.TestCase):
    def test_docs_compat_links_repo_refs_pngs_and_privacy(self) -> None:
        tracked = subprocess.run(
            ["git", "-C", str(REPO), "ls-files", "docs/compat"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        md_files = [REPO / f for f in tracked if f.endswith(".md")]
        png_files = [REPO / f for f in tracked if f.endswith(".png")]

        self.assertGreaterEqual(len(md_files), 17)
        self.assertEqual(len(png_files), 2)

        names = {p.name for p in md_files}
        for req in REQUIRED_DOCS:
            self.assertIn(req, names, f"missing required doc docs/compat/{req}")

        for p in md_files:
            txt = p.read_text(encoding="utf-8")
            self.assertGreater(len(txt.strip()), 100, f"{p.name} unexpectedly short")
            self.assertNotIn("/home/box", txt, f"{p.name} contains /home/box host path")
            for m in MD_LINK_RE.finditer(txt):
                tgt = m.group(1)
                if not tgt.startswith(("http://", "https://", "#", "mailto:")):
                    resolved = (p.parent / tgt.split("#")[0]).resolve()
                    self.assertTrue(resolved.exists(), f"{p.name}: broken relative link {tgt}")
            for m in BACKTICK_REPO_PATH_RE.finditer(txt):
                rel = m.group(1)
                self.assertTrue((REPO / rel).exists(), f"{p.name}: stale repo path ref `{rel}`")

        for png in png_files:
            raw = png.read_bytes()
            self.assertEqual(raw[:8], b"\x89PNG\r\n\x1a\n", f"{png.name} invalid PNG header")

    def test_corpus_compat_center_and_status_docs_parity(self) -> None:
        corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
        apps = corpus.get("app", [])
        bundles = corpus.get("bundle", [])
        all_entries = apps + bundles

        self.assertEqual(len(apps), 15)
        self.assertEqual(len(bundles), 9)
        self.assertEqual(len(all_entries), 24)

        cc = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        cc_apps = cc.get("apps", [])
        self.assertEqual(len(cc_apps), 24)

        cc_by_id = {a["id"]: a for a in cc_apps}
        c_by_id = {e["id"]: e for e in all_entries}
        self.assertEqual(set(c_by_id), set(cc_by_id))

        works = 0
        unstable = 0
        for eid, entry in c_by_id.items():
            c_status = entry["status"].lower()
            cc_status = cc_by_id[eid]["status"].lower()
            if c_status.startswith("passes-in-guest"):
                self.assertEqual(cc_status, "works", f"{eid}: corpus passes but compat_center={cc_status}")
                works += 1
            elif c_status.startswith("unstable"):
                self.assertEqual(cc_status, "unstable", f"{eid}: corpus unstable but compat_center={cc_status}")
                unstable += 1
            else:
                self.fail(f"{eid}: unexpected corpus status {entry['status']!r}")

        self.assertEqual(works, 23)
        self.assertEqual(unstable, 1)
        self.assertEqual(cc_by_id["sqlitebrowser-3.13.1-x86"]["status"].lower(), "unstable")

        # Verify every bundle files_manifest exists on disk
        for b in bundles:
            mrel = b.get("files_manifest")
            self.assertIsInstance(mrel, str)
            self.assertTrue((REPO / mrel).is_file(), f"missing manifest {mrel} for {b['id']}")

        # Verify COMPATIBILITY_LIST.md and COMPATIBILITY_STATUS.md match corpus counts & DB Browser honesty
        cl = (DOCS_COMPAT / "COMPATIBILITY_LIST.md").read_text(encoding="utf-8")
        cs = (DOCS_COMPAT / "COMPATIBILITY_STATUS.md").read_text(encoding="utf-8")
        for doc_name, txt in (("COMPATIBILITY_LIST.md", cl), ("COMPATIBILITY_STATUS.md", cs)):
            self.assertIn("24", txt, f"{doc_name} missing 24-app count")
            self.assertIn("23", txt, f"{doc_name} missing 23-working count")
            self.assertIn("unstable", txt.lower(), f"{doc_name} missing Unstable DB Browser status")

    def test_compat_apps_top_level_spdx_and_syntax_parity(self) -> None:
        tracked = [
            f
            for f in subprocess.run(
                ["git", "-C", str(REPO), "ls-files", "compat/apps"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.splitlines()
            if f.count("/") == 2
        ]
        self.assertGreaterEqual(len(tracked), 20)

        with tempfile.TemporaryDirectory() as td:
            for rel in tracked:
                p = REPO / rel
                txt = p.read_text(encoding="utf-8")
                self.assertNotIn("/home/box", txt, f"{rel} contains /home/box host path")
                if not rel.endswith((".json", ".md")):
                    self.assertIn("SPDX-License-Identifier:", txt[:400], f"{rel} missing SPDX")
                if rel.endswith(".py"):
                    py_compile.compile(
                        str(p),
                        cfile=str(pathlib.Path(td) / (p.stem + ".pyc")),
                        doraise=True,
                    )
                elif rel.endswith(".sh"):
                    r = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True)
                    self.assertEqual(r.returncode, 0, f"bash -n failed on {rel}: {r.stderr}")


if __name__ == "__main__":
    unittest.main()
