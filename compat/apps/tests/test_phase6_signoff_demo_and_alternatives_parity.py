#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only cross-artifact parity test for Phase 6 sign-off demo apps and alternatives.

Verifies that:
  - Every `Works` demo app cited in docs/roadmap/PHASE6_SIGNOFF.md (read-only) resolves
    cleanly as verified `Works` across compat/apps/corpus.toml,
    compat/apps/manifests/*.files.sha256 (for bundles), docs/compat/COMPATIBILITY_LIST.md
    (read-only), and compat/apps/compat_center.json (the single source of truth embedded
    directly by shell/native/src/compat.rs).
  - Every `Unstable` app and its documented tested alternative resolve cleanly across
    all of those artifacts, and every alternative in the Graceful Alternatives table is
    a verified `Works` app.
  - Zero-network invariants hold.

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import json
import re
import tomllib
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
PHASE6_SIGNOFF = REPO / "docs" / "roadmap" / "PHASE6_SIGNOFF.md"
COMPAT_LIST = REPO / "docs" / "compat" / "COMPATIBILITY_LIST.md"
CORPUS_TOML = REPO / "compat" / "apps" / "corpus.toml"
COMPAT_CENTER_JSON = REPO / "compat" / "apps" / "compat_center.json"
SHELL_COMPAT_RS = REPO / "shell" / "native" / "src" / "compat.rs"
STALE_SHELL_COPY = REPO / "shell" / "native" / "data" / "compat_center.json"
MANIFESTS_DIR = REPO / "compat" / "apps" / "manifests"

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket",
        "urllib",
        "http",
        "requests",
        "ftplib",
        "smtplib",
        "ssl",
        "aiohttp",
        "httpx",
        "xmlrpc",
    }
)


def _load_corpus_by_id() -> tuple[dict[str, dict], dict[str, str]]:
    corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
    by_id: dict[str, dict] = {}
    kind_map: dict[str, str] = {}
    for entry in corpus.get("app", []):
        by_id[entry["id"]] = entry
        kind_map[entry["id"]] = "app"
    for entry in corpus.get("bundle", []):
        by_id[entry["id"]] = entry
        kind_map[entry["id"]] = "bundle"
    return by_id, kind_map


def _load_manifest(rel_path: str) -> dict[str, str]:
    mf = REPO / rel_path
    entries: dict[str, str] = {}
    for line in mf.read_text(encoding="utf-8").splitlines():
        digest, path = line.split("  ", 1)
        entries[path] = digest
    return entries


def _parse_markdown_section_table(md_text: str, heading: str) -> list[list[str]]:
    lines = md_text.splitlines()
    start = None
    for i, ln in enumerate(lines):
        if ln.strip() == heading:
            start = i + 1
            break
    if start is None:
        raise AssertionError(f"missing heading {heading!r}")

    rows: list[list[str]] = []
    in_table = False
    for ln in lines[start:]:
        s = ln.strip()
        if s.startswith("## "):
            break
        if s.startswith("|"):
            in_table = True
            cells = [c.strip() for c in s.strip("|").split("|")]
            if all(set(c) <= {"-", ":"} and c for c in cells):
                continue
            rows.append(cells)
        elif in_table and s == "":
            break
    return rows[1:] if len(rows) > 1 else []


def _expected_pinned_exe_sha(entry: dict, entry_kind: str) -> str:
    if entry_kind == "bundle":
        return entry["exe_sha256"]
    return entry.get("member_sha256") or entry["sha256"]


class TestPhase6SignoffDemoAndAlternativesParity(unittest.TestCase):
    def setUp(self) -> None:
        self.signoff_text = PHASE6_SIGNOFF.read_text(encoding="utf-8")
        self.compat_list_text = COMPAT_LIST.read_text(encoding="utf-8")
        self.corpus_by_id, self.corpus_kind = _load_corpus_by_id()
        self.compat_center = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        self.cc_by_id = {a["id"]: a for a in self.compat_center["apps"]}

    def _assert_bundle_manifest_consistent(self, app_id: str) -> None:
        if self.corpus_kind[app_id] != "bundle":
            return
        entry = self.corpus_by_id[app_id]
        rel_mf = entry["files_manifest"]
        mf_path = REPO / rel_mf
        self.assertTrue(mf_path.is_file(), f"{app_id}: missing {rel_mf}")
        self.assertEqual(mf_path.parent, MANIFESTS_DIR)
        mf = _load_manifest(rel_mf)
        self.assertEqual(len(mf), entry["files"], f"{app_id}: manifest count mismatch")
        self.assertIn(entry["exe"], mf, f"{app_id}: exe missing from manifest")
        self.assertEqual(mf[entry["exe"]], entry["exe_sha256"], f"{app_id}: manifest exe sha mismatch")
        self.assertEqual(self.cc_by_id[app_id]["sha256"], entry["exe_sha256"])

    def test_phase6_signoff_demo_apps_resolve_as_works_across_all_artifacts(self) -> None:
        # Extract the Exit 2 row from docs/roadmap/PHASE6_SIGNOFF.md.
        exit2_line = next(
            (ln for ln in self.signoff_text.splitlines() if ln.startswith("| 2 |")),
            None,
        )
        self.assertIsNotNone(exit2_line, "missing Exit 2 row in PHASE6_SIGNOFF.md")
        assert exit2_line is not None
        self.assertIn("**7/7** demo apps", exit2_line)

        # Extract the backticked app IDs listed after "demo apps".
        tail = exit2_line.split("demo apps", 1)[1]
        cited_ids = [
            tok for tok in re.findall(r"`([^`]+)`", tail) if tok in self.corpus_by_id
        ]
        self.assertEqual(len(cited_ids), 7, f"expected 7 demo app IDs, got {cited_ids}")
        self.assertEqual(len(set(cited_ids)), 7, "duplicate demo app IDs in Exit 2")

        works_rows = {
            row[0].strip("`"): row
            for row in _parse_markdown_section_table(self.compat_list_text, "## Verified Works Apps")
        }

        for app_id in cited_ids:
            corpus_entry = self.corpus_by_id[app_id]
            cc_entry = self.cc_by_id[app_id]
            self.assertTrue(
                corpus_entry.get("status", "").startswith("passes-in-guest"),
                f"{app_id}: corpus status not passes-in-guest",
            )
            pinned_sha = _expected_pinned_exe_sha(corpus_entry, self.corpus_kind[app_id])
            self.assertRegex(pinned_sha, HEX64_RE, app_id)
            self.assertEqual(cc_entry["status"], "works", app_id)
            self.assertEqual(cc_entry["label"], "Works", app_id)
            self.assertEqual(cc_entry["sha256"], pinned_sha, app_id)
            self.assertEqual(cc_entry["version"], corpus_entry["version"], app_id)
            self.assertEqual(cc_entry["arch"], corpus_entry["arch"], app_id)
            self.assertEqual(cc_entry["kind"], corpus_entry["kind"], app_id)

            self.assertIn(app_id, works_rows, f"{app_id} missing from COMPATIBILITY_LIST.md Works table")
            row = works_rows[app_id]
            self.assertEqual(row[1], cc_entry["name"])
            self.assertEqual(row[2], cc_entry["version"])
            self.assertEqual(row[3], cc_entry["arch"])
            self.assertEqual(row[4], cc_entry["kind"])
            self._assert_bundle_manifest_consistent(app_id)

    def test_unstable_apps_and_documented_alternatives_resolve_cleanly(self) -> None:
        cc_unstable = {
            a["id"]: a for a in self.compat_center["apps"] if a["status"] != "works"
        }
        self.assertGreaterEqual(len(cc_unstable), 1)

        works_ids = {
            row[0].strip("`")
            for row in _parse_markdown_section_table(self.compat_list_text, "## Verified Works Apps")
        }
        unstable_rows = {
            row[0].strip("`"): row
            for row in _parse_markdown_section_table(self.compat_list_text, "## Known Unstable Apps")
        }
        self.assertEqual(set(cc_unstable.keys()), set(unstable_rows.keys()))

        exit1_line = next(
            (ln for ln in self.signoff_text.splitlines() if ln.startswith("| 1 |")),
            None,
        )
        self.assertIsNotNone(exit1_line, "missing Exit 1 row in PHASE6_SIGNOFF.md")
        assert exit1_line is not None

        for app_id, cc_entry in cc_unstable.items():
            self.assertEqual(cc_entry["status"], "unstable", app_id)
            self.assertEqual(cc_entry["label"], "Unstable", app_id)
            self.assertIn(app_id, self.corpus_by_id)
            self.assertIn(f"`{app_id}`", exit1_line)
            self._assert_bundle_manifest_consistent(app_id)

            alt = cc_entry.get("alternative")
            self.assertIsInstance(alt, dict, f"{app_id}: unstable app must have a tested alternative")
            assert isinstance(alt, dict)
            alt_id = alt["id"]
            self.assertIn(alt_id, self.corpus_by_id, f"{app_id}: alternative {alt_id} missing from corpus.toml")
            self.assertTrue(
                self.corpus_by_id[alt_id].get("status", "").startswith("passes-in-guest"),
                f"{app_id}: alternative {alt_id} not passes-in-guest",
            )
            self.assertEqual(self.cc_by_id[alt_id]["status"], "works", f"alternative {alt_id} not works")
            self.assertEqual(alt["name"], self.cc_by_id[alt_id]["name"])
            self.assertTrue(alt.get("reason", "").strip())
            self.assertIn(alt_id, works_ids, f"alternative {alt_id} missing from Works table")
            self.assertIn(f"`{alt_id}`", unstable_rows[app_id][4])
            self.assertIn(alt["name"], unstable_rows[app_id][4])
            self.assertIn(f"`{alt_id}`", exit1_line)
            self._assert_bundle_manifest_consistent(alt_id)

    def test_graceful_alternatives_table_only_lists_verified_works_apps(self) -> None:
        rows = _parse_markdown_section_table(
            self.compat_list_text, "## Graceful Alternatives (Tested on WCOS)"
        )
        self.assertEqual(len(rows), 17, f"expected 17 graceful-alternative categories, got {len(rows)}")
        self.assertIn("**17** verified graceful-alternative categories", self.signoff_text)

        for row in rows:
            category = row[0]
            alt_col = row[2]
            alt_ids = re.findall(r"`([^`]+)`", alt_col)
            self.assertGreaterEqual(len(alt_ids), 1, f"{category}: no alternative app IDs listed")
            for alt_id in alt_ids:
                self.assertIn(alt_id, self.corpus_by_id, f"{category}: {alt_id} not in corpus.toml")
                self.assertIn(alt_id, self.cc_by_id, f"{category}: {alt_id} not in compat_center.json")
                self.assertEqual(
                    self.cc_by_id[alt_id]["status"],
                    "works",
                    f"{category}: alternative {alt_id} must be verified Works",
                )
                self._assert_bundle_manifest_consistent(alt_id)

    def test_shell_native_consumes_single_source_compat_center_json(self) -> None:
        self.assertEqual(self.compat_center["format"], 1)
        self.assertEqual(set(self.cc_by_id.keys()), set(self.corpus_by_id.keys()))
        self.assertEqual(len(self.cc_by_id), 24)
        works_count = sum(1 for a in self.compat_center["apps"] if a["status"] == "works")
        unstable_count = sum(1 for a in self.compat_center["apps"] if a["status"] == "unstable")
        self.assertEqual(works_count, 23)
        self.assertEqual(unstable_count, 1)

        # Shell reads compat/apps/compat_center.json directly (no stale duplicate under shell/native/data/).
        self.assertFalse(
            STALE_SHELL_COPY.exists(),
            "unexpected duplicate shell/native/data/compat_center.json; compat/apps/compat_center.json is SSOT",
        )
        shell_rs = SHELL_COMPAT_RS.read_text(encoding="utf-8")
        self.assertIn('include_str!("../../../compat/apps/compat_center.json")', shell_rs)
        self.assertIn('"/usr/share/wcos/compat_center.json"', shell_rs)

    def test_zero_network_invariants(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
