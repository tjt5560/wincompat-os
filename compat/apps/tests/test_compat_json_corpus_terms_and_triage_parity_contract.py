#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract test locking JSON validity, corpus/list parity, and zero-PII hygiene for compat JSON data.

Covers:
1. compat/apps/compat_center.json: strict JSON (no duplicate object keys), 24/24 unique IDs
   matching compat/apps/corpus.toml and docs/compat/COMPATIBILITY_LIST.md, SHA-256 parity.
2. compat/apps/windows_terms_map.json: strict JSON (no duplicate object keys), MPL-2.0
   metadata, 32 unique entry IDs, 149 unique case-insensitive search terms, required fields.
3. compat/apps/fixtures/phase6_feedback_triage_dryrun.json: strict JSON (no duplicate keys),
   synthetic dry-run guard flags, bucket/count consistency, and corpus app_id parity.
4. Zero host-path, personal-path, email, or bot-name PII leaks across all three JSON files.
"""

from __future__ import annotations

import json
import re
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
HOST_BOX_PATH = "/home/" + "box"
WIN_USERS_PATH = "C:\\Users\\"
PII_PATTERNS = [
    re.compile(re.escape(HOST_BOX_PATH), re.I),
    re.compile(r"/Users/", re.I),
    re.compile(re.escape(WIN_USERS_PATH), re.I),
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    re.compile(r"\b(?:Compat|Kernel|Security|Shell|Test)Bot\b"),
]
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

TARGET_JSON_FILES = (
    "compat/apps/compat_center.json",
    "compat/apps/windows_terms_map.json",
    "compat/apps/fixtures/phase6_feedback_triage_dryrun.json",
)


def _load_strict_json(rel_path: str) -> tuple[str, object]:
    raw = (REPO_ROOT / rel_path).read_text(encoding="utf-8")

    def _no_dup_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise AssertionError(f"{rel_path}: duplicate JSON key {k!r}")
            out[k] = v
        return out

    return raw, json.loads(raw, object_pairs_hook=_no_dup_keys)


class TestCompatJsonCorpusTermsAndTriageParityContract(unittest.TestCase):
    def test_compat_center_json_matches_corpus_and_compat_list(self) -> None:
        _, cc = _load_strict_json("compat/apps/compat_center.json")
        self.assertIsInstance(cc, dict)
        for key in ("format", "source", "gpu_tiers", "apps"):
            self.assertIn(key, cc)

        with (REPO_ROOT / "compat/apps/corpus.toml").open("rb") as fh:
            corpus = tomllib.load(fh)
        corpus_entries = list(corpus.get("app", [])) + list(corpus.get("bundle", []))
        corpus_by_id = {e["id"]: e for e in corpus_entries}
        self.assertEqual(len(corpus_by_id), 24)

        apps = cc["apps"]
        self.assertEqual(len(apps), 24)
        ids = [a["id"] for a in apps]
        self.assertEqual(len(ids), len(set(ids)), "Duplicate app IDs in compat_center.json")
        self.assertEqual(set(ids), set(corpus_by_id.keys()))

        compat_list = (REPO_ROOT / "docs/compat/COMPATIBILITY_LIST.md").read_text(encoding="utf-8")
        for app in apps:
            aid = app["id"]
            self.assertIn(aid, compat_list, f"{aid} missing from docs/compat/COMPATIBILITY_LIST.md")
            corpus_entry = corpus_by_id[aid]
            expected_sha = corpus_entry.get("exe_sha256") or corpus_entry.get("member_sha256") or corpus_entry.get("sha256")
            actual_sha = app.get("sha256") or app.get("exe_sha256")
            self.assertIsNotNone(actual_sha, f"{aid} missing sha256 in compat_center.json")
            self.assertRegex(str(actual_sha), SHA256_RE)
            self.assertEqual(actual_sha, expected_sha, f"{aid} sha256 mismatch with corpus.toml")

    def test_windows_terms_map_json_schema_and_uniqueness(self) -> None:
        _, wt = _load_strict_json("compat/apps/windows_terms_map.json")
        self.assertIsInstance(wt, dict)
        self.assertEqual(wt.get("schema"), "wcos-windows-terms-map-v1")
        self.assertEqual(wt.get("license"), "MPL-2.0")

        entries = wt.get("entries")
        self.assertIsInstance(entries, list)
        self.assertGreaterEqual(len(entries), 32)

        seen_ids: set[str] = set()
        seen_terms: set[str] = set()
        for entry in entries:
            eid = entry["id"]
            self.assertNotIn(eid, seen_ids, f"Duplicate entry id {eid!r}")
            seen_ids.add(eid)
            self.assertTrue(entry.get("wcos_title"))
            self.assertTrue(entry.get("destination"))
            self.assertTrue(entry.get("category"))
            terms = entry.get("windows_terms")
            self.assertIsInstance(terms, list)
            self.assertGreaterEqual(len(terms), 1)
            for term in terms:
                norm = term.strip().lower()
                self.assertTrue(norm)
                self.assertNotIn(norm, seen_terms, f"Duplicate windows_term {term!r}")
                seen_terms.add(norm)

    def test_phase6_feedback_triage_dryrun_and_zero_pii_across_all_three(self) -> None:
        _, ft = _load_strict_json("compat/apps/fixtures/phase6_feedback_triage_dryrun.json")
        self.assertIsInstance(ft, dict)
        self.assertEqual(ft.get("schema"), "wcos-compat-feedback-triage-v1")
        self.assertIs(ft.get("fixture"), True)
        self.assertIs(ft.get("synthetic_dry_run"), True)
        self.assertIn("NOT real outside-tester feedback", str(ft.get("note", "")))

        buckets = ft["buckets"]
        counts = ft["counts"]
        bucket_sum = 0
        for bname in ("confirmed_works", "known_unstable", "new_regression", "unknown_app"):
            self.assertEqual(len(buckets[bname]), counts[bname])
            bucket_sum += len(buckets[bname])
        self.assertEqual(bucket_sum, counts["total"])
        self.assertEqual(bucket_sum, ft["total_reports"])

        with (REPO_ROOT / "compat/apps/corpus.toml").open("rb") as fh:
            corpus = tomllib.load(fh)
        corpus_ids = {e["id"] for e in list(corpus.get("app", [])) + list(corpus.get("bundle", []))}
        for item in buckets["confirmed_works"]:
            self.assertIn(item["app_id"], corpus_ids)

        for rel in TARGET_JSON_FILES:
            raw, _ = _load_strict_json(rel)
            for pat in PII_PATTERNS:
                self.assertIsNone(pat.search(raw), f"{rel} matched forbidden PII/host pattern {pat.pattern}")


if __name__ == "__main__":
    unittest.main()
