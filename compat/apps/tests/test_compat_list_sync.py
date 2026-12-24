#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host sync gate for corpus.toml, compat_center.json, COMPATIBILITY_LIST.md, and graceful alternatives."""

from __future__ import annotations

import ast
import io
import json
import pathlib
import re
import sys
import tomllib
import unittest
from contextlib import redirect_stdout

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))

import compat_cli as cli  # noqa: E402
import demo_smoke_plan as dsp  # noqa: E402
import gen_compat_center as gcc  # noqa: E402

CORPUS_TOML = REPO_ROOT / "compat" / "apps" / "corpus.toml"
COMPAT_CENTER_JSON = REPO_ROOT / "compat" / "apps" / "compat_center.json"
COMPAT_LIST_MD = REPO_ROOT / "docs" / "compat" / "COMPATIBILITY_LIST.md"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

FORBIDDEN_NETWORK_IMPORTS = frozenset({
    "urllib",
    "http",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "requests",
    "httpx",
    "aiohttp",
})


class CompatListSyncTests(unittest.TestCase):
    def test_corpus_toml_and_compat_center_json_exact_sync(self) -> None:
        corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
        corpus_entries = list(corpus.get("app", [])) + list(corpus.get("bundle", []))
        self.assertEqual(len(corpus_entries), 24)

        corpus_ids = [e["id"] for e in corpus_entries]
        self.assertEqual(len(corpus_ids), len(set(corpus_ids)), "duplicate IDs in corpus.toml")

        for e in corpus_entries:
            self.assertRegex(
                str(e.get("sha256", "")),
                SHA256_RE,
                f"invalid or missing sha256 for {e.get('id')}",
            )

        cc = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        cc_apps = cc.get("apps", [])
        self.assertEqual(len(cc_apps), len(corpus_entries))
        self.assertEqual(
            {a["id"] for a in cc_apps},
            set(corpus_ids),
            "orphan or missing entries between corpus.toml and compat_center.json",
        )

        regenerated = gcc.desktop_data(corpus)
        self.assertEqual(
            COMPAT_CENTER_JSON.read_text(encoding="utf-8"),
            regenerated,
            "compat_center.json is out of sync with gen_compat_center.py --write",
        )

    def test_compatibility_list_md_matches_deterministic_regeneration(self) -> None:
        expected = dsp.render_compatibility_list_markdown(compat_center_path=COMPAT_CENTER_JSON)
        actual = COMPAT_LIST_MD.read_text(encoding="utf-8")
        self.assertEqual(
            actual,
            expected,
            "docs/compat/COMPATIBILITY_LIST.md is out of sync with demo_smoke_plan.py --write-compat-list",
        )

    def test_all_graceful_alternatives_reference_only_verified_works_apps(self) -> None:
        cc = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        by_id = {a["id"]: a for a in cc["apps"]}

        # 1. demo_smoke_plan.GRACEFUL_ALTERNATIVE_MAPPINGS
        resolved = dsp.resolve_verified_alternatives(by_id)
        self.assertGreaterEqual(len(resolved), 17)
        for item in resolved:
            self.assertTrue(item["verified_alternatives"], f"empty verified_alternatives in {item['category']}")
            for alt in item["verified_alternatives"]:
                aid = alt["id"]
                entry = by_id.get(aid)
                self.assertIsNotNone(entry, f"missing alternative {aid}")
                self.assertEqual(entry["status"], "works", f"non-works alternative {aid}")

        # 2. compat_cli.CATEGORY_ALTERNATIVES
        for cat in cli.CATEGORY_ALTERNATIVES:
            self.assertTrue(cat["app_ids"], f"empty app_ids in category {cat['category']}")
            for aid in cat["app_ids"]:
                entry = by_id.get(aid)
                self.assertIsNotNone(entry, f"unknown app_id {aid} in compat_cli category {cat['category']}")
                self.assertEqual(entry["status"], "works", f"non-works app_id {aid} in compat_cli")

    def test_compat_cli_alternatives_lookup_human_and_json(self) -> None:
        queries = [
            ("SQLite GUI", "sqlite-tools-3.55.0"),
            ("PDF reader", "sumatrapdf-3.6.1-x64"),
            ("archive manager", "peazip-portable-11.5.0"),
            ("web browser", "sumatrapdf-3.6.1-x64"),
            ("sqlitebrowser", "sqlite-tools-3.55.0"),
        ]
        for q, expected_id in queries:
            # --json mode
            out_json = io.StringIO()
            with redirect_stdout(out_json):
                rc = cli.main(["alternatives", q, "--json"])
            self.assertEqual(rc, 0)
            data = json.loads(out_json.getvalue())
            self.assertTrue(data["ok"])
            ids = [s["id"] for s in data["suggestions"]]
            self.assertIn(expected_id, ids, f"query {q!r} missing {expected_id}: {ids}")
            for s in data["suggestions"]:
                self.assertEqual(s["status"], "works")

            # human-readable mode
            out_txt = io.StringIO()
            with redirect_stdout(out_txt):
                rc2 = cli.main(["alternatives", q])
            self.assertEqual(rc2, 0)
            txt = out_txt.getvalue()
            self.assertIn(expected_id, txt)
            self.assertNotIn("Traceback", txt)

        # `search` miss on an unsupported category prints plain-language alternatives
        out_search = io.StringIO()
        with redirect_stdout(out_search):
            rc3 = cli.main(["search", "web browser"])
        self.assertEqual(rc3, 0)
        self.assertIn("No Windows web browser is verified Works on WCOS yet", out_search.getvalue())

    def test_zero_network_imports_ast(self) -> None:
        for rel in (
            "compat/apps/compat_cli.py",
            "compat/apps/demo_smoke_plan.py",
            "compat/apps/tests/test_compat_list_sync.py",
        ):
            tree = ast.parse((REPO_ROOT / rel).read_text(encoding="utf-8"))
            imported: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imported.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module.split(".")[0])
            self.assertEqual(imported & FORBIDDEN_NETWORK_IMPORTS, set(), f"network import in {rel}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
