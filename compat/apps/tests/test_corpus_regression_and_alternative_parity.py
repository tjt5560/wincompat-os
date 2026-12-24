#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 tests for corpus regression guards and 17-category alternative parity.

Covers FUTURE_STRUCTURE.md Areas 1, 5, and 6:
  - Pinned corpus.toml SHA-256 hashes, metadata invariants, and HTTPS-only official URLs.
  - Deterministic byte-for-byte rendering of compat_center.json and COMPATIBILITY_LIST.md
    without mutating tracked files.
  - Non-empty graceful-alternative mappings across all 17 categories pointing strictly to
    verified Works corpus entries (or documented native fallbacks), plus fail-closed
    filtering of non-Works targets.
  - Static AST zero-network import verification.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import re
import tempfile
import tomllib
import types
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
COMPAT_APPS_DIR = REPO_ROOT / "compat" / "apps"
CORPUS_TOML = COMPAT_APPS_DIR / "corpus.toml"
COMPAT_CENTER_JSON = COMPAT_APPS_DIR / "compat_center.json"
COMPAT_LIST_MD = REPO_ROOT / "docs" / "compat" / "COMPATIBILITY_LIST.md"
COMPAT_STATUS_MD = REPO_ROOT / "docs" / "compat" / "COMPATIBILITY_STATUS.md"

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,80}$")
PERSONAL_PATH_RE = re.compile(r"(/home/[a-zA-Z0-9._-]+|/Users/[a-zA-Z0-9._-]+|[A-Za-z]:\\Users\\)")

NETWORK_IMPORTS = frozenset({
    "urllib",
    "urllib3",
    "requests",
    "http",
    "httplib",
    "socket",
    "ftplib",
    "smtplib",
    "ssl",
    "aiohttp",
    "httpx",
})


def _load_py(name: str, path: Path) -> types.ModuleType:
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class CorpusRegressionAndAlternativeParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.gen = _load_py("gen_compat_center", COMPAT_APPS_DIR / "gen_compat_center.py")
        cls.cli = _load_py("compat_cli", COMPAT_APPS_DIR / "compat_cli.py")
        cls.demo = _load_py("demo_smoke_plan", COMPAT_APPS_DIR / "demo_smoke_plan.py")
        cls.corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
        cls.compat_center = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        cls.apps_by_id = {str(a["id"]): a for a in cls.compat_center["apps"]}

    def test_corpus_toml_hashes_and_metadata_invariants(self) -> None:
        """All 24 corpus entries have valid pinned SHA-256 hashes, metadata, and clean URLs."""
        apps = self.corpus.get("app", [])
        bundles = self.corpus.get("bundle", [])
        self.assertEqual(len(apps), 15)
        self.assertEqual(len(bundles), 9)

        all_entries = list(apps) + list(bundles)
        self.assertEqual(len(all_entries), 24)

        seen_ids: set[str] = set()
        by_id: dict[str, dict] = {}
        for entry in all_entries:
            eid = str(entry.get("id", ""))
            self.assertRegex(eid, SAFE_ID_RE, f"invalid corpus id: {eid!r}")
            self.assertNotIn(eid, seen_ids, f"duplicate corpus id: {eid}")
            seen_ids.add(eid)
            by_id[eid] = entry

            self.assertTrue(str(entry.get("name", "")).strip(), f"{eid}: missing name")
            self.assertTrue(str(entry.get("version", "")).strip(), f"{eid}: missing version")
            self.assertIn(entry.get("arch"), ("x64", "x86"), f"{eid}: unexpected arch")
            self.assertIn(entry.get("kind"), ("gui", "console", "installer"), f"{eid}: unexpected kind")

            # Every entry must have at least one valid lowercase 64-hex SHA-256 hash.
            hash_keys = ("sha256", "exe_sha256", "member_sha256")
            present_hashes = [str(entry[k]) for k in hash_keys if k in entry and entry[k]]
            self.assertTrue(present_hashes, f"{eid}: missing pinned SHA-256")
            for h in present_hashes:
                self.assertRegex(h, SHA256_RE, f"{eid}: malformed SHA-256 {h!r}")

            # Download URLs (when present) must be HTTPS without embedded credentials.
            url = entry.get("url")
            if url:
                self.assertTrue(str(url).startswith("https://"), f"{eid}: non-HTTPS url {url!r}")
                self.assertNotIn("@", str(url).split("/", 3)[2], f"{eid}: credentials in url")

        rows_by_id = {r["id"]: r for r in self.gen.rows(self.corpus)}
        self.assertEqual(set(rows_by_id), seen_ids)
        for eid, row in rows_by_id.items():
            entry = row["entry"]
            if row["tier"] not in ("works", "unknown"):
                self.assertTrue(
                    str(entry.get("status_summary", "")).strip(),
                    f"{eid}: non-works entry must have status_summary",
                )
            raw_alt = entry.get("alternative")
            alt_id = raw_alt.get("id") if isinstance(raw_alt, dict) else raw_alt
            if alt_id:
                self.assertNotEqual(alt_id, eid, f"{eid}: cannot list itself as alternative")
                self.assertIn(alt_id, rows_by_id, f"{eid}: alternative {alt_id!r} not in corpus")
                self.assertEqual(
                    rows_by_id[alt_id]["tier"],
                    "works",
                    f"{eid}: alternative {alt_id!r} is not verified Works",
                )

    def test_deterministic_compat_center_and_compatibility_list_rendering(self) -> None:
        """Rendering compat_center.json and COMPATIBILITY_LIST.md is deterministic and in sync."""
        before_json_sha = _sha256_file(COMPAT_CENTER_JSON)
        before_list_sha = _sha256_file(COMPAT_LIST_MD)
        before_status_sha = _sha256_file(COMPAT_STATUS_MD)

        rendered_json_1 = self.gen.desktop_data(self.corpus)
        rendered_json_2 = self.gen.desktop_data(self.corpus)
        self.assertEqual(rendered_json_1, rendered_json_2, "desktop_data() must be deterministic")

        rendered_list_1 = self.demo.render_compatibility_list_markdown(compat_center_path=COMPAT_CENTER_JSON)
        rendered_list_2 = self.demo.render_compatibility_list_markdown(compat_center_path=COMPAT_CENTER_JSON)
        self.assertEqual(rendered_list_1, rendered_list_2, "COMPATIBILITY_LIST.md render must be deterministic")

        rendered_status_1 = self.gen.generate(self.corpus)
        rendered_status_2 = self.gen.generate(self.corpus)
        self.assertEqual(rendered_status_1, rendered_status_2, "COMPATIBILITY_STATUS.md render must be deterministic")

        self.assertEqual(
            rendered_json_1,
            COMPAT_CENTER_JSON.read_text(encoding="utf-8"),
            "compat_center.json is out of sync with corpus.toml",
        )
        self.assertEqual(
            rendered_list_1,
            COMPAT_LIST_MD.read_text(encoding="utf-8"),
            "docs/compat/COMPATIBILITY_LIST.md is out of sync with compat_center.json",
        )
        self.assertEqual(
            rendered_status_1,
            COMPAT_STATUS_MD.read_text(encoding="utf-8"),
            "docs/compat/COMPATIBILITY_STATUS.md is out of sync with corpus.toml",
        )

        # Confirm zero mutation of tracked files and zero personal path leaks.
        self.assertEqual(_sha256_file(COMPAT_CENTER_JSON), before_json_sha)
        self.assertEqual(_sha256_file(COMPAT_LIST_MD), before_list_sha)
        self.assertEqual(_sha256_file(COMPAT_STATUS_MD), before_status_sha)
        self.assertIsNone(PERSONAL_PATH_RE.search(rendered_json_1))
        self.assertIsNone(PERSONAL_PATH_RE.search(rendered_list_1))
        self.assertIsNone(PERSONAL_PATH_RE.search(rendered_status_1))

        # Status counts match pinned corpus (23 Works, 1 Unstable: DB Browser -> sqlite-tools).
        works = [a for a in self.compat_center["apps"] if a["status"] == "works"]
        unstable = [a for a in self.compat_center["apps"] if a["status"] == "unstable"]
        self.assertEqual(len(works), 23)
        self.assertEqual(len(unstable), 1)
        self.assertEqual(unstable[0]["id"], "sqlitebrowser-3.13.1-x86")
        self.assertEqual(unstable[0]["alternative"]["id"], "sqlite-tools-3.55.0")

    def test_graceful_alternatives_parity_across_all_17_categories(self) -> None:
        """All 17 graceful-alternative categories resolve only to verified Works entries."""
        mappings = self.demo.GRACEFUL_ALTERNATIVE_MAPPINGS
        self.assertEqual(len(mappings), 17, f"expected 17 categories, found {len(mappings)}")

        seen_categories: set[str] = set()
        for entry in mappings:
            cat = str(entry.get("category", "")).strip()
            self.assertTrue(cat)
            self.assertNotIn(cat.lower(), seen_categories, f"duplicate category: {cat}")
            seen_categories.add(cat.lower())

            common_apps = entry.get("common_windows_apps", ())
            self.assertTrue(common_apps, f"{cat}: missing common_windows_apps")
            note = str(entry.get("note", "")).strip()
            self.assertTrue(note, f"{cat}: missing plain-language note")
            self.assertNotIn("sudo", note.lower())

            alt_ids = entry.get("alternative_ids", ())
            native_fallback = str(entry.get("native_fallback", "")).strip()
            self.assertTrue(
                bool(alt_ids) or bool(native_fallback),
                f"{cat}: must specify verified alternative_ids or a documented native_fallback",
            )
            for aid in alt_ids:
                self.assertIn(aid, self.apps_by_id, f"{cat}: unknown alternative {aid!r}")
                self.assertEqual(
                    self.apps_by_id[aid]["status"],
                    "works",
                    f"{cat}: alternative {aid!r} is not verified Works",
                )

        # Also validate compat_cli.CATEGORY_ALTERNATIVES and live suggest_alternatives().
        seen_cli_cats: set[str] = set()
        for cat_entry in self.cli.CATEGORY_ALTERNATIVES:
            cname = str(cat_entry["category"]).strip()
            self.assertTrue(cname)
            self.assertNotIn(cname.lower(), seen_cli_cats)
            seen_cli_cats.add(cname.lower())
            self.assertTrue(cat_entry["keywords"])
            self.assertTrue(cat_entry["app_ids"])
            for aid in cat_entry["app_ids"]:
                self.assertIn(aid, self.apps_by_id, f"CLI category {cname}: unknown {aid!r}")
                self.assertEqual(self.apps_by_id[aid]["status"], "works")

        for query in ("DB Browser", "WinRAR", "Adobe Acrobat", "Web browser", "KeePass"):
            res = self.cli.suggest_alternatives(query, compat_center_path=COMPAT_CENTER_JSON)
            self.assertTrue(res["ok"])
            self.assertTrue(res["suggestions"], f"expected verified suggestion for {query!r}")
            self.assertTrue(res["note"].strip())
            for sug in res["suggestions"]:
                self.assertEqual(sug["status"], "works")

    def test_unstable_app_regression_guard_and_fail_closed_alternative_filter(self) -> None:
        """Non-Works targets are never recommended and incomplete corpus entries fail closed."""
        with tempfile.TemporaryDirectory(prefix="wcos-alt-guard-") as td:
            cc_copy = copy.deepcopy(self.compat_center)
            for app in cc_copy["apps"]:
                if app["id"] == "sqlite-tools-3.55.0":
                    app["status"] = "unstable"
                    app["label"] = "Unstable"
            tmp_cc = Path(td) / "compat_center.json"
            tmp_cc.write_text(json.dumps(cc_copy), encoding="utf-8")

            res = self.cli.suggest_alternatives("sqlite", compat_center_path=tmp_cc)
            self.assertTrue(res["ok"])
            self.assertEqual(
                res["suggestions"],
                [],
                "suggest_alternatives must fail closed and never suggest a non-Works entry",
            )

        # Missing status_summary on an unstable entry must raise ValueError during desktop_data().
        bad_corpus = copy.deepcopy(self.corpus)
        for app in list(bad_corpus["app"]) + list(bad_corpus["bundle"]):
            if app["id"] == "sqlitebrowser-3.13.1-x86":
                app.pop("status_summary", None)
                break
        with self.assertRaises(ValueError):
            self.gen.desktop_data(bad_corpus)

    def test_zero_network_imports_ast(self) -> None:
        """Static AST check confirms zero network imports across corpus & alternative modules."""
        targets = (
            Path(__file__).resolve(),
            COMPAT_APPS_DIR / "gen_compat_center.py",
            COMPAT_APPS_DIR / "demo_smoke_plan.py",
            COMPAT_APPS_DIR / "compat_cli.py",
        )
        for path in targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, NETWORK_IMPORTS, f"{path.name} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, NETWORK_IMPORTS, f"{path.name} imports from {node.module}")


if __name__ == "__main__":
    unittest.main()
