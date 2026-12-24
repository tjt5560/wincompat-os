#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only docs/corpus drift guard across COMPATIBILITY_LIST, corpus.toml, compat_cli.py, and PHASE6_SIGNOFF.

Verifies:
  1. 4-way corpus count and status-tier parity across compat/apps/corpus.toml,
     compat/apps/compat_center.json, compat/apps/compat_cli.py (API + CLI), and
     docs/compat/COMPATIBILITY_LIST.md (header counts, Works/Unstable tables,
     Graceful Alternatives table, and CLI examples).
  2. Zero stale app IDs in compat/apps/compat_cli.py (CATEGORY_ALTERNATIVES and
     live suggest_alternatives() outputs for every Unstable app).
  3. docs/roadmap/PHASE6_SIGNOFF.md corpus counts (Works/Total, Unstable count,
     Graceful Alternatives category count), status tiers, and zero stale app IDs.
  4. Zero-network stdlib-only hygiene and MPL-2.0 SPDX header.

Host-only, offline, zero QEMU, <1 s.
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
COMPAT_APPS = REPO / "compat" / "apps"
if str(COMPAT_APPS) not in sys.path:
    sys.path.insert(0, str(COMPAT_APPS))

import compat_cli  # noqa: E402

CORPUS_TOML = COMPAT_APPS / "corpus.toml"
COMPAT_CENTER_JSON = COMPAT_APPS / "compat_center.json"
COMPAT_CLI_PY = COMPAT_APPS / "compat_cli.py"
COMPAT_LIST_MD = REPO / "docs" / "compat" / "COMPATIBILITY_LIST.md"
STALE_ROOT_COMPAT_LIST = REPO / "docs" / "COMPATIBILITY_LIST.md"
PHASE6_SIGNOFF_MD = REPO / "docs" / "roadmap" / "PHASE6_SIGNOFF.md"

ALLOWED_STATUSES = frozenset({"works", "unstable", "broken"})
STATUS_TO_LABEL = {"works": "Works", "unstable": "Unstable", "broken": "Broken"}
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


def _load_corpus() -> dict[str, dict]:
    raw = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
    by_id: dict[str, dict] = {}
    for section in ("app", "bundle"):
        for entry in raw.get(section, []):
            app_id = entry["id"]
            if app_id in by_id:
                raise AssertionError(f"Duplicate corpus id in corpus.toml: {app_id!r}")
            by_id[app_id] = {**entry, "_section": section}
    return by_id


def _parse_section_table(md_text: str, heading: str) -> list[list[str]]:
    lines = md_text.splitlines()
    start = None
    for idx, line in enumerate(lines):
        if line.strip() == heading:
            start = idx + 1
            break
    if start is None:
        raise AssertionError(f"Missing section heading {heading!r}")

    rows: list[list[str]] = []
    in_table = False
    for line in lines[start:]:
        s = line.strip()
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
    if len(rows) < 2:
        raise AssertionError(f"Table under {heading!r} has no data rows")
    return rows[1:]


class TestDocsCorpusDriftGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.corpus = _load_corpus()
        cls.compat_center = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        cls.cc_by_id = {app["id"]: app for app in cls.compat_center["apps"]}
        cls.compat_list_text = COMPAT_LIST_MD.read_text(encoding="utf-8")
        cls.phase6_signoff_text = PHASE6_SIGNOFF_MD.read_text(encoding="utf-8")

        cls.works_ids = {
            aid for aid, app in cls.cc_by_id.items() if app["status"] == "works"
        }
        cls.unstable_ids = {
            aid for aid, app in cls.cc_by_id.items() if app["status"] == "unstable"
        }
        cls.broken_ids = {
            aid for aid, app in cls.cc_by_id.items() if app["status"] == "broken"
        }

    def test_01_corpus_compat_center_and_cli_count_and_tier_parity(self) -> None:
        """corpus.toml, compat_center.json, and compat_cli.py agree on every ID and status tier."""
        self.assertFalse(
            STALE_ROOT_COMPAT_LIST.exists(),
            "Stale docs/COMPATIBILITY_LIST.md found; canonical path is docs/compat/COMPATIBILITY_LIST.md",
        )
        self.assertEqual(
            set(self.corpus.keys()),
            set(self.cc_by_id.keys()),
            "ID mismatch between corpus.toml and compat_center.json",
        )
        for aid, app in self.cc_by_id.items():
            status = app.get("status")
            self.assertIn(status, ALLOWED_STATUSES, f"Invalid status for {aid}: {status!r}")
            self.assertEqual(
                app.get("label"),
                STATUS_TO_LABEL[status],
                f"Status/label mismatch for {aid}: {status!r} vs {app.get('label')!r}",
            )

        # Verify compat_cli Python API and subprocess JSON output match 100%.
        api_results = compat_cli.search_apps("", compat_center_path=COMPAT_CENTER_JSON)
        self.assertEqual(len(api_results), len(self.corpus))
        self.assertEqual(
            {a["id"]: a["status"] for a in api_results},
            {aid: app["status"] for aid, app in self.cc_by_id.items()},
        )

        proc = subprocess.run(
            [sys.executable, str(COMPAT_CLI_PY), "search", "", "--json"],
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        )
        cli_results = json.loads(proc.stdout)
        self.assertEqual(len(cli_results), len(self.corpus))
        self.assertEqual(
            {a["id"]: (a["status"], a["label"]) for a in cli_results},
            {aid: (app["status"], app["label"]) for aid, app in self.cc_by_id.items()},
        )

    def test_02_compatibility_list_counts_tables_and_examples_have_zero_drift(self) -> None:
        """docs/compat/COMPATIBILITY_LIST.md matches live corpus counts, status tiers, and IDs."""
        m = re.search(
            r"\*\*(\d+)\s+Works\*\*,\s*\*\*(\d+)\s+Unstable\*\*\s*\((\d+)\s+total pinned entries",
            self.compat_list_text,
        )
        self.assertIsNotNone(m, "Missing header summary counts in docs/compat/COMPATIBILITY_LIST.md")
        assert m is not None
        md_works, md_unstable, md_total = int(m.group(1)), int(m.group(2)), int(m.group(3))
        self.assertEqual(md_works, len(self.works_ids))
        self.assertEqual(md_unstable, len(self.unstable_ids))
        self.assertEqual(md_total, len(self.corpus))

        # Verified Works Apps table
        works_rows = _parse_section_table(self.compat_list_text, "## Verified Works Apps")
        listed_works_ids: set[str] = set()
        for row in works_rows:
            aid = row[0].strip("`")
            self.assertNotIn(aid, listed_works_ids, f"Duplicate Works row: {aid}")
            listed_works_ids.add(aid)
            self.assertIn(aid, self.corpus, f"Stale Works ID in COMPATIBILITY_LIST.md: {aid}")
            cc = self.cc_by_id[aid]
            self.assertEqual(row[1], cc["name"])
            self.assertEqual(row[2], cc["version"])
            self.assertEqual(row[3], cc["arch"])
            self.assertEqual(row[4], cc["kind"])
        self.assertEqual(listed_works_ids, self.works_ids)

        # Known Unstable Apps table
        unstable_rows = _parse_section_table(self.compat_list_text, "## Known Unstable Apps")
        listed_unstable_ids: set[str] = set()
        for row in unstable_rows:
            aid = row[0].strip("`")
            self.assertNotIn(aid, listed_unstable_ids, f"Duplicate Unstable row: {aid}")
            listed_unstable_ids.add(aid)
            self.assertIn(aid, self.corpus, f"Stale Unstable ID in COMPATIBILITY_LIST.md: {aid}")
            cc = self.cc_by_id[aid]
            self.assertEqual(row[1], cc["name"])
            self.assertEqual(row[2], cc["version"])
            self.assertEqual(row[3], cc["arch"])
            alt_ids = re.findall(r"`([a-z0-9][a-z0-9._-]+)`", row[4])
            self.assertTrue(alt_ids, f"Unstable app {aid} must cite a tested alternative ID")
            for alt_id in alt_ids:
                self.assertIn(alt_id, self.works_ids, f"Alternative {alt_id} for {aid} is not Works")
        self.assertEqual(listed_unstable_ids, self.unstable_ids)

        # Graceful Alternatives table: every cited alternative ID must be verified Works
        alt_rows = _parse_section_table(
            self.compat_list_text, "## Graceful Alternatives (Tested on WCOS)"
        )
        self.assertGreaterEqual(len(alt_rows), 1)
        for row in alt_rows:
            cited_ids = re.findall(r"`([a-z0-9][a-z0-9._-]+)`", row[2])
            self.assertTrue(cited_ids, f"Graceful alternative row {row[0]!r} cites no app ID")
            for cid in cited_ids:
                self.assertIn(
                    cid,
                    self.works_ids,
                    f"Graceful alternative {cid!r} in category {row[0]!r} is stale or not Works",
                )

        # CLI examples (`--app <id>`) in COMPATIBILITY_LIST.md must reference live corpus IDs
        example_ids = re.findall(r"--app\s+([a-z0-9][a-z0-9._-]+)", self.compat_list_text)
        self.assertTrue(example_ids, "Expected at least one --app CLI example in COMPATIBILITY_LIST.md")
        for ex_id in example_ids:
            self.assertIn(ex_id, self.corpus, f"Stale CLI example --app {ex_id!r}")

    def test_03_compat_cli_category_alternatives_have_zero_stale_ids(self) -> None:
        """Every hardcoded app ID in compat_cli.CATEGORY_ALTERNATIVES is a live verified Works app."""
        self.assertTrue(compat_cli.CATEGORY_ALTERNATIVES)
        for cat in compat_cli.CATEGORY_ALTERNATIVES:
            app_ids = cat.get("app_ids", ())
            self.assertTrue(app_ids, f"Category {cat.get('category')!r} has empty app_ids")
            for aid in app_ids:
                self.assertIn(
                    aid,
                    self.corpus,
                    f"Stale app_id {aid!r} in compat_cli.CATEGORY_ALTERNATIVES ({cat.get('category')!r})",
                )
                self.assertIn(
                    aid,
                    self.works_ids,
                    f"Non-Works app_id {aid!r} in compat_cli.CATEGORY_ALTERNATIVES ({cat.get('category')!r})",
                )

        # Every Unstable corpus app must get at least one verified Works suggestion via compat_cli
        for uid in sorted(self.unstable_ids):
            res = compat_cli.suggest_alternatives(uid, compat_center_path=COMPAT_CENTER_JSON)
            self.assertTrue(res.get("ok"), f"suggest_alternatives({uid!r}) failed: {res}")
            matched_ids = {m["id"] for m in res.get("matched_unstable", [])}
            self.assertIn(uid, matched_ids)
            suggestions = res.get("suggestions", [])
            self.assertTrue(suggestions, f"No verified Works suggestions for unstable app {uid!r}")
            for sug in suggestions:
                self.assertIn(sug["id"], self.works_ids)
                self.assertEqual(sug["status"], "works")

    def test_04_phase6_signoff_counts_tiers_and_zero_stale_app_ids(self) -> None:
        """docs/roadmap/PHASE6_SIGNOFF.md matches live corpus counts, status tiers, and has zero stale IDs."""
        # Exit 1: **23/24** pinned corpus apps green ... 1 `Unstable` ... **17** verified graceful-alternative categories
        m_counts = re.search(
            r"\*\*(\d+)/(\d+)\*\*\s+pinned corpus apps green",
            self.phase6_signoff_text,
        )
        self.assertIsNotNone(m_counts, "Missing pinned corpus green ratio in PHASE6_SIGNOFF.md")
        assert m_counts is not None
        self.assertEqual(int(m_counts.group(1)), len(self.works_ids))
        self.assertEqual(int(m_counts.group(2)), len(self.corpus))

        m_unstable = re.search(
            r"(\d+)\s+`Unstable`:\s*`([a-z0-9][a-z0-9._-]+)`",
            self.phase6_signoff_text,
        )
        self.assertIsNotNone(m_unstable, "Missing Unstable count/ID in PHASE6_SIGNOFF.md")
        assert m_unstable is not None
        self.assertEqual(int(m_unstable.group(1)), len(self.unstable_ids))
        self.assertIn(m_unstable.group(2), self.unstable_ids)

        alt_rows = _parse_section_table(
            self.compat_list_text, "## Graceful Alternatives (Tested on WCOS)"
        )
        m_cats = re.search(
            r"\*\*(\d+)\*\*\s+verified graceful-alternative categories",
            self.phase6_signoff_text,
        )
        self.assertIsNotNone(m_cats, "Missing graceful-alternative category count in PHASE6_SIGNOFF.md")
        assert m_cats is not None
        self.assertEqual(int(m_cats.group(1)), len(alt_rows))

        # Every backtick token in PHASE6_SIGNOFF.md that starts with a known corpus app prefix
        # (e.g., 7zip-, sqlitebrowser-, sqlite-tools-, putty-, notepadpp-, sumatrapdf-, etc.)
        # must resolve to an exact live ID in corpus.toml (catches stale version bumps).
        corpus_prefixes = tuple(
            sorted({aid.split("-", 1)[0] + "-" for aid in self.corpus})
        )
        all_backticks = re.findall(r"`([a-z0-9][a-z0-9._-]+)`", self.phase6_signoff_text)
        corpus_like_tokens = [
            tok
            for tok in all_backticks
            if tok.startswith(corpus_prefixes)
            and re.search(r"\d+\.\d+", tok)
            and not tok.endswith((".py", ".md", ".json", ".toml", ".sh", ".exe", ".iso"))
        ]
        self.assertTrue(
            corpus_like_tokens,
            "Expected PHASE6_SIGNOFF.md to cite pinned corpus app IDs",
        )
        for tok in sorted(set(corpus_like_tokens)):
            self.assertIn(
                tok,
                self.corpus,
                f"Stale or unknown corpus app ID {tok!r} in docs/roadmap/PHASE6_SIGNOFF.md",
            )

        # Exit 2 demo apps (`7/7`) must all be live Works apps
        m_demo = re.search(
            r"passed\s+\*\*(\d+)/(\d+)\*\*\s+demo apps.*?:\s*([^\n|]+)",
            self.phase6_signoff_text,
        )
        self.assertIsNotNone(m_demo, "Missing Exit 2 demo app list in PHASE6_SIGNOFF.md")
        assert m_demo is not None
        demo_passed, demo_total = int(m_demo.group(1)), int(m_demo.group(2))
        demo_ids = re.findall(r"`([a-z0-9][a-z0-9._-]+)`", m_demo.group(3))
        self.assertEqual(len(demo_ids), demo_total)
        self.assertEqual(demo_passed, demo_total)
        for did in demo_ids:
            self.assertIn(did, self.works_ids, f"Exit 2 demo app {did!r} is stale or not Works")

    def test_05_hygiene_spdx_and_zero_network_imports(self) -> None:
        """This drift guard keeps strict MPL-2.0 SPDX and zero network imports."""
        self_path = Path(__file__)
        src = self_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]))
        tree = ast.parse(src, filename=str(self_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
