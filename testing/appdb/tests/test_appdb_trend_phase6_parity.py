#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 parity, determinism, and offline AST tests for AppDB and trend_report.py."""

import ast
import json
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
GEN_LIST = REPO_ROOT / "testing/appdb/gen_list.py"
CHECKS_TOML = REPO_ROOT / "testing/appdb/checks.toml"
TREND_REPORT = REPO_ROOT / "testing/smoke/trend_report.py"
SUITE_TOML = REPO_ROOT / "testing/smoke/suite.toml"
CORPUS_TOML = REPO_ROOT / "compat/apps/corpus.toml"
COMPAT_CENTER = REPO_ROOT / "compat/apps/compat_center.json"

FORBIDDEN_NET_MODULES = frozenset({
    "socket",
    "urllib",
    "http",
    "ftplib",
    "smtplib",
    "ssl",
    "requests",
    "httpx",
    "aiohttp",
    "xmlrpc",
})


def _collect_imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


class AppDBAndTrendPhase6ParityTests(unittest.TestCase):
    def test_zero_network_imports_ast(self) -> None:
        for path in (GEN_LIST, TREND_REPORT, Path(__file__)):
            found = sorted(_collect_imported_roots(path) & FORBIDDEN_NET_MODULES)
            self.assertEqual(found, [], f"Forbidden network imports in {path.relative_to(REPO_ROOT)}: {found}")

    def test_appdb_matches_24_entry_compat_center_and_corpus(self) -> None:
        cc = json.loads(COMPAT_CENTER.read_text(encoding="utf-8"))
        cc_apps = cc["apps"]
        self.assertEqual(len(cc_apps), 24)
        status_counts: dict[str, int] = {}
        for entry in cc_apps:
            st = entry["status"]
            status_counts[st] = status_counts.get(st, 0) + 1
        self.assertEqual(status_counts.get("works"), 23)
        self.assertEqual(status_counts.get("unstable"), 1)

        corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
        corpus_entries = corpus.get("app", []) + corpus.get("bundle", [])
        self.assertEqual(len(corpus_entries), 24)
        self.assertEqual(
            {e["id"] for e in corpus_entries},
            {e["id"] for e in cc_apps},
        )

        mapping = tomllib.loads(CHECKS_TOML.read_text(encoding="utf-8")).get("map", {})
        self.assertTrue(set(mapping).issubset({e["id"] for e in corpus_entries}))
        for entry in corpus_entries:
            checks = entry.get("checks") or mapping.get(entry["id"], [])
            self.assertTrue(checks, f"Corpus entry {entry['id']} has no checks mapped")

    def test_gen_list_deterministic_json_and_markdown(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-appdb-det-") as td:
            rdir = Path(td) / "results"
            run_dir = rdir / "20261223-120000-box-aaaa"
            run_dir.mkdir(parents=True)
            (run_dir / "summary.json").write_text(
                json.dumps({
                    "schema_version": 3,
                    "started": "2026-12-23T12:00:00-05:00",
                    "finished": "2026-12-23T12:00:05-05:00",
                    "runner_label": "box",
                    "git": "deadbeef",
                    "results": [
                        {"name": "boot.qemu.wine-7zip", "status": "pass", "seconds": 10.0},
                    ],
                }),
                encoding="utf-8",
            )
            (run_dir / "boot.qemu.wine-7zip.log").write_text(
                "WCOS-WINE: CHECK 7zr-add-extract-verify PASS\n"
                "WCOS-WINE: CHECK binfmt-wine-direct-exec PASS\n",
                encoding="utf-8",
            )

            j1 = subprocess.run(
                [sys.executable, str(GEN_LIST), "--results-dir", str(rdir), "--json"],
                capture_output=True, text=True, check=True,
            )
            j2 = subprocess.run(
                [sys.executable, str(GEN_LIST), "--results-dir", str(rdir), "--json"],
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(j1.stdout, j2.stdout)
            doc = json.loads(j1.stdout)
            self.assertEqual(len(doc["apps"]), 24)
            by_id = {a["id"]: a for a in doc["apps"]}
            self.assertEqual(by_id["7zip-7zr-26.06"]["status"], "pass")
            self.assertFalse(any(a["status"] == "no-check" for a in doc["apps"]))

            m1 = subprocess.run(
                [sys.executable, str(GEN_LIST), "--results-dir", str(rdir)],
                capture_output=True, text=True, check=True,
            )
            m2 = subprocess.run(
                [sys.executable, str(GEN_LIST), "--results-dir", str(rdir)],
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(m1.stdout, m2.stdout)
            self.assertIn("| 7zip-7zr-26.06 |", m1.stdout)

    def test_suite_metadata_and_trend_report_deterministic(self) -> None:
        suite = tomllib.loads(SUITE_TOML.read_text(encoding="utf-8"))
        tests = suite.get("test", [])
        self.assertGreater(len(tests), 20)
        names = [t["name"] for t in tests]
        self.assertEqual(len(names), len(set(names)), "Duplicate test names in suite.toml")
        for t in tests:
            self.assertTrue(t.get("cmd"), f"Missing cmd on {t['name']}")
            self.assertTrue(t.get("tags"), f"Missing tags on {t['name']}")
            if "timeout" in t:
                self.assertGreater(t["timeout"], 0, f"Invalid timeout on {t['name']}")

        phase6_sample = [
            "testing.smoke.suite-lint",
            "testing.ci.phase6-parity-unit",
            "compat.compat-cli-triage-unit",
            "installer.phase6-image-consistency-unit",
        ]
        for name in phase6_sample:
            self.assertIn(name, names, f"Expected Phase 6 test {name} in suite.toml")

        with tempfile.TemporaryDirectory(prefix="wcos-trend-det-") as td:
            rdir = Path(td) / "results"
            for idx, (stamp, st_triage) in enumerate([
                ("20261223-100000-box-aaa1", "pass"),
                ("20261223-110000-box-aaa2", "fail"),
                ("20261223-120000-box-aaa3", "pass"),
            ], start=1):
                rd = rdir / stamp
                rd.mkdir(parents=True)
                (rd / "summary.json").write_text(
                    json.dumps({
                        "schema_version": 3,
                        "started": f"2026-12-23T{9 + idx:02d}:00:00-05:00",
                        "finished": f"2026-12-23T{9 + idx:02d}:00:05-05:00",
                        "runner_label": "box",
                        "results": [
                            {"name": "testing.smoke.suite-lint", "status": "pass", "seconds": 0.08},
                            {"name": "testing.ci.phase6-parity-unit", "status": "pass", "seconds": 0.10},
                            {"name": "compat.compat-cli-triage-unit", "status": st_triage, "seconds": 0.13},
                            {"name": "installer.phase6-image-consistency-unit", "status": "pass", "seconds": 0.35},
                        ],
                    }),
                    encoding="utf-8",
                )

            r1 = subprocess.run(
                [sys.executable, str(TREND_REPORT), "--results-dir", str(rdir), "--format", "json"],
                capture_output=True, text=True, check=True,
            )
            r2 = subprocess.run(
                [sys.executable, str(TREND_REPORT), "--results-dir", str(rdir), "--format", "json"],
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(r1.stdout, r2.stdout)
            rep = json.loads(r1.stdout)
            self.assertEqual(rep["runs_scanned"], 3)
            self.assertEqual(rep["tests_tracked"], 4)
            self.assertEqual(rep["flaky_tests"], ["compat.compat-cli-triage-unit"])

            md1 = subprocess.run(
                [sys.executable, str(TREND_REPORT), "--results-dir", str(rdir), "--format", "md"],
                capture_output=True, text=True, check=True,
            )
            md2 = subprocess.run(
                [sys.executable, str(TREND_REPORT), "--results-dir", str(rdir), "--format", "md"],
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(md1.stdout, md2.stdout)
            self.assertIn("compat.compat-cli-triage-unit", md1.stdout)


if __name__ == "__main__":
    unittest.main()
