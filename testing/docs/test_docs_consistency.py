#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Tests for testing/docs/check_docs_consistency.py, on throwaway document trees.

Run: python3 -m unittest discover -s testing/docs -p 'test_*.py'
"""
from __future__ import annotations

import importlib.util
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
spec = importlib.util.spec_from_file_location("check_docs_consistency", HERE / "check_docs_consistency.py")
cdc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cdc)


def note(i: str, title: str, status: str = "accepted") -> str:
    return (f"# {i}: {title}\n\n- id: {i}\n- date: 2026-12-15\n- owner: Coordinator\n"
            f"- status: {status}\n\n## Decision\nSomething.\n")


class Tree(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel: str, text: str) -> None:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def checks(self) -> list[str]:
        return [c for c, _, _ in cdc.run(self.root)]

    def decisions(self, items: list[tuple[str, str, str, str]], index_rows: list[str] | None = None):
        rows = []
        for i, slug, title, st in items:
            self.write(f"docs/decisions/{i}-{slug}.md", note(i, title, st))
            rows.append(f"| [{i}]({i}-{slug}.md) | {title} | 2026-12-15 | Coordinator | {st} |")
        self.write("docs/decisions/README.md", "# Decision notes\n\n" + "\n".join(index_rows or rows) + "\n")


class RemoteTests(Tree):
    def test_no_remote_claim_with_ci_is_flagged(self):
        self.write(".github/workflows/ci.yml", "name: ci\n")
        self.write("docs/OLD.md", "There is no git remote yet, so no CI.\n")
        self.assertIn("remote-but-ci", self.checks())

    def test_resolved_and_private_repo_wording_is_not_flagged(self):
        self.write(".github/workflows/ci.yml", "name: ci\n")
        self.write("docs/A.md", "**No git remote / CI host**: resolved 2026-12-15.\n")
        self.write("docs/B.md", "The private repo stays local with no remote.\n")
        self.write("docs/C.md", "Fixed the outdated \"no remote yet\" line.\n")
        self.assertNotIn("remote-but-ci", self.checks())

    def test_no_ci_workflow_means_no_finding(self):
        self.write("docs/OLD.md", "There is no git remote yet.\n")
        self.assertNotIn("remote-but-ci", self.checks())


class DecisionTests(Tree):
    def test_consistent_notes_have_no_findings(self):
        self.decisions([("D-0001", "a", "Alpha", "accepted"),
                        ("D-0002", "b", "Beta", "superseded by D-0001")])
        self.assertEqual(self.checks(), [])

    def test_missing_field_and_bad_status(self):
        self.decisions([("D-0001", "a", "Alpha", "accepted")])
        self.write("docs/decisions/D-0002-b.md", "# D-0002: Beta\n\n- id: D-0002\n- status: maybe\n")
        c = self.checks()
        self.assertIn("decision-fields", c)

    def test_superseded_without_replacement(self):
        self.decisions([("D-0001", "a", "Alpha", "superseded")])
        self.assertIn("decision-supersede", self.checks())

    def test_superseded_by_missing_note(self):
        self.decisions([("D-0001", "a", "Alpha", "superseded by D-0009")])
        self.assertIn("decision-supersede", self.checks())

    def test_superseded_by_superseded_note(self):
        self.decisions([("D-0001", "a", "Alpha", "superseded by D-0002"),
                        ("D-0002", "b", "Beta", "superseded by D-0003"),
                        ("D-0003", "c", "Gamma", "accepted")])
        self.assertIn("decision-supersede", self.checks())

    def test_duplicate_accepted_titles(self):
        self.decisions([("D-0001", "a", "Same title", "accepted"),
                        ("D-0002", "b", "Same title", "accepted")])
        self.assertIn("decision-duplicate", self.checks())

    def test_index_out_of_step(self):
        self.decisions([("D-0001", "a", "Alpha", "accepted")],
                       index_rows=["| [D-0001](D-0001-a.md) | Alpha | 2026-12-15 | Coordinator | superseded |",
                                   "| [D-0007](D-0007-x.md) | Gone | 2026-12-15 | Coordinator | accepted |"])
        self.assertEqual(self.checks().count("decision-index"), 2)

    def test_broken_link(self):
        self.write("docs/contracts/README.md", "See [missing](nope.md).\n")
        self.assertIn("broken-link", self.checks())


class RepoTests(unittest.TestCase):
    def test_real_repo_runs_and_is_advisory(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cdc.main(["--repo", str(ROOT)])
        self.assertEqual(rc, 0)
        self.assertIn("docs-consistency:", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
