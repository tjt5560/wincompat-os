# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only public-push & repo-hygiene preflight contract tests.

Verifies the pre-push safeguards for tjt5560/wincompat-os:
- privacy_lint.py and check_change_ships_test.py CLI contracts and clean HEAD runs,
- docs/JOURNAL.md structure and UTF-8/privacy hygiene,
- zero tracked oversized binaries (> 2 MiB) or stray disk/fuzz/result artifacts,
- .gitignore coverage for testing/results/, *.iso, *.img, and *.qcow2.
"""

from __future__ import annotations

import ast
import re
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
MAX_TRACKED_BYTES = 2 * 1024 * 1024

FORBIDDEN_TRACKED_SUFFIXES = (".iso", ".img", ".qcow2", ".vmdk", ".vdi")
FORBIDDEN_TRACKED_PREFIXES = ("testing/results/",)
FORBIDDEN_BASENAME_RE = re.compile(r"^(slow-unit|crash|timeout)-[0-9a-f]{16,}$")

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "requests", "httpx", "aiohttp", "socket", "ftplib", "smtplib", "ssl", "xmlrpc"}
)


class PublicPushRepoHygienePreflightContractTests(unittest.TestCase):
    def test_privacy_lint_and_change_ships_test_cli_contracts(self) -> None:
        privacy = REPO_ROOT / "testing" / "privacy" / "privacy_lint.py"
        ships = REPO_ROOT / "testing" / "ci" / "check_change_ships_test.py"
        self.assertTrue(privacy.is_file())
        self.assertTrue(ships.is_file())

        for script in (privacy, ships):
            h = subprocess.run(
                [sys.executable, str(script), "--help"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(h.returncode, 0, f"{script.name} --help failed: {h.stderr}")

        p_run = subprocess.run(
            [sys.executable, str(privacy), "--no-gitleaks", "--rev", "HEAD"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(p_run.returncode, 0, f"privacy_lint HEAD failed: {p_run.stdout}\n{p_run.stderr}")
        self.assertIn("privacy-lint: OK", p_run.stdout)

        s_run = subprocess.run(
            [sys.executable, str(ships), "--base", "HEAD~1", "--head", "HEAD", "--per-commit"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(s_run.returncode, 0, f"check_change_ships_test HEAD~1..HEAD failed: {s_run.stdout}\n{s_run.stderr}")
        self.assertIn("check_change_ships_test: OK", s_run.stdout)

    def test_journal_format_and_privacy_hygiene(self) -> None:
        journal = REPO_ROOT / "docs" / "JOURNAL.md"
        self.assertTrue(journal.is_file())
        text = journal.read_text(encoding="utf-8")
        self.assertTrue(text.strip())
        self.assertRegex(text, r"(?m)^## \d{4}-\d{2}-\d{2}\b")
        self.assertRegex(text, r"(?m)^- ")
        self.assertNotIn("\x00", text)
        self.assertNotIn("C:\\Users\\", text)
        self.assertNotRegex(text, r"(?i)/home/[a-z0-9._-]+/")

    def test_zero_tracked_oversized_binaries_or_stray_artifacts(self) -> None:
        ls = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            timeout=20,
            check=True,
        )
        files = [f for f in ls.stdout.decode("utf-8").split("\x00") if f]
        self.assertGreater(len(files), 100)

        oversized: list[tuple[str, int]] = []
        stray: list[str] = []
        for rel in files:
            low = rel.lower()
            base = Path(rel).name
            if low.endswith(FORBIDDEN_TRACKED_SUFFIXES) or rel.startswith(FORBIDDEN_TRACKED_PREFIXES):
                stray.append(rel)
            if FORBIDDEN_BASENAME_RE.match(base):
                stray.append(rel)
            full = REPO_ROOT / rel
            if full.is_file():
                sz = full.stat().st_size
                if sz > MAX_TRACKED_BYTES:
                    oversized.append((rel, sz))

        self.assertEqual(stray, [], f"Forbidden tracked artifacts found: {stray}")
        self.assertEqual(oversized, [], f"Tracked files > {MAX_TRACKED_BYTES} bytes: {oversized}")

    def test_gitignore_covers_results_and_disk_images(self) -> None:
        gi = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
        for pat in ("testing/results/", "*.iso", "*.img", "*.qcow2"):
            self.assertIn(pat, gi, f"Missing {pat!r} in .gitignore")

        for probe in ("testing/results/probe.log", "probe.iso", "probe.img", "probe.qcow2"):
            chk = subprocess.run(
                ["git", "check-ignore", "-q", probe],
                cwd=str(REPO_ROOT),
                capture_output=True,
                timeout=10,
            )
            self.assertEqual(chk.returncode, 0, f".gitignore does not ignore {probe!r}")

    def test_zero_network_imports(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=str(Path(__file__)))
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".")[0])
        self.assertEqual(roots & FORBIDDEN_NET_MODULES, set())


if __name__ == "__main__":
    unittest.main()
