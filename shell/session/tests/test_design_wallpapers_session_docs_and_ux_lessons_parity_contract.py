#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity contract for docs/design/, shell/session docs, and OS_UX_LESSONS."""

from __future__ import annotations

import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

MARKDOWN_DOCS = (
    "docs/design/DESKTOP_THEMES.md",
    "shell/session/README.md",
    "docs/research/OS_UX_LESSONS.md",
)
ZERO_URL_DOCS = (
    "docs/design/DESKTOP_THEMES.md",
    "shell/session/README.md",
    "shell/session/app-data-problem.txt",
)
WALLPAPERS = (
    "docs/design/wallpapers/aurora.jpg",
    "docs/design/wallpapers/dusk-ridges.jpg",
    "docs/design/wallpapers/glass-silk.jpg",
)
ALL_TARGET_FILES = (*MARKDOWN_DOCS, "shell/session/app-data-problem.txt", *WALLPAPERS)

LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")
URL_RE = re.compile(r"https?://", re.IGNORECASE)
TELEMETRY_URL_RE = re.compile(
    r"https?://[^\s)]*(analytics|telemetry|doubleclick|googletagmanager|fonts\.googleapis|cdn\.jsdelivr|unpkg\.com)",
    re.IGNORECASE,
)


class DesignWallpapersSessionDocsAndUxLessonsParityTest(unittest.TestCase):
    """Lock docs/design, wallpapers, shell/session docs, and OS_UX_LESSONS invariants."""

    def test_tracked_modes_spdx_links_urls_and_zero_host_paths(self) -> None:
        raw_ls = subprocess.check_output(
            ["git", "ls-files", "-s", *ALL_TARGET_FILES],
            cwd=REPO_ROOT,
            text=True,
        )
        modes = {}
        for line in raw_ls.splitlines():
            meta, rel = line.split("\t", 1)
            modes[rel] = meta.split()[0]

        self.assertEqual(set(modes.keys()), set(ALL_TARGET_FILES))
        for rel in ALL_TARGET_FILES:
            self.assertEqual(modes[rel], "100644", f"{rel} must be 100644")
            p = REPO_ROOT / rel
            self.assertTrue(p.is_file() and not p.is_symlink(), f"{rel} must be a regular file")

        forbidden_home = re.compile(r"/" + r"home/[A-Za-z0-9._-]+")
        forbidden_users = re.compile(r"/" + r"Users/[A-Za-z0-9._-]+")
        forbidden_win = re.compile(r"C:" + r"\\Users\\[A-Za-z][A-Za-z0-9._-]*")
        forbidden_ws = re.compile(r"/" + r"workspace/[A-Za-z0-9._-]+")

        for rel in MARKDOWN_DOCS:
            p = REPO_ROOT / rel
            text = p.read_text(encoding="utf-8")
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                "\n".join(text.splitlines()[:5]),
                f"{rel} missing MPL-2.0 SPDX header",
            )
            self.assertIsNone(TELEMETRY_URL_RE.search(text), f"{rel} has forbidden telemetry/CDN URL")
            for pat in (forbidden_home, forbidden_users, forbidden_win, forbidden_ws):
                self.assertIsNone(pat.search(text), f"{rel} leaks host/personal path")
            for m in LINK_RE.finditer(text):
                target = m.group(1)
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (p.parent / target).resolve()
                self.assertTrue(resolved.exists(), f"{rel} has broken relative link: {target}")

        for rel in ZERO_URL_DOCS:
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIsNone(URL_RE.search(text), f"{rel} must contain zero external URLs")
            for pat in (forbidden_home, forbidden_users, forbidden_win, forbidden_ws):
                self.assertIsNone(pat.search(text), f"{rel} leaks host/personal path")

        problem_txt = (REPO_ROOT / "shell/session/app-data-problem.txt").read_text(encoding="utf-8")
        self.assertIn("WCOS-DATA: ERROR", problem_txt)

    def test_wallpapers_jpeg_integrity_and_zero_strays(self) -> None:
        wp_dir = REPO_ROOT / "docs/design/wallpapers"
        actual = sorted(
            str(p.relative_to(REPO_ROOT))
            for p in wp_dir.iterdir()
            if not p.name.startswith(".")
        )
        self.assertEqual(actual, sorted(WALLPAPERS), "Unexpected or missing files in docs/design/wallpapers/")

        themes_doc = (REPO_ROOT / "docs/design/DESKTOP_THEMES.md").read_text(encoding="utf-8")
        for rel in WALLPAPERS:
            p = REPO_ROOT / rel
            raw = p.read_bytes()
            self.assertGreater(len(raw), 1024, f"{rel} unexpectedly small")
            self.assertEqual(raw[:2], b"\xff\xd8", f"{rel} missing JPEG SOI marker")
            self.assertEqual(raw[-2:], b"\xff\xd9", f"{rel} missing JPEG EOI marker")
        self.assertIn("wallpapers/", themes_doc)
        for theme_name in ("Aurora", "Glass Silk", "Dusk Ridges"):
            self.assertIn(theme_name, themes_doc)

    def test_json_rs_byte_identical_and_suite_zero_pythonpath(self) -> None:
        self.assertEqual(
            (REPO_ROOT / "shell/native/src/json.rs").read_bytes(),
            (REPO_ROOT / "security/rust-verifier/src/json.rs").read_bytes(),
            "json.rs files diverged",
        )
        suite_text = (REPO_ROOT / "testing/smoke/suite.toml").read_text(encoding="utf-8")
        self.assertNotIn("PYTHONPATH=", suite_text)


if __name__ == "__main__":
    unittest.main()
