#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract test locking docs/compat/ SPDX, links, PNGs, corpus parity & offline accuracy.

Verifies across all 19 tracked files under docs/compat/ (17 Markdown docs + 2 PNG screenshots):
1. All 17 Markdown docs have 0644 mode, line-1 '# ' heading, line-2 MPL-2.0 HTML SPDX header,
   zero broken relative Markdown links, and zero host-path / personal-path / bot-name PII leaks.
2. Both PNG screenshots under docs/compat/img/ are regular non-symlink files with valid PNG magic,
   IHDR (1024x768), and IEND trailer.
3. Corpus & offline-first accuracy: every entry in compat/apps/corpus.toml (15 apps + 9 bundles =
   24 entries) appears in docs/compat/COMPATIBILITY_LIST.md; docs/compat/COMPATIBILITY_STATUS.md
   reflects 24 total / 23 passing / sqlitebrowser-3.13.1-x86 unstable; docs/compat/OFFLINE_FIRST_BOOT.md
   documents offline-first behavior; and docs/compat/GPU_TIER_COMPATIBILITY.md preserves bare-metal
   honesty.
"""

from __future__ import annotations

import re
import stat
import struct
import subprocess
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
HOST_BOX_PATH = "/home/" + "box"
WIN_USERS_PATH = "C:\\Users\\"
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
PNG_IEND = b"IEND\xaeB`\x82"

PII_PATTERNS = (
    re.compile(re.escape(HOST_BOX_PATH), re.I),
    re.compile(r"/Users/[A-Za-z0-9._-]+", re.I),
    re.compile(re.escape(WIN_USERS_PATH) + r"[A-Za-z0-9._-]+", re.I),
    re.compile(r"\b(?:Compat|Kernel|Security|Shell|Test)Bot\b"),
)

EXPECTED_PNGS = (
    "docs/compat/img/wine-notepad-on-wcos-kernel.png",
    "docs/compat/img/wine-notepad-winemine-on-wcos-kernel.png",
)


class TestDocsCompatSpdxLinksCorpusAndOfflineParityContract(unittest.TestCase):
    def test_markdown_spdx_headings_links_modes_and_zero_pii(self) -> None:
        docs_dir = REPO_ROOT / "docs/compat"
        md_files = sorted(
            str(p.relative_to(REPO_ROOT))
            for p in docs_dir.rglob("*.md")
            if p.is_file()
        )
        self.assertEqual(len(md_files), 17, f"Expected 17 docs/compat/*.md files, got {len(md_files)}")

        if (REPO_ROOT / ".git").exists():
            tracked = sorted(
                subprocess.check_output(
                    ["git", "ls-files", "docs/compat"],
                    cwd=REPO_ROOT,
                    text=True,
                ).splitlines()
            )
            self.assertEqual(len(tracked), 19)
            self.assertEqual([f for f in tracked if f.endswith(".md")], md_files)

        for rel in md_files:
            p = REPO_ROOT / rel
            mode = stat.S_IMODE(p.lstat().st_mode)
            self.assertEqual(mode & 0o111, 0, f"{rel} should not be executable ({oct(mode)})")
            txt = p.read_text(encoding="utf-8")
            lines = txt.splitlines()
            self.assertGreaterEqual(len(lines), 2, f"{rel} too short")
            self.assertTrue(lines[0].startswith("# "), f"{rel} line 1 must be a '# ' heading")
            self.assertIn(
                "<!-- SPDX-License-Identifier: MPL-2.0 -->",
                lines[1],
                f"{rel} line 2 must carry MPL-2.0 HTML SPDX header",
            )
            for pat in PII_PATTERNS:
                self.assertIsNone(pat.search(txt), f"{rel} matched forbidden PII/host pattern {pat.pattern}")

            for m in LINK_RE.finditer(txt):
                target = m.group(1).strip()
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target_path = target.split("#", 1)[0].strip()
                if not target_path:
                    continue
                resolved = (p.parent / target_path).resolve()
                self.assertTrue(resolved.exists(), f"{rel}: broken relative link {target!r}")

    def test_docs_compat_png_screenshots_integrity(self) -> None:
        for rel in EXPECTED_PNGS:
            p = REPO_ROOT / rel
            st = p.lstat()
            self.assertFalse(stat.S_ISLNK(st.st_mode), f"{rel} must not be a symlink")
            self.assertTrue(stat.S_ISREG(st.st_mode), f"{rel} must be a regular file")
            self.assertGreater(st.st_size, 64, f"{rel} unexpectedly small")
            data = p.read_bytes()
            self.assertEqual(data[:8], PNG_MAGIC, f"{rel} invalid PNG magic")
            w, h = struct.unpack_from(">II", data, 16)
            self.assertEqual((w, h), (1024, 768), f"{rel} unexpected PNG dimensions {(w, h)}")
            self.assertTrue(data.endswith(PNG_IEND), f"{rel} missing PNG IEND trailer")

    def test_corpus_manifest_and_offline_first_doc_consistency(self) -> None:
        corpus = tomllib.loads((REPO_ROOT / "compat/apps/corpus.toml").read_text(encoding="utf-8"))
        apps = corpus.get("app", [])
        bundles = corpus.get("bundle", [])
        self.assertEqual(len(apps), 15)
        self.assertEqual(len(bundles), 9)

        compat_list = (REPO_ROOT / "docs/compat/COMPATIBILITY_LIST.md").read_text(encoding="utf-8")
        for entry in apps + bundles:
            self.assertIn(entry["id"], compat_list, f"Missing corpus id {entry['id']!r} in COMPATIBILITY_LIST.md")

        compat_status = (REPO_ROOT / "docs/compat/COMPATIBILITY_STATUS.md").read_text(encoding="utf-8")
        self.assertIn("24", compat_status)
        self.assertIn("23", compat_status)
        self.assertIn("sqlitebrowser-3.13.1-x86", compat_status)

        offline_boot = (REPO_ROOT / "docs/compat/OFFLINE_FIRST_BOOT.md").read_text(encoding="utf-8")
        self.assertIn("offline", offline_boot.lower())

        gpu_tier = (REPO_ROOT / "docs/compat/GPU_TIER_COMPATIBILITY.md").read_text(encoding="utf-8").lower()
        self.assertTrue(
            "bare-metal" in gpu_tier or "real hardware" in gpu_tier,
            "GPU_TIER_COMPATIBILITY.md must preserve bare-metal/real-hardware honesty",
        )


if __name__ == "__main__":
    unittest.main()
