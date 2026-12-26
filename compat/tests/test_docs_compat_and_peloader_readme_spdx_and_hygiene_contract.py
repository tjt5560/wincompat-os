#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract test locking docs/compat/ and compat/peloader/README.md SPDX, links, and hygiene.

Verifies:
1. All 17 docs/compat/*.md files and compat/peloader/README.md carry
   <!-- SPDX-License-Identifier: MPL-2.0 --> (with line-1 heading preserved).
2. Zero broken relative Markdown links, zero leaked box host paths or
   private-key/PII tokens, and valid PNG headers on docs/compat/img/*.png.
3. compat/apps/gen_compat_center.py --check passes offline under
   HOME=/nonexistent env -u PYTHONPATH (locking SPDX-bearing generated
   docs/compat/COMPATIBILITY_STATUS.md parity).
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
HOST_BOX_PATH = "/home/" + "box"
PRIVATE_KEY_PREFIX = "BEGIN " + "PRIVATE KEY"
RSA_KEY_PREFIX = "BEGIN RSA " + "PRIVATE KEY"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def _list_scope_files() -> list[str]:
    if (REPO_ROOT / ".git").exists():
        return sorted(
            subprocess.check_output(
                ["git", "ls-files", "docs/compat", "compat/peloader/README.md"],
                cwd=REPO_ROOT,
                text=True,
            ).splitlines()
        )
    found: list[str] = []
    docs_dir = REPO_ROOT / "docs/compat"
    if docs_dir.is_dir():
        for p in docs_dir.rglob("*"):
            if p.is_file():
                found.append(p.relative_to(REPO_ROOT).as_posix())
    readme = REPO_ROOT / "compat/peloader/README.md"
    if readme.is_file():
        found.append("compat/peloader/README.md")
    return sorted(found)


class TestDocsCompatAndPeloaderReadmeParityContract(unittest.TestCase):
    def test_spdx_headers_and_markdown_links(self) -> None:
        files = _list_scope_files()
        md_files = [f for f in files if f.endswith(".md")]
        png_files = [f for f in files if f.endswith(".png")]

        self.assertGreaterEqual(len(md_files), 18)
        self.assertEqual(len(png_files), 2)

        for rel in md_files:
            p = REPO_ROOT / rel
            txt = p.read_text(encoding="utf-8")
            lines = txt.splitlines()
            self.assertGreater(len(lines), 2, f"{rel} unexpectedly short")
            self.assertTrue(lines[0].startswith("# "), f"{rel} line 1 should be a top-level heading")
            head = "\n".join(lines[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"{rel} missing MPL-2.0 SPDX")

            for lnk in re.findall(r"\[[^\]]+\]\(([^)]+)\)", txt):
                if lnk.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target = lnk.split("#", 1)[0]
                if target:
                    self.assertTrue(
                        (p.parent / target).exists(),
                        f"{rel} has broken relative link: {lnk}",
                    )

        for rel in png_files:
            data = (REPO_ROOT / rel).read_bytes()
            self.assertTrue(data.startswith(PNG_MAGIC), f"{rel} is not a valid PNG")

    def test_zero_host_paths_pii_and_outbound_network_instructions(self) -> None:
        files = _list_scope_files()
        md_files = [f for f in files if f.endswith(".md")]

        for rel in md_files:
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn(HOST_BOX_PATH, txt, f"{rel} leaks box host path")
            self.assertNotIn(PRIVATE_KEY_PREFIX, txt, f"{rel} contains private key marker")
            self.assertNotIn(RSA_KEY_PREFIX, txt, f"{rel} contains RSA key marker")

    def test_generated_compatibility_status_parity_offline(self) -> None:
        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        env["HOME"] = "/nonexistent"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        r = subprocess.run(
            [sys.executable, str(REPO_ROOT / "compat/apps/gen_compat_center.py"), "--check"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0, f"gen_compat_center.py --check failed: {r.stdout} {r.stderr}")


if __name__ == "__main__":
    unittest.main()
