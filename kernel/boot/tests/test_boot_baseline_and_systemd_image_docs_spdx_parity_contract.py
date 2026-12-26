#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity & SPDX contract for kernel/boot/, kernel/baseline/, and kernel/systemd-image/*.md."""

from __future__ import annotations

import ast
import os
import py_compile
import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
FORBIDDEN_PY_NET = frozenset({
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "http",
    "ftplib",
    "smtplib",
    "socket",
})
HOST_BOX_RE = re.compile(r"/home/" + r"box\b")
DOC_PII_RE = re.compile(
    r"""(?:/home/(?!wcos-user\b|wcos-app\b|wcos\b)[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[^\s`"']+)"""
)


def _tracked_files() -> list[str]:
    res = subprocess.run(
        ["git", "ls-files", "kernel/boot/", "kernel/baseline/", "kernel/systemd-image/*.md"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    return [f for f in res.stdout.splitlines() if f]


class TestBootBaselineAndSystemdImageDocsSpdxParityContract(unittest.TestCase):
    def test_all_tracked_files_spdx_modes_syntax_and_zero_host_path(self) -> None:
        files = _tracked_files()
        self.assertGreaterEqual(len(files), 55)

        for rel in files:
            p = REPO_ROOT / rel
            txt = p.read_text(encoding="utf-8", errors="replace")
            self.assertIn("SPDX-License-Identifier:", txt[:250], f"{rel}: missing SPDX")
            self.assertIsNone(HOST_BOX_RE.search(txt), f"{rel}: leaked host path")
            if txt.startswith("#!"):
                self.assertTrue(os.access(p, os.X_OK), f"{rel}: shebang file must be 0755")

            if rel.endswith(".py"):
                py_compile.compile(str(p), doraise=True)
                tree = ast.parse(txt, filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for a in node.names:
                            self.assertNotIn(a.name.split(".", 1)[0], FORBIDDEN_PY_NET, rel)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        self.assertNotIn(node.module.split(".", 1)[0], FORBIDDEN_PY_NET, rel)
            elif rel.endswith(".sh") or (
                txt.startswith("#!") and ("/sh" in txt.splitlines()[0] or "bash" in txt.splitlines()[0])
            ):
                shell_bin = "bash" if "bash" in txt.splitlines()[0] else "sh"
                r = subprocess.run([shell_bin, "-n", str(p)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f"{rel}: {shell_bin} -n failed: {r.stderr}")

    def test_markdown_docs_spdx_links_and_privacy_parity(self) -> None:
        md_files = [f for f in _tracked_files() if f.endswith(".md")]
        self.assertGreaterEqual(len(md_files), 8)
        for rel in md_files:
            p = REPO_ROOT / rel
            txt = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:250], f"{rel}: missing MPL-2.0 SPDX")
            self.assertIsNone(DOC_PII_RE.search(txt), f"{rel}: hardcoded user-profile path")
            for link in re.findall(r"\[[^\]]+\]\(([^)]+)\)", txt):
                if link.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target = link.split("#", 1)[0]
                if target:
                    self.assertTrue((p.parent / target).exists(), f"{rel}: broken link {link}")

    def test_boot_and_baseline_offline_invariants(self) -> None:
        for rel in (
            "kernel/boot/run-qemu.sh",
            "kernel/boot/wine-boot-test.sh",
        ):
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("-nic none", txt, f"{rel}: missing -nic none")
            self.assertIn("#gI'", txt, f"{rel}: missing case-insensitive #gI PII scrub")


if __name__ == "__main__":
    unittest.main()
