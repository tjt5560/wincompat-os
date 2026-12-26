#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity contract for docs/shell/ and shell/spike/results/ artifacts."""

from __future__ import annotations

import json
import re
import struct
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

DOCS_SHELL = (
    "docs/shell/PHASE6_PERF_BUDGET.md",
    "docs/shell/THEME_AUTHORING.md",
)
SPIKE_GITIGNORE = REPO_ROOT / "shell/spike/.gitignore"
SPIKE_RESULT_DIRS = (
    "preliminary-2240",
    "toplevels-20261222",
)

LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")
URL_RE = re.compile(r"https?://", re.IGNORECASE)


def _no_dup_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k}")
        out[k] = v
    return out


class DocsShellAndSpikeResultsArtifactsParityTest(unittest.TestCase):
    """Lock docs/shell SPDX/links/PII, git-ignored spike results, and artifact integrity."""

    def test_docs_shell_spdx_links_zero_urls_and_zero_host_paths(self) -> None:
        raw_ls = subprocess.check_output(
            ["git", "ls-files", "-s", *DOCS_SHELL],
            cwd=REPO_ROOT,
            text=True,
        )
        modes = {}
        for line in raw_ls.splitlines():
            meta, rel = line.split("\t", 1)
            modes[rel] = meta.split()[0]

        self.assertEqual(set(modes.keys()), set(DOCS_SHELL))

        forbidden_home = re.compile(r"/" + r"home/[A-Za-z0-9._-]+")
        forbidden_users = re.compile(r"/" + r"Users/[A-Za-z0-9._-]+")
        forbidden_win = re.compile(r"C:" + r"\\Users\\[A-Za-z][A-Za-z0-9._-]*")

        for rel in DOCS_SHELL:
            path = REPO_ROOT / rel
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertEqual(modes[rel], "100644", f"{rel} must be 100644")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(lines[:5]), f"{rel} missing SPDX")
            self.assertIsNone(URL_RE.search(text), f"{rel} contains external URL")
            for pat in (forbidden_home, forbidden_users, forbidden_win):
                self.assertIsNone(pat.search(text), f"{rel} leaks host/personal path")
            for m in LINK_RE.finditer(text):
                target = m.group(1)
                resolved = (path.parent / target).resolve()
                self.assertTrue(resolved.exists(), f"{rel} has broken link {target}")

    def test_spike_results_gitignored_and_local_artifacts_valid(self) -> None:
        tracked = subprocess.check_output(
            ["git", "ls-files", "shell/spike/results"],
            cwd=REPO_ROOT,
            text=True,
        ).strip()
        self.assertEqual(tracked, "", "shell/spike/results/ must remain untracked/git-ignored")

        gi_lines = [l.strip() for l in SPIKE_GITIGNORE.read_text(encoding="utf-8").splitlines()]
        self.assertIn("results/", gi_lines, "shell/spike/.gitignore must ignore results/")

        results_root = REPO_ROOT / "shell/spike/results"
        for sub in SPIKE_RESULT_DIRS:
            sub_dir = results_root / sub
            if not sub_dir.is_dir():
                continue
            for p in sorted(sub_dir.rglob("*")):
                if not p.is_file():
                    continue
                if p.suffix == ".png":
                    raw = p.read_bytes()
                    self.assertTrue(raw.startswith(b"\x89PNG\r\n\x1a\n"), f"{p.name} bad PNG magic")
                    self.assertEqual(raw[12:16], b"IHDR", f"{p.name} missing IHDR")
                    w, h = struct.unpack(">II", raw[16:24])
                    self.assertGreater(w, 0)
                    self.assertGreater(h, 0)
                    self.assertIn(b"IEND", raw[-16:], f"{p.name} missing IEND")
                elif p.suffix == ".json":
                    txt = p.read_text(encoding="utf-8")
                    json.loads(txt, object_pairs_hook=_no_dup_pairs)
                    self.assertIsNone(URL_RE.search(txt), f"{p.name} contains external URL")
                elif p.suffix in (".log", ".txt"):
                    txt = p.read_text(encoding="utf-8", errors="replace")
                    self.assertIsNone(URL_RE.search(txt), f"{p.name} contains external URL")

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
