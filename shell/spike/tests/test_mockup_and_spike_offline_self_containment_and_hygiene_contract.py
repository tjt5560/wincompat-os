#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline self-containment, SPDX, and hygiene contract for shell/mockup and shell/spike."""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

MOCKUP_WEB = (
    "shell/mockup/index.html",
    "shell/mockup/shell.css",
    "shell/mockup/shell.js",
)
PY_FILES = (
    "shell/mockup/fonts.py",
    "shell/mockup/screenshot.py",
    "shell/spike/harness/scoring.py",
    "shell/spike/harness/spike_harness.py",
)
SPIKE_DOCS = (
    "shell/spike/README.md",
    "shell/spike/RESULTS.md",
    "shell/spike/RUBRIC.md",
    "shell/spike/TOPLEVELS.md",
)
BUILD_FILES = (
    "shell/spike/gtk/Makefile",
    "shell/spike/qt/CMakeLists.txt",
)
MANUAL_SCORES = "shell/spike/harness/manual_scores.json"

ALL_TARGETS = (*MOCKUP_WEB, *PY_FILES, *SPIKE_DOCS, *BUILD_FILES, MANUAL_SCORES)
EXEC_TARGETS = (
    "shell/mockup/screenshot.py",
    "shell/spike/harness/scoring.py",
    "shell/spike/harness/spike_harness.py",
)

FORBIDDEN_PY_CLIENT_MODULES = {
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "poplib",
    "imaplib",
    "telnetlib",
    "xmlrpc",
    "http.client",
}
FORBIDDEN_WEB_CDN_RE = re.compile(
    r"(fonts\.googleapis|unpkg\.com|jsdelivr\.net|cdnjs\.cloudflare|"
    r"<script[^>]+src=['\"]https?:|<link[^>]+href=['\"]https?:|@import[^;]+https?:)",
    re.IGNORECASE,
)
FORBIDDEN_JS_TELEMETRY_RE = re.compile(
    r"(\bfetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon)",
    re.IGNORECASE,
)


def _no_dup_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k}")
        out[k] = v
    return out


class MockupAndSpikeOfflineSelfContainmentAndHygieneTest(unittest.TestCase):
    """Lock SPDX, modes, syntax/JSON validity, offline self-containment, and zero-PII."""

    def test_spdx_modes_json_and_zero_host_paths(self) -> None:
        raw_ls = subprocess.check_output(
            ["git", "ls-files", "-s", *ALL_TARGETS],
            cwd=REPO_ROOT,
            text=True,
        )
        modes = {}
        for line in raw_ls.splitlines():
            meta, rel = line.split("\t", 1)
            modes[rel] = meta.split()[0]

        self.assertEqual(set(modes.keys()), set(ALL_TARGETS))

        forbidden_home = re.compile(r"/" + r"home/[A-Za-z0-9._-]+")
        forbidden_users = re.compile(r"/" + r"Users/[A-Za-z0-9._-]+")
        forbidden_win = re.compile(r"C:" + r"\\Users\\(?!User\b)[A-Za-z][A-Za-z0-9._-]*")

        for rel in ALL_TARGETS:
            path = REPO_ROOT / rel
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()

            if rel == MANUAL_SCORES:
                parsed = json.loads(text, object_pairs_hook=_no_dup_pairs)
                self.assertIsInstance(parsed, dict)
                self.assertTrue(parsed, "manual_scores.json must not be empty")
            else:
                self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(lines[:5]), f"{rel} missing SPDX")

            if rel in EXEC_TARGETS:
                self.assertTrue(lines and lines[0].startswith("#!"), f"{rel} missing shebang")
                self.assertEqual(modes[rel], "100755", f"{rel} must be 100755")
                self.assertTrue(os.access(path, os.X_OK), f"{rel} not executable on disk")
            else:
                self.assertEqual(modes[rel], "100644", f"{rel} must be 100644")

            if rel in SPIKE_DOCS:
                self.assertTrue(lines[0].startswith("# "), f"{rel} must keep line-1 Markdown heading")

            for pat in (forbidden_home, forbidden_users, forbidden_win):
                self.assertIsNone(pat.search(text), f"{rel} leaks host/personal path")

    def test_python_compile_zero_outbound_clients_and_loopback_only_screenshot(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-W", "error::SyntaxWarning", "-m", "py_compile", *(str(REPO_ROOT / r) for r in PY_FILES)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"py_compile failed: {proc.stderr}")

        for rel in PY_FILES:
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            tree = ast.parse(text, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(alias.name, FORBIDDEN_PY_CLIENT_MODULES, f"{rel} imports {alias.name}")
                        self.assertNotIn(top, FORBIDDEN_PY_CLIENT_MODULES, f"{rel} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(node.module, FORBIDDEN_PY_CLIENT_MODULES, f"{rel} imports {node.module}")
                    self.assertNotIn(top, FORBIDDEN_PY_CLIENT_MODULES, f"{rel} imports {node.module}")

        ss_text = (REPO_ROOT / "shell/mockup/screenshot.py").read_text(encoding="utf-8")
        self.assertIn('"127.0.0.1"', ss_text)
        self.assertIn('startswith(("http://127.0.0.1", "data:"))', ss_text)

    def test_mockup_offline_self_containment_json_rs_and_suite_zero_pythonpath(self) -> None:
        for rel in MOCKUP_WEB:
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIsNone(FORBIDDEN_WEB_CDN_RE.search(text), f"{rel} references external CDN/font/script URL")
            self.assertIsNone(FORBIDDEN_JS_TELEMETRY_RE.search(text), f"{rel} uses JS network/telemetry API")

        self.assertEqual(
            (REPO_ROOT / "shell/native/src/json.rs").read_bytes(),
            (REPO_ROOT / "security/rust-verifier/src/json.rs").read_bytes(),
            "json.rs files diverged",
        )
        suite_text = (REPO_ROOT / "testing/smoke/suite.toml").read_text(encoding="utf-8")
        self.assertNotIn("PYTHONPATH=", suite_text)


if __name__ == "__main__":
    unittest.main()
