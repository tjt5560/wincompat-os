#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 contract tests for smoke runners, phase sign-off checkers, and docs linter.

Covers:
  - testing/smoke/smoke.py
  - testing/smoke/trend_report.py
  - testing/smoke/corpus_signoff.py
  - testing/smoke/phase3_signoff_check.py
  - testing/smoke/phase4_signoff_check.py
  - testing/smoke/desktop_reference.sh
  - testing/docs/check_docs_consistency.py
"""

from __future__ import annotations

import ast
import py_compile
import re
import stat
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SMOKE_PY = REPO_ROOT / "testing" / "smoke" / "smoke.py"
TREND_REPORT_PY = REPO_ROOT / "testing" / "smoke" / "trend_report.py"
CORPUS_SIGNOFF_PY = REPO_ROOT / "testing" / "smoke" / "corpus_signoff.py"
PHASE3_SIGNOFF_PY = REPO_ROOT / "testing" / "smoke" / "phase3_signoff_check.py"
PHASE4_SIGNOFF_PY = REPO_ROOT / "testing" / "smoke" / "phase4_signoff_check.py"
DESKTOP_REF_SH = REPO_ROOT / "testing" / "smoke" / "desktop_reference.sh"
DOCS_LINTER_PY = REPO_ROOT / "testing" / "docs" / "check_docs_consistency.py"

PYTHON_TARGETS = (
    SMOKE_PY,
    TREND_REPORT_PY,
    CORPUS_SIGNOFF_PY,
    PHASE3_SIGNOFF_PY,
    PHASE4_SIGNOFF_PY,
    DOCS_LINTER_PY,
)

ALL_TARGETS = (*PYTHON_TARGETS, DESKTOP_REF_SH)

FORBIDDEN_NETWORK_MODULES = frozenset(
    {
        "urllib",
        "urllib3",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "socket",
        "ftplib",
        "smtplib",
        "xmlrpc",
    }
)

VALID_SPDX_RE = re.compile(r"SPDX-License-Identifier:\s*(MPL-2\.0|MIT)\b")
URL_SCHEME_RE = re.compile(r"\bhttps?://", re.IGNORECASE)
NET_CMD_RE = re.compile(r"(?:^|[;&|(\s])(?:curl|wget|nc|ncat|ssh|scp)\b")


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".", 1)[0])
    return roots


class TestSmokeRunnersSignoffChecksAndDocsLinterContract(unittest.TestCase):
    def test_executable_bits_syntax_spdx_and_zero_network_ast(self) -> None:
        this_file = Path(__file__).resolve()
        for path in (*ALL_TARGETS, this_file):
            rel = str(path.relative_to(REPO_ROOT))
            with self.subTest(path=rel):
                self.assertTrue(path.is_file(), f"Missing {rel}")
                self.assertTrue(
                    path.stat().st_mode & stat.S_IXUSR,
                    f"{rel} must be executable",
                )
                head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:6])
                self.assertRegex(head, VALID_SPDX_RE, f"Missing SPDX header in {rel}")

        for py_path in (*PYTHON_TARGETS, this_file):
            rel = str(py_path.relative_to(REPO_ROOT))
            with self.subTest(py=rel):
                py_compile.compile(str(py_path), doraise=True)
                net = _imported_roots(py_path) & FORBIDDEN_NETWORK_MODULES
                if py_path == SMOKE_PY:
                    self.assertEqual(net, {"socket"}, f"Unexpected network imports in {rel}: {net}")
                    smoke_src = py_path.read_text(encoding="utf-8")
                    for bad in ("create_connection", ".connect(", "getaddrinfo", "gethostbyname"):
                        self.assertNotIn(bad, smoke_src, f"smoke.py must not open sockets ({bad})")
                else:
                    self.assertEqual(net, set(), f"Forbidden network imports in {rel}: {net}")

        proc = subprocess.run(
            ["bash", "-n", str(DESKTOP_REF_SH)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(
            "SPDX-License-Identifier: MPL-2.0",
            "\n".join(this_file.read_text(encoding="utf-8").splitlines()[:5]),
        )

    def test_python_cli_help_flags_and_options(self) -> None:
        expected_flags = {
            SMOKE_PY: ("--only", "--require-non-root", "--suite"),
            TREND_REPORT_PY: ("usage:",),
            CORPUS_SIGNOFF_PY: ("usage:",),
            PHASE3_SIGNOFF_PY: ("usage:",),
            PHASE4_SIGNOFF_PY: ("usage:",),
            DOCS_LINTER_PY: ("usage:",),
        }
        for py_path, markers in expected_flags.items():
            rel = str(py_path.relative_to(REPO_ROOT))
            with self.subTest(cli=rel):
                proc = subprocess.run(
                    [sys.executable, str(py_path), "--help"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                combined = (proc.stdout + "\n" + proc.stderr).lower()
                for marker in markers:
                    self.assertIn(
                        marker.lower(),
                        combined,
                        f"{rel} --help missing marker {marker!r}",
                    )

    def test_smoke_and_signoff_check_invariants(self) -> None:
        smoke_text = SMOKE_PY.read_text(encoding="utf-8")
        for marker in ("suite.toml", "--require-non-root", "junit", "results"):
            self.assertIn(marker, smoke_text.lower(), f"smoke.py missing {marker!r}")

        trend_text = TREND_REPORT_PY.read_text(encoding="utf-8")
        for marker in ("criterion2.txt", "signoff-image.txt"):
            self.assertIn(marker, trend_text, f"trend_report.py missing {marker!r}")

        corpus_text = CORPUS_SIGNOFF_PY.read_text(encoding="utf-8")
        self.assertIn("criterion2.txt", corpus_text)

        p3_text = PHASE3_SIGNOFF_PY.read_text(encoding="utf-8")
        self.assertIn("Phase 3", p3_text)

        p4_text = PHASE4_SIGNOFF_PY.read_text(encoding="utf-8")
        self.assertIn("Phase 4", p4_text)

        proc = subprocess.run(
            [sys.executable, str(DOCS_LINTER_PY)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("0 finding(s)", proc.stdout + proc.stderr)

    def test_desktop_reference_shell_script_invariants(self) -> None:
        text = DESKTOP_REF_SH.read_text(encoding="utf-8")
        first_line = text.splitlines()[0]
        self.assertTrue(
            first_line.startswith("#!/usr/bin/env bash") or first_line.startswith("#!/bin/bash"),
            f"Unexpected shebang in desktop_reference.sh: {first_line!r}",
        )
        self.assertIn("pipefail", text)
        self.assertIsNone(
            URL_SCHEME_RE.search(text),
            "desktop_reference.sh must not embed http(s) URLs",
        )
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            self.assertIsNone(
                NET_CMD_RE.search(stripped),
                f"desktop_reference.sh:{lineno} must not invoke network CLI tools",
            )

    def test_zero_secrets_and_zero_pii_across_targets(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "testing" / "privacy"))
        sys.path.insert(0, str(REPO_ROOT / "security" / "scanner-proto"))
        import privacy_lint as pl  # type: ignore
        import secret_leak_audit as sla  # type: ignore

        patterns = pl.load_patterns(REPO_ROOT / "testing" / "privacy" / "patterns.txt")
        for path in ALL_TARGETS:
            rel = str(path.relative_to(REPO_ROOT))
            with self.subTest(path=rel):
                text = path.read_text(encoding="utf-8")
                secret_hits = sla.scan_text_for_secrets(text, rel)
                self.assertEqual(secret_hits, [], f"Secret hits in {rel}: {secret_hits}")
                for label, rx in patterns:
                    m = re.search(rx, text, re.IGNORECASE)
                    self.assertIsNone(m, f"Privacy pattern {label!r} matched in {rel}")


if __name__ == "__main__":
    unittest.main()
