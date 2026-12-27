#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract test locking compat/peloader/{Makefile,README.md,src/,tools/} and compat/apps/helpers/ hygiene.

Verifies across all 10 tracked files in scope:
1. 100% MPL-2.0 SPDX coverage (line-2 HTML comment preserving line-1 heading in README.md),
   0755 executable mode on shebang scripts, and zero host-path / personal-path / bot-name PII leaks.
2. Clean C syntax via gcc -fsyntax-only -Icompat/peloader/src -Wall -Wextra (when gcc is present)
   for all 4 peloader C sources (loader.c, main.c, pe.c, win32.c), zero network #includes across
   all 7 C/H files (including compat/apps/helpers/wcos-wintext.c), and peloader Makefile build rules.
3. Clean py_compile -W error::SyntaxWarning, zero outbound network imports (AST check), and
   offline --help exit 0 under HOME=/nonexistent env -u PYTHONPATH for corpus_coverage.py.
"""

from __future__ import annotations

import ast
import os
import re
import shutil
import stat
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
HOST_BOX_PATH = "/home/" + "box"
WIN_USERS_PATH = "C:\\Users\\"
FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "http",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "telnetlib",
    "xmlrpc",
}
FORBIDDEN_C_NET_INC = re.compile(
    r'#include\s*[<"]([^>"]*(?:winsock|winhttp|wininet|socket|netinet|arpa|netdb|curl)[^>"]*)[>"]',
    re.I,
)
PII_PATTERNS = (
    re.compile(re.escape(HOST_BOX_PATH), re.I),
    re.compile(r"/Users/[A-Za-z0-9._-]+", re.I),
    re.compile(re.escape(WIN_USERS_PATH) + r"[A-Za-z0-9._-]+", re.I),
    re.compile(r"\b(?:Compat|Kernel|Security|Shell|Test)Bot\b"),
)

EXPECTED_FILES = (
    "compat/apps/helpers/wcos-wintext.c",
    "compat/peloader/Makefile",
    "compat/peloader/README.md",
    "compat/peloader/src/loader.c",
    "compat/peloader/src/main.c",
    "compat/peloader/src/pe.c",
    "compat/peloader/src/pe.h",
    "compat/peloader/src/win32.c",
    "compat/peloader/src/win32.h",
    "compat/peloader/tools/corpus_coverage.py",
)


# Match comments and literals in source order so that, for example, a comment
# marker inside a string does not start a comment.
_C_NONCODE = re.compile(
    r"//(?:\\\n|[^\n])*"
    r"|/\*.*?(?:\*/|\Z)"
    r'|"(?:\\[\s\S]|[^"\\])*"'
    r"|'(?:\\[\s\S]|[^'\\])*'"
    , re.S)


def _c_braces_balanced(text: str) -> bool:
    depth = 0
    for ch in _C_NONCODE.sub(" ", text):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


class TestPeloaderSrcToolsAndAppsHelpersHygieneContract(unittest.TestCase):
    def test_spdx_modes_and_zero_pii_across_all_ten_files(self) -> None:
        if (REPO_ROOT / ".git").exists():
            tracked = tuple(
                sorted(
                    subprocess.check_output(
                        [
                            "git",
                            "ls-files",
                            "compat/peloader/Makefile",
                            "compat/peloader/README.md",
                            "compat/peloader/src",
                            "compat/peloader/tools",
                            "compat/apps/helpers",
                        ],
                        cwd=REPO_ROOT,
                        text=True,
                    ).splitlines()
                )
            )
            self.assertEqual(tracked, EXPECTED_FILES)

        for rel in EXPECTED_FILES:
            p = REPO_ROOT / rel
            self.assertTrue(p.is_file(), f"Missing {rel}")
            txt = p.read_text(encoding="utf-8")
            lines = txt.splitlines()
            head = "\n".join(lines[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"{rel} missing MPL-2.0 SPDX")
            if rel.endswith(".md"):
                self.assertTrue(lines[0].startswith("# "), f"{rel} line 1 must be heading")
                self.assertEqual(lines[1], "<!-- SPDX-License-Identifier: MPL-2.0 -->")
            if lines and lines[0].startswith("#!"):
                mode = stat.S_IMODE(p.lstat().st_mode)
                self.assertEqual(mode & 0o111, 0o111, f"{rel} shebang file not executable ({oct(mode)})")
            for pat in PII_PATTERNS:
                self.assertIsNone(pat.search(txt), f"{rel} matched forbidden PII/host pattern {pat.pattern}")

    def test_c_brace_check_ignores_literals_and_detects_imbalance(self) -> None:
        balanced = [
            "int f(void) { char c = '{'; return c; }",
            'void f(void) { puts("}}{{\\"{"); }',
            "/* { */ int f(void) { // }\n return 0; }",
            r"""int f(void) { char a = '\''; char b = '\\'; return a + b; }""",
            'int f(void) { puts("/*"); return 0; } // "',
        ]
        for text in balanced:
            with self.subTest(text=text):
                self.assertTrue(_c_braces_balanced(text))
        unbalanced = [
            "int f(void) { char c = '}';",
            "int f(void) { } }",
            "} int f(void) {",
            'int f(void) { puts("}");',
            "int f(void) { /* } */",
            "int f(void) { // }\n",
        ]
        for text in unbalanced:
            with self.subTest(text=text):
                self.assertFalse(_c_braces_balanced(text))

    def test_c_sources_headers_and_makefile_clean_room_and_syntax(self) -> None:
        c_and_h = [f for f in EXPECTED_FILES if f.endswith((".c", ".h"))]
        self.assertEqual(len(c_and_h), 7)
        for rel in c_and_h:
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertEqual(FORBIDDEN_C_NET_INC.findall(txt), [], f"{rel} includes network header")
            self.assertTrue(_c_braces_balanced(txt), f"{rel} has unbalanced braces")

        if shutil.which("gcc"):
            for rel in (
                "compat/peloader/src/loader.c",
                "compat/peloader/src/main.c",
                "compat/peloader/src/pe.c",
                "compat/peloader/src/win32.c",
            ):
                subprocess.run(
                    [
                        "gcc",
                        "-fsyntax-only",
                        "-Icompat/peloader/src",
                        "-Wall",
                        "-Wextra",
                        str(REPO_ROOT / rel),
                    ],
                    cwd=REPO_ROOT,
                    check=True,
                )

        mk = (REPO_ROOT / "compat/peloader/Makefile").read_text(encoding="utf-8")
        for token in ("src/main.c", "src/pe.c", "src/loader.c", "src/win32.c"):
            self.assertIn(token, mk, f"compat/peloader/Makefile missing {token}")

    def test_corpus_coverage_py_syntax_zero_network_and_offline_help(self) -> None:
        rel = "compat/peloader/tools/corpus_coverage.py"
        p = REPO_ROOT / rel
        txt = p.read_text(encoding="utf-8")
        subprocess.run(
            [sys.executable, "-W", "error::SyntaxWarning", "-m", "py_compile", str(p)],
            check=True,
        )
        tree = ast.parse(txt, filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)

        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"
        r = subprocess.run(
            [sys.executable, str(p), "--help"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("usage:", r.stdout.lower())


if __name__ == "__main__":
    unittest.main()
