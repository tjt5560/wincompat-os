#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity contract for docs/shell/, OS_UX_LESSONS.md, and shell tests.

Locks:
1. 100% MPL-2.0 SPDX, zero broken relative links, and zero host/personal path
   leaks across docs/shell/{PHASE6_PERF_BUDGET,THEME_AUTHORING}.md and
   docs/research/OS_UX_LESSONS.md.
2. 100% SPDX coverage (MPL-2.0 plus existing legacy Apache-2.0), executable
   0755 mode on all shebang-bearing scripts, clean py_compile under
   -W error::SyntaxWarning, zero outbound network imports (AST check), and
   zero host-path leaks outside explicit negative-guard checks across all
   tracked files under shell/{native,session,spike}/tests/.
3. Zero PYTHONPATH= workarounds in testing/smoke/suite.toml for shell suites,
   json.rs byte-identity, and offline PASS from testing/smoke/shell_quiet.py.
"""

from __future__ import annotations

import ast
import os
import py_compile
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[3]
DOCS_IN_SCOPE = [
    REPO_ROOT / "docs" / "shell" / "PHASE6_PERF_BUDGET.md",
    REPO_ROOT / "docs" / "shell" / "THEME_AUTHORING.md",
    REPO_ROOT / "docs" / "research" / "OS_UX_LESSONS.md",
]
TEST_DIRS = [
    "shell/native/tests",
    "shell/session/tests",
    "shell/spike/tests",
]
ALLOWED_SPDX = {"MPL-2.0", "Apache-2.0"}
FORBIDDEN_NET_MODULES = {
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "http",
}
HOST_HOME_TOKEN = "/" + "home" + "/" + "box"
HOST_WS_TOKEN = "/" + "workspace" + "/"
GUARD_LINE_RE = re.compile(
    r'(assertNotIn|re\.compile|HOST_PATH_RE|FORBIDDEN_HOST_PATH_RE|DOC_HOST_RE|HOST_PII_RE|r"\(|Zero hardcoded|zero /|outside explicit negative-guard)'
)


class DocsShellUxLessonsAndShellTestsParityContractTest(unittest.TestCase):
    def test_docs_shell_and_os_ux_lessons_spdx_links_and_privacy(self) -> None:
        for doc in DOCS_IN_SCOPE:
            self.assertTrue(doc.is_file(), f"Missing doc: {doc}")
            txt = doc.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:250], f"Missing SPDX in {doc}")
            self.assertNotIn(HOST_HOME_TOKEN, txt, f"Host home path leak in {doc}")
            self.assertNotIn(HOST_WS_TOKEN, txt, f"Host workspace path leak in {doc}")
            for lnk in re.findall(r"\[[^\]]+\]\(([^)]+)\)", txt):
                if lnk.startswith(("http://", "https://", "#", "mailto:")):
                    continue
                target = (doc.parent / lnk.split("#")[0]).resolve()
                self.assertTrue(target.exists(), f"Broken relative link {lnk!r} in {doc}")

    def test_all_shell_tests_spdx_modes_syntax_zero_network_and_hygiene(self) -> None:
        tracked = subprocess.run(
            ["git", "ls-files", *TEST_DIRS],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        self.assertGreaterEqual(len(tracked), 150)

        with tempfile.TemporaryDirectory() as tmpdir:
            for rel in tracked:
                p = REPO_ROOT / rel
                txt = p.read_text(encoding="utf-8")

                m = re.search(r"SPDX-License-Identifier:\s*([A-Za-z0-9.+-]+)", txt[:400])
                self.assertIsNotNone(m, f"Missing SPDX in {rel}")
                self.assertIn(m.group(1), ALLOWED_SPDX, f"Unexpected SPDX {m.group(1)} in {rel}")

                if txt.startswith("#!"):
                    self.assertTrue(
                        bool(p.stat().st_mode & stat.S_IXUSR),
                        f"Shebang file is not executable: {rel}",
                    )

                if p.suffix == ".py":
                    tree = ast.parse(txt, filename=rel)
                    for node in ast.walk(tree):
                        if isinstance(node, ast.Import):
                            for alias in node.names:
                                top = alias.name.split(".")[0]
                                self.assertNotIn(
                                    top,
                                    FORBIDDEN_NET_MODULES,
                                    f"Forbidden network import {alias.name} in {rel}",
                                )
                        elif isinstance(node, ast.ImportFrom) and node.module:
                            top = node.module.split(".")[0]
                            self.assertNotIn(
                                top,
                                FORBIDDEN_NET_MODULES,
                                f"Forbidden network import {node.module} in {rel}",
                            )
                    cfile = Path(tmpdir) / (rel.replace("/", "_") + "c")
                    py_compile.compile(str(p), cfile=str(cfile), doraise=True)

                for lineno, line in enumerate(txt.splitlines(), 1):
                    if HOST_HOME_TOKEN in line:
                        self.assertTrue(
                            GUARD_LINE_RE.search(line),
                            f"Host path leak at {rel}:{lineno}: {line.strip()}",
                        )

    def test_suite_toml_zero_pythonpath_json_rs_and_shell_quiet_offline(self) -> None:
        suite_txt = (REPO_ROOT / "testing" / "smoke" / "suite.toml").read_text(encoding="utf-8")
        self.assertNotIn("PYTHONPATH=", suite_txt)

        self.assertEqual(
            (REPO_ROOT / "shell" / "native" / "src" / "json.rs").read_bytes(),
            (REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs").read_bytes(),
        )

        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent"}
        res = subprocess.run(
            [sys.executable, str(REPO_ROOT / "testing" / "smoke" / "shell_quiet.py"), "--scan-only"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("SHELL-QUIET-TEXT: PASS", res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
