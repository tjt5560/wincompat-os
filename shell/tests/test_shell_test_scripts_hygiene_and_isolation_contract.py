#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root hygiene, SPDX, mode, and temp-dir isolation contract test
covering all test scripts under shell/tests/ and shell/native/tests/.
"""

from __future__ import annotations

import ast
import os
import pathlib
import py_compile
import re
import stat
import tempfile
import unittest


REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
TEST_ROOTS = (
    REPO_ROOT / "shell" / "tests",
    REPO_ROOT / "shell" / "native" / "tests",
)
SUITE_TOML = REPO_ROOT / "testing" / "smoke" / "suite.toml"

FORBIDDEN_NET_IMPORTS = frozenset(
    {"urllib", "http", "socket", "requests", "httpx", "aiohttp", "ftplib", "smtplib", "ssl"}
)

FORBIDDEN_HOST_TOKENS = (
    "/" + "home/box",
    "/" + "workspace/wincompat-os",
    "/" + "root/wcos",
    "C:\\" + "WCOS-VM",
)

HARDCODED_TMP_RE = re.compile(r"""['"]/tmp/[A-Za-z0-9._-]+""")


def _iter_test_files() -> list[pathlib.Path]:
    found: list[pathlib.Path] = []
    for root in TEST_ROOTS:
        if root.exists():
            for p in sorted(root.rglob("*")):
                if p.is_file() and "__pycache__" not in p.parts:
                    found.append(p)
    return found


class ShellTestScriptsHygieneAndIsolationTests(unittest.TestCase):
    def test_executable_mode_shebang_and_spdx_headers(self) -> None:
        files = _iter_test_files()
        py_files = [p for p in files if p.suffix == ".py"]
        self.assertGreaterEqual(len(py_files), 150, "expected >=150 shell Python test scripts")

        for p in files:
            rel = p.relative_to(REPO_ROOT).as_posix()
            st = p.lstat()
            self.assertFalse(stat.S_ISLNK(st.st_mode), f"{rel} must not be a symlink")
            self.assertTrue(stat.S_ISREG(st.st_mode), f"{rel} must be a regular file")
            src = p.read_text(encoding="utf-8")
            lines = src.splitlines()
            head = "\n".join(lines[:5])
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                head,
                f"{rel} must carry MPL-2.0 SPDX header in top 5 lines",
            )
            if p.suffix == ".py" and p.name != "__init__.py":
                mode = stat.S_IMODE(st.st_mode)
                self.assertEqual(mode, 0o755, f"{rel} must have mode 0755 (got {oct(mode)})")
                self.assertTrue(
                    lines and lines[0].startswith("#!/usr/bin/env python3"),
                    f"{rel} must start with #!/usr/bin/env python3",
                )

        shell_json = (REPO_ROOT / "shell/native/src/json.rs").read_bytes()
        sec_json = (REPO_ROOT / "security/rust-verifier/src/json.rs").read_bytes()
        self.assertEqual(shell_json, sec_json, "shell and security json.rs must remain byte-identical")

    def test_zero_network_imports_and_zero_pythonpath_requirements(self) -> None:
        for p in _iter_test_files():
            if p.suffix != ".py":
                continue
            rel = p.relative_to(REPO_ROOT).as_posix()
            src = p.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"{rel} imports network module {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"{rel} imports network module {node.module}")
                elif isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
                            if target.slice.value == "PYTHONPATH":
                                self.fail(f"{rel} must not set PYTHONPATH")

        suite_text = SUITE_TOML.read_text(encoding="utf-8")
        for line in suite_text.splitlines():
            if "PYTHONPATH=" in line and ("shell/tests/" in line or "shell/native/tests/" in line):
                self.fail(f"suite.toml must not require PYTHONPATH for shell tests: {line.strip()}")

    def test_zero_hardcoded_host_paths_and_clean_temp_isolation(self) -> None:
        for p in _iter_test_files():
            rel = p.relative_to(REPO_ROOT).as_posix()
            src = p.read_text(encoding="utf-8")
            for tok in FORBIDDEN_HOST_TOKENS:
                self.assertNotIn(tok, src, f"{rel} contains hardcoded host path token {tok!r}")
            if p.suffix != ".py":
                continue
            for idx, line in enumerate(src.splitlines(), 1):
                if HARDCODED_TMP_RE.search(line):
                    self.fail(f"{rel}:{idx} uses hardcoded /tmp path instead of tempfile: {line.strip()}")
            tree = ast.parse(src, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.fail(f"{rel}:{node.lineno} passes shell=True to a call")
            if "tempfile.mkdtemp(" in src:
                self.assertIn("rmtree", src, f"{rel} calls tempfile.mkdtemp without rmtree cleanup")

    def test_shell_tests_compile_cleanly_into_tempdir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for p in sorted((REPO_ROOT / "shell" / "tests").glob("*.py")):
                cfile = os.path.join(td, p.stem + ".pyc")
                py_compile.compile(str(p), cfile=cfile, doraise=True)
                self.assertTrue(os.path.isfile(cfile))


if __name__ == "__main__":
    unittest.main()
