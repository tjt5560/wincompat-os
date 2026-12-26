#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract guard for testing/hooks/, testing/rust/deny.toml, and testing/preview/."""

from __future__ import annotations

import ast
import py_compile
import re
import stat
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
HOOKS_DIR = REPO_ROOT / "testing/hooks"
DENY_TOML = REPO_ROOT / "testing/rust/deny.toml"
PREVIEW_DIR = REPO_ROOT / "testing/preview"

AUDITED_FILES = (
    "testing/hooks/README.md",
    "testing/hooks/commit-msg",
    "testing/hooks/commit_guard.py",
    "testing/hooks/pre-commit",
    "testing/hooks/pre-merge-commit",
    "testing/hooks/test_hooks.py",
    "testing/rust/deny.toml",
    "testing/preview/check_image_contents.py",
    "testing/preview/test_broker_install.py",
    "testing/preview/test_check_image_contents.py",
)

SHELL_HOOKS = (
    "testing/hooks/commit-msg",
    "testing/hooks/pre-commit",
    "testing/hooks/pre-merge-commit",
)

PYTHON_FILES = (
    "testing/hooks/commit_guard.py",
    "testing/hooks/test_hooks.py",
    "testing/preview/check_image_contents.py",
    "testing/preview/test_broker_install.py",
    "testing/preview/test_check_image_contents.py",
)

HOST_PATH_RE = re.compile(
    r"(?:"
    + "/" + "home/" + r"[a-zA-Z0-9._-]+"
    + r"|" + "/" + "Users/" + r"[a-zA-Z0-9._-]+"
    + r"|" + r"[A-Za-z]:\\" + "Users" + r"\\"
    + r"|" + r"[A-Za-z]:/" + "Users/"
    + r")"
)
FORBIDDEN_NET_IMPORTS = frozenset(
    {"urllib", "urllib3", "requests", "httpx", "aiohttp", "http", "socket", "ftplib", "smtplib"}
)
FORBIDDEN_DENY_LICENSES = frozenset({"GPL-2.0", "GPL-3.0", "AGPL-3.0", "SSPL-1.0", "LGPL-3.0"})


class HooksRustDenyAndPreviewParityContractTest(unittest.TestCase):
    def test_spdx_executable_modes_syntax_and_zero_host_paths(self) -> None:
        for rel in AUDITED_FILES:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"Missing audited file {rel}")
            raw = path.read_text(encoding="utf-8")
            lines = raw.splitlines()
            self.assertTrue(
                any("SPDX-License-Identifier: MPL-2.0" in ln or "SPDX-License-Identifier: MIT" in ln for ln in lines[:5]),
                f"{rel} missing MPL-2.0/MIT SPDX header",
            )
            self.assertIsNone(HOST_PATH_RE.search(raw), f"Host path leak in {rel}")
            if lines and lines[0].startswith("#!"):
                mode = stat.S_IMODE(path.stat().st_mode)
                self.assertTrue(mode & 0o111, f"Shebang file {rel} must be executable (0755), got {oct(mode)}")

        for rel in SHELL_HOOKS:
            res = subprocess.run(
                ["sh", "-n", str(REPO_ROOT / rel)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"sh -n failed on {rel}: {res.stderr}")

        with tempfile.TemporaryDirectory() as tmp:
            for rel in PYTHON_FILES:
                path = REPO_ROOT / rel
                cfile = Path(tmp) / (path.stem + ".pyc")
                py_compile.compile(str(path), cfile=str(cfile), doraise=True)
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS, rel)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS, rel)

    def test_git_hooks_dco_and_privacy_guard_invariants(self) -> None:
        commit_msg = (HOOKS_DIR / "commit-msg").read_text(encoding="utf-8")
        pre_commit = (HOOKS_DIR / "pre-commit").read_text(encoding="utf-8")
        pre_merge = (HOOKS_DIR / "pre-merge-commit").read_text(encoding="utf-8")
        guard = (HOOKS_DIR / "commit_guard.py").read_text(encoding="utf-8")

        self.assertIn("commit_guard.py", commit_msg)
        self.assertIn("privacy_lint.py", pre_commit)
        self.assertIn("pre-commit", pre_merge)
        self.assertIn("check_change_ships_test.py", guard)
        self.assertIn("No-Test:", guard)

    def test_rust_deny_toml_valid_and_copyleft_free(self) -> None:
        data = tomllib.loads(DENY_TOML.read_text(encoding="utf-8"))
        licenses = data.get("licenses", {})
        self.assertIsInstance(licenses, dict)
        allow = licenses.get("allow", [])
        self.assertIsInstance(allow, list)
        self.assertGreater(len(allow), 0)
        self.assertIn("MPL-2.0", allow)
        self.assertIn("MIT", allow)
        self.assertIn("Apache-2.0", allow)
        overlap = sorted(set(allow) & FORBIDDEN_DENY_LICENSES)
        self.assertEqual(overlap, [], f"Forbidden strong-copyleft licenses in deny.toml: {overlap}")


if __name__ == "__main__":
    unittest.main()
