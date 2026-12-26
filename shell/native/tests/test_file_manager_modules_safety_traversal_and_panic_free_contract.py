#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Static/functional file-manager safety contract for shell/native/src file-ops modules."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell/native/src"

FILE_MANAGER_MODULES = (
    "fsops.rs",
    "local_files.rs",
    "batch_rename.rs",
    "files_tabs_archive.rs",
    "folder_search_tags.rs",
)

SHELL_CMD_RE = re.compile(
    r'Command::new\s*\(\s*"(?:sh|bash|dash|zsh|/bin/sh|/bin/bash|/usr/bin/env)"'
)
URL_RE = re.compile(r"https?://", re.IGNORECASE)


def _prod_code(text: str) -> str:
    idx = text.find("#[cfg(test)]")
    return text[:idx] if idx != -1 else text


class FileManagerModulesSafetyTraversalAndPanicFreeContractTest(unittest.TestCase):
    """Lock zero unsafe, zero shell spawn, zero prod unwrap/expect/panic, and traversal/NUL checks."""

    def test_zero_unsafe_shell_spawn_panic_urls_and_host_paths(self) -> None:
        forbidden_home = re.compile(r"/" + r"home/(?!(?:user|live|alice|bob)\b)[A-Za-z0-9._-]+")
        forbidden_users = re.compile(r"/" + r"Users/[A-Za-z0-9._-]+")
        forbidden_ws = re.compile(r"/" + r"workspace/[A-Za-z0-9._-]+")

        for mod in FILE_MANAGER_MODULES:
            full = (SRC_DIR / mod).read_text(encoding="utf-8")
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                "\n".join(full.splitlines()[:5]),
                f"{mod} missing MPL-2.0 SPDX",
            )
            prod = _prod_code(full)
            for lineno, line in enumerate(prod.splitlines(), 1):
                stripped = line.strip()
                if stripped.startswith("//"):
                    continue
                self.assertIsNone(
                    re.search(r"\bunsafe\b", stripped),
                    f"{mod}:{lineno} uses unsafe in production code",
                )
            self.assertIsNone(SHELL_CMD_RE.search(prod), f"{mod} invokes a shell via Command::new")
            self.assertNotIn(".unwrap(", prod, f"{mod} uses .unwrap() in production code")
            self.assertNotIn(".expect(", prod, f"{mod} uses .expect() in production code")
            self.assertNotIn("panic!(", prod, f"{mod} uses panic!() in production code")
            self.assertIsNone(URL_RE.search(prod), f"{mod} contains external URL in production code")
            for pat in (forbidden_home, forbidden_users, forbidden_ws):
                self.assertIsNone(pat.search(full), f"{mod} leaks host/personal path")

    def test_explicit_path_traversal_and_nul_validation(self) -> None:
        for mod in FILE_MANAGER_MODULES:
            prod = _prod_code((SRC_DIR / mod).read_text(encoding="utf-8"))
            self.assertIn("Component::ParentDir", prod, f"{mod} missing Component::ParentDir check")
            self.assertIn("\\0", prod, f"{mod} missing NUL-byte validation")

        rename_prod = _prod_code((SRC_DIR / "batch_rename.rs").read_text(encoding="utf-8"))
        self.assertIn('name == ".."', rename_prod, "batch_rename.rs missing '..' filename guard")
        self.assertIn("name.contains('/')", rename_prod, "batch_rename.rs missing '/' separator guard")
        self.assertIn("name.contains('\\0')", rename_prod, "batch_rename.rs missing NUL filename guard")

        archive_prod = _prod_code((SRC_DIR / "files_tabs_archive.rs").read_text(encoding="utf-8"))
        self.assertIn('seg == ".."', archive_prod, "files_tabs_archive.rs missing '..' member guard")
        self.assertIn("name.contains('\\0')", archive_prod, "files_tabs_archive.rs missing NUL member guard")

    def test_json_rs_byte_identical_and_suite_zero_pythonpath(self) -> None:
        self.assertEqual(
            (SRC_DIR / "json.rs").read_bytes(),
            (REPO_ROOT / "security/rust-verifier/src/json.rs").read_bytes(),
            "json.rs files diverged",
        )
        suite_text = (REPO_ROOT / "testing/smoke/suite.toml").read_text(encoding="utf-8")
        self.assertNotIn("PYTHONPATH=", suite_text)


if __name__ == "__main__":
    unittest.main()
