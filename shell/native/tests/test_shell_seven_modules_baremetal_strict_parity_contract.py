#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract verifying bare-metal fail-closed I/O, backslash-normalized '..'
traversal, repeated leading-slash virtual-fs refusal, 0o555/0o000 guards, and unified
PII-scrubbing parity across:
  - shell/native/src/install_handoff.rs
  - shell/native/src/apps.rs
  - shell/native/src/capture.rs
  - shell/native/src/clipboard.rs
  - shell/native/src/compat.rs
  - shell/native/src/files_polish.rs
  - shell/native/src/folder_search_tags.rs
"""

from __future__ import annotations

import ast
import pathlib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"


def _norm(path: pathlib.Path) -> str:
    raw = path.read_text(encoding="utf-8")
    return (
        " ".join(raw.split())
        .replace("( ", "(")
        .replace(" )", ")")
        .replace(" .", ".")
    )


class TestShellSevenModulesBaremetalStrictParity(unittest.TestCase):
    def test_traversal_and_repeated_slash_vfs_guards_across_six_path_modules(self) -> None:
        for name in (
            "install_handoff.rs",
            "capture.rs",
            "clipboard.rs",
            "compat.rs",
            "files_polish.rs",
            "folder_search_tags.rs",
        ):
            src = _norm(SRC / name)
            self.assertIn("trim_start_matches('/')", src, f"{name} missing repeated-slash vfs normalization")
            self.assertIn('split(\'/\').any(|seg| seg == "..")', src, f"{name} missing backslash-normalized .. refusal")
            self.assertIn("/proc/", src, f"{name} missing /proc/ refusal")

    def test_readonly_0o555_and_unreadable_0o000_and_pii_scrub_guards(self) -> None:
        self.assertIn("crate::text::scrub_user_path(&e)", _norm(SRC / "install_handoff.rs"))
        self.assertIn("load_compat_records_for_start_refuses_vfs_traversal_and_unreadable", _norm(SRC / "apps.rs"))
        self.assertIn("(meta.permissions().mode() & 0o222) == 0", _norm(SRC / "capture.rs"))
        self.assertIn("(meta.permissions().mode() & 0o222) == 0", _norm(SRC / "files_polish.rs"))

        fst = _norm(SRC / "folder_search_tags.rs")
        self.assertIn("(root_meta.permissions().mode() & 0o444) == 0", fst)
        self.assertIn("text::scrub_user_path(&e.to_string())", fst)
        self.assertIn("text::scrub_user_path(err)", fst)

    def test_json_rs_remains_untouched_and_byte_identical(self) -> None:
        self.assertEqual(
            (SRC / "json.rs").read_bytes(),
            (REPO / "security" / "rust-verifier" / "src" / "json.rs").read_bytes(),
        )

    def test_contract_suite_is_strictly_offline(self) -> None:
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        forbidden = {"urllib", "http", "socket", "requests", "ftplib", "smtplib"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden)


if __name__ == "__main__":
    unittest.main()
