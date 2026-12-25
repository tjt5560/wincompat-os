#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract test for 5 native shell modules:
- shell/native/src/setup_migration.rs
- shell/native/src/shortcuts.rs
- shell/native/src/snippets_cheatsheet.rs
- shell/native/src/start.rs
- shell/native/src/system_check.rs

Verifies offline boundary guards, path length/whitespace/control-char/ancestor
refusal, BiDi spoof rejection, TOCTOU O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC|O_NOCTTY
opens, zero unsafe code, and zero network imports. Zero network, zero QEMU.
"""

from __future__ import annotations

import ast
import os
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"

TARGETS = (
    "setup_migration.rs",
    "shortcuts.rs",
    "snippets_cheatsheet.rs",
    "start.rs",
    "system_check.rs",
)

FORBIDDEN_NET_TOKENS = (
    "std::net::",
    "TcpStream",
    "UdpSocket",
    "reqwest",
    "curl",
    "wget",
)


def _strip_comments_and_strings(src: str) -> str:
    no_block = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    no_line = re.sub(r"//.*", "", no_block)
    return re.sub(r'"(?:\\.|[^"\\])*"', '""', no_line)


class NativeSetupShortcutsSnippetsStartSystemCheckStrictParityTests(unittest.TestCase):
    def test_spdx_zero_unsafe_and_zero_network_in_all_five_modules(self) -> None:
        for name in TARGETS:
            path = SRC / name
            self.assertTrue(path.is_file(), f"missing {path}")
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:200], name)
            code = _strip_comments_and_strings(src)
            self.assertNotRegex(code, r"\bunsafe\b", f"unexpected unsafe in {name}")
            for bad in FORBIDDEN_NET_TOKENS:
                self.assertNotIn(bad, code, f"forbidden network token {bad!r} in {name}")

    def test_setup_migration_and_system_check_strict_path_and_open_guards(self) -> None:
        sm = (SRC / "setup_migration.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_SETUP_PATH_BYTES: usize = 4096;",
            "meta.file_type().is_symlink() || !meta.is_dir()",
            "s.trim().is_empty()",
            "raw.trim().is_empty() || raw.len() > MAX_SETUP_MANIFEST_BYTES",
        ):
            self.assertIn(tok, sm, f"setup_migration.rs missing {tok!r}")

        sy = (SRC / "system_check.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_SYSTEM_CHECK_PATH_BYTES: usize = 4096;",
            "meta.file_type().is_symlink() || !meta.is_dir()",
            "s.len() > MAX_SYSTEM_CHECK_PATH_BYTES",
            "raw.trim().is_empty() || raw.len() > MAX_REPORT_JSON_BYTES",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
        ):
            self.assertIn(tok, sy, f"system_check.rs missing {tok!r}")

    def test_shortcuts_and_snippets_cheatsheet_strict_input_guards(self) -> None:
        sh = (SRC / "shortcuts.rs").read_text(encoding="utf-8")
        for tok in (
            "fn has_bidi_control(s: &str) -> bool",
            r"'\u{202A}'..='\u{202E}'",
            "has_bidi_control(query)",
        ):
            self.assertIn(tok, sh, f"shortcuts.rs missing {tok!r}")

        sn = (SRC / "snippets_cheatsheet.rs").read_text(encoding="utf-8")
        for tok in (
            "body.trim().is_empty()",
            r"'\u{202A}'..='\u{202E}'",
            r"token.len() > 64 || token.contains('\0') || token.chars().any(|c| c.is_control())",
        ):
            self.assertIn(tok, sn, f"snippets_cheatsheet.rs missing {tok!r}")

    def test_start_catalog_strict_path_and_toctou_open_guards(self) -> None:
        sr = (SRC / "start.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_CATALOG_PATH_BYTES: usize = 4096;",
            r"s.trim().is_empty() || s.contains('\0') || s.chars().any(|c| c.is_control())",
            "meta.file_type().is_symlink() || !meta.is_dir()",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
            "!fmeta.is_file() || fmeta.len() > compat::MAX_DATA_BYTES",
            r"if text.contains('\0')",
        ):
            self.assertIn(tok, sr, f"start.rs missing {tok!r}")

    def test_contract_module_itself_is_offline_and_executable(self) -> None:
        me = Path(__file__)
        self.assertTrue(os.access(me, os.X_OK), "contract test must be executable")
        tree = ast.parse(me.read_text(encoding="utf-8"), filename=str(me))
        banned = {"socket", "urllib", "http", "ftplib", "smtplib", "requests"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], banned)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], banned)


if __name__ == "__main__":
    unittest.main()
