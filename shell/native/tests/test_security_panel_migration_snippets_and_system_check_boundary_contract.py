#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary contract test for:
- shell/native/src/security_panel.rs
- shell/native/src/setup_migration.rs
- shell/native/src/snippets_cheatsheet.rs
- shell/native/src/system_check.rs

Verifies:
1. Security panel `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` regular-file opens,
   control-char path refusal, and NUL snapshot body rejection.
2. Setup migration `validate_safe_cli_path()`, control-char path/filename refusal,
   NUL JSON rejection, `MAX_SETUP_MANIFEST_APPS` cap, and saturating index nav.
3. Snippets/cheatsheet control-char body refusal, `MAX_SEARCH_QUERY_BYTES` query
   sanitization, and saturating index nav.
4. System check `has_symlink_ancestor()`, control-char path refusal, `O_NOFOLLOW`
   + `O_NONBLOCK` + `O_CLOEXEC` regular-file opens, NUL JSON rejection, and
   saturating verdict counters.
5. Zero `unsafe` Rust, zero `sh -c`, embedded `#[cfg(test)]` Rust unit tests in all
   4 modules, strict MPL-2.0 SPDX headers, and zero-network invariants.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"
SP_RS = SRC / "security_panel.rs"
SM_RS = SRC / "setup_migration.rs"
SN_RS = SRC / "snippets_cheatsheet.rs"
SC_RS = SRC / "system_check.rs"

FORBIDDEN_NET_PATTERNS = (
    r"\bstd::net\b",
    r"\breqwest\b",
    r"\bhyper\b",
    r"\bureq\b",
    r"\bcurl\b",
    r"\bwget\b",
    r"https?://",
)
FORBIDDEN_PY_IMPORTS = {"socket", "urllib", "http", "requests", "httpx", "aiohttp"}


class SecurityPanelMigrationSnippetsSystemCheckBoundaryContractTest(unittest.TestCase):
    def test_01_security_panel_nofollow_open_and_control_char_guards(self) -> None:
        sp = SP_RS.read_text(encoding="utf-8")
        for tok in (
            "O_NOFOLLOW",
            "O_NONBLOCK",
            "O_CLOEXEC",
            "MAX_SNAPSHOT_BYTES",
            "is_control()",
            "text.contains('\\0')",
        ):
            self.assertIn(tok, sp, f"missing {tok} in security_panel.rs")

    def test_02_setup_migration_cli_path_and_manifest_bounds(self) -> None:
        sm = SM_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_SETUP_MANIFEST_APPS",
            "validate_safe_cli_path",
            "has_symlink_ancestor",
            "is_control()",
            "raw.contains('\\0')",
            "saturating_add(1)",
        ):
            self.assertIn(tok, sm, f"missing {tok} in setup_migration.rs")

    def test_03_snippets_cheatsheet_body_and_query_bounds(self) -> None:
        sn = SN_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_SEARCH_QUERY_BYTES",
            "MAX_SNIPPETS",
            "MAX_SNIPPET_BODY_BYTES",
            "is_control()",
            "saturating_add(1)",
        ):
            self.assertIn(tok, sn, f"missing {tok} in snippets_cheatsheet.rs")

    def test_04_system_check_nofollow_ancestor_and_counter_bounds(self) -> None:
        sc = SC_RS.read_text(encoding="utf-8")
        for tok in (
            "has_symlink_ancestor",
            "O_NOFOLLOW",
            "O_NONBLOCK",
            "O_CLOEXEC",
            "is_control()",
            "raw.contains('\\0')",
            "saturating_add(1)",
        ):
            self.assertIn(tok, sc, f"missing {tok} in system_check.rs")

    def test_05_zero_unsafe_embedded_tests_spdx_and_zero_network(self) -> None:
        for path in (SP_RS, SM_RS, SN_RS, SC_RS, Path(__file__)):
            txt = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(txt.splitlines()[:5]))
            if path.suffix == ".rs":
                self.assertNotIn("unsafe {", txt, f"unsafe block in {path.name}")
                self.assertNotIn("unsafe fn", txt, f"unsafe fn in {path.name}")
                self.assertNotIn("sh -c", txt, f"shell interpolation in {path.name}")
                self.assertIn("#[cfg(test)]", txt, f"missing #[cfg(test)] in {path.name}")
                self.assertGreaterEqual(txt.count("#[test]"), 1, f"expected >=1 test in {path.name}")
                prod = txt.split("#[cfg(test)]", 1)[0]
                for pat in FORBIDDEN_NET_PATTERNS:
                    self.assertIsNone(re.search(pat, prod), f"forbidden net pattern {pat} in {path.name}")

        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_PY_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_PY_IMPORTS)


if __name__ == "__main__":
    unittest.main()
