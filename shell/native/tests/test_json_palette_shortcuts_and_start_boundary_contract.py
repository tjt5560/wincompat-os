#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary & parity contract test for:
- shell/native/src/json.rs (audited for strict parity with security/scanner-proto/src/json.rs)
- shell/native/src/palette.rs
- shell/native/src/shortcuts.rs
- shell/native/src/start.rs

Verifies:
1. Strict nesting/depth/query bounds (`MAX_DEPTH = 32`, BOM/duplicate-key/lone-surrogate/
   raw-control-char refusal and Security parity in `json.rs`; `MAX_PALETTE_QUERY_BYTES`,
   `MAX_PALETTE_RESULTS`, `MAX_MATH_DEPTH` in `palette.rs`; `MAX_SHORTCUT_QUERY_BYTES` in
   `shortcuts.rs`).
2. Fail-closed path/symlink/ancestor/`..`/`/dev|/proc|/sys`/bounded `.take(...)` guards
   for `entry_file()` and `read_catalog_checked()` in `start.rs`.
3. NUL and control-character refusal across all four modules, plus plain-text rendering
   (`set_use_markup(false)` in `shortcuts.rs`, `clean(` in `start.rs`).
4. Zero `unsafe` Rust, zero `sh -c`, and embedded `#[cfg(test)]` Rust unit tests.
5. Strict MPL-2.0 SPDX headers and zero-network invariants.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"
JSON_RS = SRC / "json.rs"
SECURITY_JSON_RS = REPO / "security" / "scanner-proto" / "src" / "json.rs"
PALETTE_RS = SRC / "palette.rs"
SHORTCUTS_RS = SRC / "shortcuts.rs"
START_RS = SRC / "start.rs"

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


class JsonPaletteShortcutsStartBoundaryContractTest(unittest.TestCase):
    def test_01_bounded_depth_query_caps_and_json_security_parity(self) -> None:
        js = JSON_RS.read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_DEPTH: usize = 32;",
            "unexpected UTF-8 BOM",
            "lone surrogate in a string",
            "invalid control character in a string",
            "nesting too deep",
            "duplicate key",
        ):
            self.assertIn(tok, js, f"missing {tok} in json.rs")
        if SECURITY_JSON_RS.is_file():
            self.assertEqual(js, SECURITY_JSON_RS.read_text(encoding="utf-8"))

        pa = PALETTE_RS.read_text(encoding="utf-8")
        for tok in ("MAX_PALETTE_QUERY_BYTES", "MAX_PALETTE_RESULTS", "MAX_MATH_DEPTH"):
            self.assertIn(tok, pa, f"missing {tok} in palette.rs")

        self.assertIn("MAX_SHORTCUT_QUERY_BYTES", SHORTCUTS_RS.read_text(encoding="utf-8"))

    def test_02_fail_closed_start_catalog_and_desktop_id_guards(self) -> None:
        st = START_RS.read_text(encoding="utf-8")
        for tok in (
            "is_safe_desktop_entry_id",
            "is_safe_catalog_path",
            "Component::ParentDir",
            "ancestors()",
            "symlink_metadata",
            ".take(",
        ):
            self.assertIn(tok, st, f"missing {tok} in start.rs")
        for sys_prefix in ('"/dev/"', '"/proc/"', '"/sys/"'):
            self.assertIn(sys_prefix, st, f"missing {sys_prefix} in start.rs")

    def test_03_nul_control_char_and_plain_text_guards(self) -> None:
        self.assertIn("c < 0x20", JSON_RS.read_text(encoding="utf-8"))
        for path in (PALETTE_RS, SHORTCUTS_RS, START_RS):
            src = path.read_text(encoding="utf-8")
            self.assertIn("contains('\\0')", src, f"missing NUL guard in {path.name}")
            self.assertIn("is_control()", src, f"missing control-char guard in {path.name}")
        self.assertIn("set_use_markup(false)", SHORTCUTS_RS.read_text(encoding="utf-8"))
        self.assertIn("clean(", START_RS.read_text(encoding="utf-8"))

    def test_04_zero_unsafe_zero_shell_interp_and_embedded_tests(self) -> None:
        for path in (JSON_RS, PALETTE_RS, SHORTCUTS_RS, START_RS):
            src = path.read_text(encoding="utf-8")
            self.assertNotIn("unsafe {", src, f"unsafe block in {path.name}")
            self.assertNotIn("unsafe fn", src, f"unsafe fn in {path.name}")
            self.assertNotIn("sh -c", src, f"shell interpolation in {path.name}")
            self.assertIn("#[cfg(test)]", src, f"missing #[cfg(test)] in {path.name}")
            self.assertGreaterEqual(src.count("#[test]"), 2, f"expected >=2 tests in {path.name}")

    def test_05_spdx_and_zero_network_invariants(self) -> None:
        for path in (JSON_RS, PALETTE_RS, SHORTCUTS_RS, START_RS, Path(__file__)):
            txt = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(txt.splitlines()[:5]))
            if path.suffix == ".rs":
                for pat in FORBIDDEN_NET_PATTERNS:
                    self.assertIsNone(re.search(pat, txt), f"forbidden net pattern {pat} in {path.name}")

        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_PY_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_PY_IMPORTS)


if __name__ == "__main__":
    unittest.main()
