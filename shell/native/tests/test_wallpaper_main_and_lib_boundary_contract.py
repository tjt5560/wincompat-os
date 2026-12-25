#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary contract test for:
- shell/native/src/wallpaper.rs
- shell/native/src/main.rs
- shell/native/src/lib.rs

Verifies:
1. Wallpaper `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` regular-file opens, pre-trim
   control-char refusal, and `text::clean` summary sanitization.
2. Shell `main.rs` `#![forbid(unsafe_code)]`, `MAX_CLI_ARGS`, `KNOWN_CLI_FLAGS`,
   and `validate_cli_args()` fail-closed exit `2` with sanitized unknown-option output.
3. Shared `lib.rs` `#![forbid(unsafe_code)]` and embedded boundary invariant test.
4. Zero `unsafe {` / `unsafe fn`, zero `sh -c`, embedded `#[cfg(test)]` Rust unit
   tests in all 3 files, strict MPL-2.0 SPDX headers, and zero-network invariants.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"
WP_RS = SRC / "wallpaper.rs"
MN_RS = SRC / "main.rs"
LB_RS = SRC / "lib.rs"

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


class WallpaperMainLibBoundaryContractTest(unittest.TestCase):
    def test_01_wallpaper_nofollow_open_and_control_char_guards(self) -> None:
        wp = WP_RS.read_text(encoding="utf-8")
        for tok in (
            "O_NOFOLLOW",
            "O_NONBLOCK",
            "O_CLOEXEC",
            "MAX_WALLPAPER_BYTES",
            "MAX_PATH_LEN",
            "is_control()",
            "crate::text::clean",
        ):
            self.assertIn(tok, wp, f"missing {tok} in wallpaper.rs")

    def test_02_main_cli_arg_validation_and_bounds(self) -> None:
        mn = MN_RS.read_text(encoding="utf-8")
        for tok in (
            "#![forbid(unsafe_code)]",
            "MAX_CLI_ARGS",
            "KNOWN_CLI_FLAGS",
            "validate_cli_args",
            "is_known_cli_flag",
            "ExitCode::from(2)",
        ):
            self.assertIn(tok, mn, f"missing {tok} in main.rs")

    def test_03_lib_forbid_unsafe_and_shared_exports(self) -> None:
        lb = LB_RS.read_text(encoding="utf-8")
        for tok in (
            "#![forbid(unsafe_code)]",
            "pub mod wallpaper;",
            "pub mod system_check;",
            "pub mod text;",
            "pub mod timing;",
        ):
            self.assertIn(tok, lb, f"missing {tok} in lib.rs")

    def test_04_embedded_tests_and_no_unsafe_blocks(self) -> None:
        for path in (WP_RS, MN_RS, LB_RS):
            txt = path.read_text(encoding="utf-8")
            self.assertNotIn("unsafe {", txt, f"unsafe block in {path.name}")
            self.assertNotIn("unsafe fn", txt, f"unsafe fn in {path.name}")
            self.assertNotIn("sh -c", txt, f"shell interpolation in {path.name}")
            self.assertIn("#[cfg(test)]", txt, f"missing #[cfg(test)] in {path.name}")
            self.assertGreaterEqual(txt.count("#[test]"), 1, f"expected >=1 test in {path.name}")

    def test_05_spdx_and_zero_network(self) -> None:
        for path in (WP_RS, MN_RS, LB_RS, Path(__file__)):
            txt = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(txt.splitlines()[:5]))
            if path.suffix == ".rs":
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
