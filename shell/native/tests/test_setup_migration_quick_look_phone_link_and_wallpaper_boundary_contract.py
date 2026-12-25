#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary & parity contract test for:
- shell/native/src/setup_migration.rs
- shell/native/src/quick_look.rs
- shell/native/src/phone_link_ui.rs
- shell/native/src/wallpaper.rs

Verifies:
1. Fail-closed refusal of symlinks, symlinked ancestors, `..` (`Component::ParentDir`),
   non-regular files (FIFOs/dirs/devices), and `/dev|/proc|/sys` across all four modules.
2. Bounded reads (`MAX_SETUP_MANIFEST_BYTES`, `MAX_TEXT_PREVIEW_BYTES`,
   `MAX_PHONE_LINK_JSON_BYTES`, `MAX_WALLPAPER_BYTES`).
3. Plain-text sanitization (`text::clean` where applicable) and zero `unsafe` / zero `sh -c`.
4. Embedded Rust unit tests (`#[cfg(test)]`) across all four modules.
5. Strict MPL-2.0 SPDX headers and zero-network invariants.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"
SETUP_MIGRATION_RS = SRC / "setup_migration.rs"
QUICK_LOOK_RS = SRC / "quick_look.rs"
PHONE_LINK_RS = SRC / "phone_link_ui.rs"
WALLPAPER_RS = SRC / "wallpaper.rs"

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


class SetupMigrationQuickLookPhoneLinkWallpaperBoundaryContractTest(unittest.TestCase):
    def test_01_fail_closed_symlink_ancestor_traversal_and_system_path_guards(self) -> None:
        for path in (SETUP_MIGRATION_RS, QUICK_LOOK_RS, PHONE_LINK_RS, WALLPAPER_RS):
            src = path.read_text(encoding="utf-8")
            self.assertIn("symlink_metadata", src, f"missing symlink_metadata in {path.name}")
            self.assertIn("ancestors()", src, f"missing ancestor symlink walk in {path.name}")
            self.assertIn("Component::ParentDir", src, f"missing Component::ParentDir in {path.name}")
            self.assertIn("is_file()", src, f"missing regular-file guard in {path.name}")
            for sys_prefix in ('"/dev/"', '"/proc/"', '"/sys/"'):
                self.assertIn(sys_prefix, src, f"missing {sys_prefix} guard in {path.name}")

    def test_02_bounded_reads_and_size_caps(self) -> None:
        self.assertIn("MAX_SETUP_MANIFEST_BYTES", SETUP_MIGRATION_RS.read_text(encoding="utf-8"))
        ql_src = QUICK_LOOK_RS.read_text(encoding="utf-8")
        self.assertIn("MAX_TEXT_PREVIEW_BYTES", ql_src)
        self.assertIn(".take(", ql_src)
        self.assertIn("MAX_PHONE_LINK_JSON_BYTES", PHONE_LINK_RS.read_text(encoding="utf-8"))
        self.assertIn("MAX_WALLPAPER_BYTES", WALLPAPER_RS.read_text(encoding="utf-8"))

    def test_03_zero_unsafe_zero_shell_interp_and_text_sanitization(self) -> None:
        for path in (SETUP_MIGRATION_RS, QUICK_LOOK_RS, PHONE_LINK_RS, WALLPAPER_RS):
            src = path.read_text(encoding="utf-8")
            self.assertNotIn("unsafe {", src, f"unsafe block in {path.name}")
            self.assertNotIn("unsafe fn", src, f"unsafe fn in {path.name}")
            self.assertNotIn("sh -c", src, f"shell interpolation in {path.name}")

        self.assertIn("text::clean(", SETUP_MIGRATION_RS.read_text(encoding="utf-8"))
        self.assertIn("text::clean(", QUICK_LOOK_RS.read_text(encoding="utf-8"))
        self.assertIn("text::clean(", PHONE_LINK_RS.read_text(encoding="utf-8"))

    def test_04_embedded_rust_unit_tests_present(self) -> None:
        for path in (SETUP_MIGRATION_RS, QUICK_LOOK_RS, PHONE_LINK_RS, WALLPAPER_RS):
            src = path.read_text(encoding="utf-8")
            self.assertIn("#[cfg(test)]", src, f"missing #[cfg(test)] in {path.name}")
            self.assertGreaterEqual(src.count("#[test]"), 4, f"expected >=4 tests in {path.name}")

    def test_05_spdx_and_zero_network_invariants(self) -> None:
        for path in (SETUP_MIGRATION_RS, QUICK_LOOK_RS, PHONE_LINK_RS, WALLPAPER_RS, Path(__file__)):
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
