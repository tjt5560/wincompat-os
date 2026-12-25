#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary contract test for:
- shell/native/src/explorer.rs
- shell/native/src/tray.rs
- shell/native/src/tray_flyout.rs
- shell/native/src/windows.rs

Verifies:
1. Explorer uses hardened `settings::load_from_path`, bounded `MAX_MOUNTINFO_BYTES` +
   `MAX_MOUNTED_DRIVES` `/proc/self/mountinfo` reads, and refuses NUL/control/`..` in mounts.
2. Tray enforces `MAX_TRAY_ITEMS`, `MAX_TRAY_INPUT_BYTES`, NUL refusal, and saturating
   `shift_month` arithmetic.
3. Tray flyout enforces `MAX_FLYOUT_TEXT_CHARS`, `sanitize_flyout_text`, and
   `set_use_markup(false)` plain-text rendering.
4. Windows enforces `MAX_WINDOWS`, `MAX_STATE_BYTES`, saturating `next_id`, and
   bounded `MAX_SNAP_LAYOUT_INDEX`/`MAX_SNAP_ZONE_INDEX` in `set_snap_zone`.
5. Zero `unsafe` Rust, zero `sh -c`, embedded `#[cfg(test)]` Rust unit tests, strict
   MPL-2.0 SPDX headers, and zero-network invariants.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"
EXPLORER_RS = SRC / "explorer.rs"
TRAY_RS = SRC / "tray.rs"
TRAY_FLYOUT_RS = SRC / "tray_flyout.rs"
WINDOWS_RS = SRC / "windows.rs"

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


class ExplorerTrayFlyoutWindowsBoundaryContractTest(unittest.TestCase):
    def test_01_explorer_uses_hardened_settings_and_bounded_mountinfo(self) -> None:
        ex = EXPLORER_RS.read_text(encoding="utf-8")
        for tok in (
            "settings::load_from_path",
            "MAX_MOUNTINFO_BYTES",
            "MAX_MOUNTED_DRIVES",
            ".take(MAX_MOUNTINFO_BYTES)",
            "parse_mountinfo",
            "Component::ParentDir",
            "contains('\\0')",
            "is_control()",
        ):
            self.assertIn(tok, ex, f"missing {tok} in explorer.rs")

    def test_02_tray_bounds_inputs_refuses_nul_and_saturates_math(self) -> None:
        tr = TRAY_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_TRAY_ITEMS",
            "MAX_TRAY_INPUT_BYTES",
            "saturating_mul",
            "saturating_add",
            "contains('\\0')",
        ):
            self.assertIn(tok, tr, f"missing {tok} in tray.rs")

    def test_03_tray_flyout_sanitizes_plain_text_labels(self) -> None:
        tf = TRAY_FLYOUT_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_FLYOUT_TEXT_CHARS",
            "sanitize_flyout_text",
            "set_use_markup(false)",
            "contains('\\0')",
            "crate::text::clean",
        ):
            self.assertIn(tok, tf, f"missing {tok} in tray_flyout.rs")

    def test_04_windows_bounds_state_snap_zones_and_ids(self) -> None:
        wi = WINDOWS_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_WINDOWS",
            "MAX_STATE_BYTES",
            "MAX_SNAP_LAYOUT_INDEX",
            "MAX_SNAP_ZONE_INDEX",
            "saturating_add(1)",
        ):
            self.assertIn(tok, wi, f"missing {tok} in windows.rs")

    def test_05_zero_unsafe_embedded_tests_spdx_and_zero_network(self) -> None:
        for path in (EXPLORER_RS, TRAY_RS, TRAY_FLYOUT_RS, WINDOWS_RS, Path(__file__)):
            txt = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(txt.splitlines()[:5]))
            if path.suffix == ".rs":
                self.assertNotIn("unsafe {", txt, f"unsafe block in {path.name}")
                self.assertNotIn("unsafe fn", txt, f"unsafe fn in {path.name}")
                self.assertNotIn("sh -c", txt, f"shell interpolation in {path.name}")
                self.assertIn("#[cfg(test)]", txt, f"missing #[cfg(test)] in {path.name}")
                self.assertGreaterEqual(txt.count("#[test]"), 2, f"expected >=2 tests in {path.name}")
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
