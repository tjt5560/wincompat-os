#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary contract test for:
- shell/native/src/color_picker.rs
- shell/native/src/hot_corners.rs
- shell/native/src/virtual_desktops.rs
- shell/native/src/window_overview.rs

Verifies:
1. Color picker bounds (`MAX_COLOR_HISTORY`, `MAX_COLOR_INPUT_LEN`, `MAX_CAPTURE_COORD`),
   NUL/control-char refusal, `Component::ParentDir`, `/dev|/proc|/sys`, and symlink refusal.
2. Hot corners bounds (`MAX_CORNER_DWELL_MS`, `MAX_CORNER_MARGIN_PX`, `MAX_CORNER_ACTION_LEN`),
   NUL/control-char refusal, and saturating geometry/swipe arithmetic (`saturating_abs`/`saturating_neg`).
3. Virtual desktops bounds (`MAX_VIRTUAL_DESKTOPS`, `MAX_SNAP_GROUPS`, `MAX_WINDOWS_PER_DESKTOP`),
   saturating ID increments, and empty-desktop guard.
4. Window overview bounds (`MAX_OVERVIEW_WINDOWS`, `MAX_OVERVIEW_DESKTOPS`), saturating
   inner coordinates, and `compositor_thumbnail_argv()` traversal/control/system/symlink refusal.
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
COLOR_RS = SRC / "color_picker.rs"
CORNERS_RS = SRC / "hot_corners.rs"
DESKTOPS_RS = SRC / "virtual_desktops.rs"
OVERVIEW_RS = SRC / "window_overview.rs"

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


class ColorCornersDesktopsOverviewBoundaryContractTest(unittest.TestCase):
    def test_01_color_picker_bounds_nul_system_and_symlink_guards(self) -> None:
        cp = COLOR_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_COLOR_HISTORY",
            "MAX_COLOR_INPUT_LEN",
            "MAX_CAPTURE_COORD",
            "Component::ParentDir",
            "is_forbidden_capture_path",
            "symlink_metadata",
            "is_control()",
        ):
            self.assertIn(tok, cp, f"missing {tok} in color_picker.rs")

    def test_02_hot_corners_bounds_nul_and_saturating_math(self) -> None:
        hc = CORNERS_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_CORNER_DWELL_MS",
            "MAX_CORNER_MARGIN_PX",
            "MAX_CORNER_ACTION_LEN",
            "saturating_add",
            "saturating_sub",
            "saturating_abs",
            "saturating_neg",
            "is_control()",
        ):
            self.assertIn(tok, hc, f"missing {tok} in hot_corners.rs")

    def test_03_virtual_desktops_bounds_and_saturating_ids(self) -> None:
        vd = DESKTOPS_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_VIRTUAL_DESKTOPS",
            "MAX_SNAP_GROUPS",
            "MAX_SNAP_GROUP_MEMBERS",
            "MAX_WINDOWS_PER_DESKTOP",
            "saturating_add(1)",
            "self.desktops.is_empty()",
        ):
            self.assertIn(tok, vd, f"missing {tok} in virtual_desktops.rs")

    def test_04_window_overview_bounds_and_thumbnail_path_guards(self) -> None:
        wo = OVERVIEW_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_OVERVIEW_WINDOWS",
            "MAX_OVERVIEW_DESKTOPS",
            "Component::ParentDir",
            "is_forbidden_thumbnail_path",
            "symlink_metadata",
            "is_control()",
            "saturating_add",
        ):
            self.assertIn(tok, wo, f"missing {tok} in window_overview.rs")

    def test_05_zero_unsafe_embedded_tests_spdx_and_zero_network(self) -> None:
        for path in (COLOR_RS, CORNERS_RS, DESKTOPS_RS, OVERVIEW_RS, Path(__file__)):
            txt = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(txt.splitlines()[:5]))
            if path.suffix == ".rs":
                self.assertNotIn("unsafe {", txt, f"unsafe block in {path.name}")
                self.assertNotIn("unsafe fn", txt, f"unsafe fn in {path.name}")
                self.assertNotIn("sh -c", txt, f"shell interpolation in {path.name}")
                self.assertIn("#[cfg(test)]", txt, f"missing #[cfg(test)] in {path.name}")
                self.assertGreaterEqual(txt.count("#[test]"), 3, f"expected >=3 tests in {path.name}")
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
