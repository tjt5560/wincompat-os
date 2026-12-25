#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test for window-management, auto-tiling & virtual-desktops parity.

Verifies deterministic geometry bounds, corrupted-state/safe-default recovery,
keyboard-only navigation/shortcuts & reduce-motion accessibility, embedded unit tests,
and strict MPL-2.0 / safe-Rust / zero-network invariants across:
  - ``shell/native/src/auto_tiling.rs``
  - ``shell/native/src/custom_zones.rs``
  - ``shell/native/src/virtual_desktops.rs``
  - ``shell/native/src/window_overview.rs``
  - ``shell/native/src/hot_corners.rs``
  - ``shell/session/labwc/rc.xml``

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"

AUTO_TILING_RS = SRC_DIR / "auto_tiling.rs"
CUSTOM_ZONES_RS = SRC_DIR / "custom_zones.rs"
VIRTUAL_DESKTOPS_RS = SRC_DIR / "virtual_desktops.rs"
WINDOW_OVERVIEW_RS = SRC_DIR / "window_overview.rs"
HOT_CORNERS_RS = SRC_DIR / "hot_corners.rs"
LABWC_RC_XML = REPO_ROOT / "shell" / "session" / "labwc" / "rc.xml"

RUST_MODULES = (
    AUTO_TILING_RS,
    CUSTOM_ZONES_RS,
    VIRTUAL_DESKTOPS_RS,
    WINDOW_OVERVIEW_RS,
    HOT_CORNERS_RS,
)

FORBIDDEN_PY_NET_IMPORTS = frozenset(
    {
        "urllib",
        "urllib3",
        "requests",
        "http",
        "httpx",
        "aiohttp",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "xmlrpc",
        "websocket",
    }
)


def _prod_code(path: Path) -> str:
    return path.read_text(encoding="utf-8").split("#[cfg(test)]", 1)[0]


def _test_count(path: Path) -> int:
    return len(re.findall(r"#\[test\]", path.read_text(encoding="utf-8")))


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".", 1)[0])
    return roots


class TestWindowMgmtTilingAndVirtualDesktopsParityContract(unittest.TestCase):
    def test_deterministic_geometry_bounds_and_clamping_invariants(self) -> None:
        """All five window-management modules enforce deterministic caps and clamped WorkArea bounds."""
        tiling = _prod_code(AUTO_TILING_RS)
        zones = _prod_code(CUSTOM_ZONES_RS)
        overview = _prod_code(WINDOW_OVERVIEW_RS)
        corners = _prod_code(HOT_CORNERS_RS)

        for token in (
            "pub const MAX_TILED_WINDOWS_PER_DESKTOP: usize = 32;",
            "pub const MAX_STACK_TABS: usize = 12;",
            "pub const DEFAULT_TILE_GAP_PX: i32 = 8;",
            "pub const STACK_TAB_BAR_HEIGHT_PX: i32 = 32;",
            "pub const DEFAULT_MASTER_RATIO_BP: u16 = 5500;",
            "pub const MIN_MASTER_RATIO_BP: u16 = 3000;",
            "pub const MAX_MASTER_RATIO_BP: u16 = 7500;",
            "STACK_TAB_BAR_HEIGHT_PX.min((outer.height - 1).max(0))",
            "(outer.height - bar_h).max(1)",
        ):
            self.assertIn(token, tiling, f"auto_tiling.rs missing geometry bound {token!r}")

        for token in (
            "pub const MAX_CUSTOM_TEMPLATES: usize = 16;",
            "pub const MAX_ZONES_PER_TEMPLATE: usize = 16;",
            "pub const MAX_REMEMBERED_APP_ZONES: usize = 256;",
            "pub const BP_FULL: u16 = 10_000;",
            "pub const MIN_ZONE_BP: u16 = 500;",
            "pub const MAX_ZONE_GAP_PX: u16 = 48;",
            "pub fn is_valid(&self) -> bool",
            "self.w_bp >= MIN_ZONE_BP",
            "self.h_bp >= MIN_ZONE_BP",
            ".clamp(area.x, area.x + area.width - 1)",
            ".clamp(area.y, area.y + area.height - 1)",
            ".clamp(1, max_w)",
            ".clamp(1, max_h)",
        ):
            self.assertIn(token, zones, f"custom_zones.rs missing geometry bound {token!r}")

        for token in (
            "pub const MAX_OVERVIEW_WINDOWS: usize = 64;",
            "pub const MAX_OVERVIEW_DESKTOPS: usize = 16;",
            "pub const OVERVIEW_ANIMATION_MS: u16 = 150;",
            "pub const MIN_CARD_WIDTH_PX: i32 = 96;",
            "pub const MIN_CARD_HEIGHT_PX: i32 = 64;",
            "if capped == 0 || area.width <= 0 || area.height <= 0",
        ):
            self.assertIn(token, overview, f"window_overview.rs missing geometry bound {token!r}")

        for token in (
            "pub const DEFAULT_CORNER_DWELL_MS: u16 = 120;",
            "pub const MAX_CORNER_DWELL_MS: u16 = 1000;",
            "pub const DEFAULT_CORNER_MARGIN_PX: i32 = 4;",
            "pub const MAX_CORNER_MARGIN_PX: i32 = 24;",
            "pub const DEFAULT_SWIPE_THRESHOLD_PX: i32 = 48;",
            "self.trigger_margin_px.clamp(1, MAX_CORNER_MARGIN_PX)",
            "self.dwell_ms.min(MAX_CORNER_DWELL_MS)",
            "if area.width <= 0 || area.height <= 0",
        ):
            self.assertIn(token, corners, f"hot_corners.rs missing geometry bound {token!r}")

    def test_corrupted_state_and_safe_defaults_recovery(self) -> None:
        """Defaults are safe/non-intrusive and invalid or out-of-range state degrades cleanly."""
        tiling = _prod_code(AUTO_TILING_RS)
        zones = _prod_code(CUSTOM_ZONES_RS)
        desktops = _prod_code(VIRTUAL_DESKTOPS_RS)
        overview = _prod_code(WINDOW_OVERVIEW_RS)
        corners = _prod_code(HOT_CORNERS_RS)

        # Auto-tiling defaults to Floating and handles stack removal/overflow without panic.
        self.assertRegex(tiling, r"#\[default\]\s+Floating,")
        self.assertIn("if self.window_ids.len() >= MAX_STACK_TABS", tiling)
        self.assertIn("else if self.active_tab >= self.window_ids.len()", tiling)

        # Custom zones parser fails closed to None on invalid modifiers.
        self.assertRegex(zones, r"#\[default\]\s+Shift,")
        self.assertIn("_ => None,", zones)

        # Virtual desktops always boot with Desktop 1, sanitize empty names, and cap counts.
        for token in (
            "pub const MAX_VIRTUAL_DESKTOPS: usize = 16;",
            "pub const MAX_DESKTOP_NAME_LEN: usize = 48;",
            "pub const MAX_SNAP_GROUPS: usize = 32;",
            "pub const MAX_SNAP_GROUP_MEMBERS: usize = 8;",
            'name: "Desktop 1".into(),',
            "active_desktop_id: 1,",
            'return format!("Desktop {fallback_id}");',
        ):
            self.assertIn(token, desktops, f"virtual_desktops.rs missing recovery/default {token!r}")

        # Window overview supports Placeholder fallback and 0ms animation under reduce_motion.
        for token in (
            "Placeholder,",
            "pub fn overview_animation_ms(reduce_motion: bool) -> u16",
            "if reduce_motion {",
            "pub fn compositor_thumbnail_argv(output_path: &Path) -> Result<Vec<String>, String>",
        ):
            self.assertIn(token, overview, f"window_overview.rs missing recovery/a11y token {token!r}")

        # Hot corners default to Off on all four corners and reject unknown action strings.
        self.assertRegex(corners, r"#\[default\]\s+Off,")
        for corner_field in ("top_left", "top_right", "bottom_left", "bottom_right"):
            self.assertIn(f"{corner_field}: CornerAction::Off,", corners)
        self.assertIn("_ => None,", corners)

    def test_keyboard_only_navigation_shortcuts_and_a11y_parity(self) -> None:
        """Keyboard-only navigation APIs and labwc keybinds stay in lockstep."""
        tiling = _prod_code(AUTO_TILING_RS)
        desktops = _prod_code(VIRTUAL_DESKTOPS_RS)
        overview = _prod_code(WINDOW_OVERVIEW_RS)
        rc_xml = LABWC_RC_XML.read_text(encoding="utf-8")

        for token in ("pub fn select_tab(", "pub fn cycle_next("):
            self.assertIn(token, tiling)
        for token in ("pub fn switch_to(", "pub fn switch_next(", "pub fn switch_prev("):
            self.assertIn(token, desktops)
        for token in (
            "Shortcut,",
            "pub fn select_next(",
            "pub fn select_prev(",
            "pub fn confirm_selection(",
            "pub fn close(",
        ):
            self.assertIn(token, overview)

        for keybind in (
            '<keybind key="A-Tab"><action name="NextWindow"/></keybind>',
            '<keybind key="A-S-Tab"><action name="PreviousWindow"/></keybind>',
            '<keybind key="W-Left"><action name="SnapToEdge" direction="left"/></keybind>',
            '<keybind key="W-Right"><action name="SnapToEdge" direction="right"/></keybind>',
            '<keybind key="W-Up"><action name="Maximize"/></keybind>',
            '<keybind key="W-Down"><action name="UnMaximize"/></keybind>',
            '<keybind key="W-C-Left"><action name="GoToDesktop" to="left"/></keybind>',
            '<keybind key="W-C-Right"><action name="GoToDesktop" to="right"/></keybind>',
            '<keybind key="W-Tab">',
            '<keybind key="W-S-z">',
            '<keybind key="W-y">',
            '<keybind key="W-C-d">',
            '<keybind key="W-z">',
        ):
            self.assertIn(keybind, rc_xml, f"labwc/rc.xml missing window-mgmt keybind {keybind!r}")

    def test_embedded_unit_tests_across_all_five_modules(self) -> None:
        """Each window-management Rust module ships live unit tests."""
        total = 0
        for rs_path in RUST_MODULES:
            count = _test_count(rs_path)
            self.assertGreaterEqual(count, 2, f"{rs_path.name} expected >=2 #[test] functions, got {count}")
            total += count
        self.assertGreaterEqual(total, 14)

    def test_spdx_safe_rust_and_zero_network_invariants(self) -> None:
        """Test file and all five Rust modules enforce MPL-2.0 SPDX, safe Rust, and zero network."""
        this_file = Path(__file__).resolve()
        head = "\n".join(this_file.read_text(encoding="utf-8").splitlines()[:5])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", head)
        self.assertEqual(_imported_roots(this_file) & FORBIDDEN_PY_NET_IMPORTS, set())

        for rs_path in RUST_MODULES:
            full = rs_path.read_text(encoding="utf-8")
            rs_head = "\n".join(full.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", rs_head, f"{rs_path.name} missing MPL-2.0 SPDX")
            self.assertIsNone(
                re.search(r"\bunsafe\s*(?:\{|fn\b|impl\b|trait\b|extern\b)", full),
                f"{rs_path.name} must not contain unsafe Rust",
            )
            lower = full.lower()
            for forbidden in ("std::net", "tcpstream", "udpsocket", "reqwest", "http://", "https://", "ws://", "wss://"):
                self.assertNotIn(forbidden, lower, f"{rs_path.name} contains forbidden network token {forbidden!r}")


if __name__ == "__main__":
    unittest.main()
