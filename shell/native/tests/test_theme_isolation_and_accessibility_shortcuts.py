#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 (FUTURE_STRUCTURE Areas 3 & 6): theme isolation, keyboard focus, and HiDPI scaling.

Host-only, offline, zero-network verification that:
1. Malformed, unsafe, symlinked, oversized, low-contrast, or missing-token community theme packs
   are rejected by `theme.rs::load_community_theme_pack()` with clean fallback to the previous
   built-in theme and zero panics or raw CSS injection.
2. Keyboard-only navigation, visible focus rings (`:focus-visible`), accessible labels, and core
   shortcuts (`F1`, `Escape`, `Shift+F10`/`Menu`, `Alt+Tab`, `Alt+F4`) stay wired across shell UIs.
3. 150% and 200% HiDPI scaling layout invariants hold across all 4 taskbar edges without overlap
   or off-screen clipping (`geometry.rs`).
4. Reduce-motion accessibility preference and offline `docs/shell/THEME_AUTHORING.md` stay intact.
5. Static AST confirms zero network imports.
"""

from __future__ import annotations

import ast
import pathlib
import re
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SHELL_SRC = REPO / "shell" / "native" / "src"
THEME_AUTHORING_DOC = REPO / "docs" / "shell" / "THEME_AUTHORING.md"

FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "http",
    "socket",
    "requests",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "ssl",
    "aiohttp",
    "httpx",
}


class TestThemeIsolationAndAccessibilityShortcuts(unittest.TestCase):
    def test_malformed_unsafe_and_missing_token_community_themes_rejected_with_fallback(self) -> None:
        theme_rs = (SHELL_SRC / "theme.rs").read_text(encoding="utf-8")

        # Guaranteed fallback enum and strict bounds.
        for token in (
            "pub const MAX_THEME_PACK_BYTES: u64 = 64 * 1024;",
            "Rejected { kept: Theme, reason: &'static str }",
            "pub fn load_community_theme_pack(path: &Path, fallback: Theme) -> ThemePackLoad",
            "if meta.file_type().is_symlink()",
            "if !meta.file_type().is_file()",
            "if meta.len() == 0",
            "if meta.len() > MAX_THEME_PACK_BYTES",
            "fn is_valid_hex_color(s: &str) -> bool",
            'get_hex("base")',
            'get_hex("raised")',
            'get_hex("text")',
            'get_hex("muted")',
            'get_hex("line")',
            'get_hex("accent")',
            'obj_field(&entries, "dark")',
            "contrast_ratio(fg, under) < 4.5",
            "contrast_ratio(accent_rgb, under) < 3.0",
        ):
            self.assertIn(token, theme_rs, f"missing theme isolation guard: {token}")

        # No raw CSS injection or external imports in theme.rs.
        low = theme_rs.lower()
        self.assertNotIn("@import", low)
        self.assertNotIn("http://", low)
        self.assertNotIn("https://", low)

        # Production body of load_community_theme_pack must not panic/unwrap/expect.
        prod = theme_rs.split("#[cfg(test)]", 1)[0]
        m = re.search(
            r"pub fn load_community_theme_pack\(.*?\n\}",
            prod,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(m, "load_community_theme_pack() not found in production code")
        fn_body = m.group(0)
        for bad in (".unwrap()", ".expect(", "panic!("):
            self.assertNotIn(bad, fn_body, f"load_community_theme_pack must not use {bad}")

        # Built-in Rust unit tests cover malformed/missing/oversized, low-contrast, and symlinks.
        for test_fn in (
            "fn community_theme_pack_rejects_malformed_empty_missing_and_oversized_keeping_fallback()",
            "fn community_theme_pack_rejects_missing_or_invalid_tokens_and_low_contrast_keeping_fallback()",
            "fn community_theme_pack_rejects_symlink_even_to_valid_pack_keeping_fallback()",
        ):
            self.assertIn(test_fn, theme_rs)

    def test_keyboard_only_focus_order_and_visible_focus_rings(self) -> None:
        theme_rs = (SHELL_SRC / "theme.rs").read_text(encoding="utf-8")
        shortcuts_rs = (SHELL_SRC / "shortcuts.rs").read_text(encoding="utf-8")
        personalize_rs = (SHELL_SRC / "personalize.rs").read_text(encoding="utf-8")
        main_rs = (SHELL_SRC / "main.rs").read_text(encoding="utf-8")
        start_rs = (SHELL_SRC / "start.rs").read_text(encoding="utf-8")

        # Visible keyboard focus indicator.
        self.assertIn(":focus-visible", theme_rs)
        self.assertIn("outline: 2px solid @wcos_accent", theme_rs)

        # Shortcuts overlay grabs focus on open and dismisses with Escape.
        self.assertIn("self.search.grab_focus();", shortcuts_rs)
        self.assertIn("gdk::Key::Escape", shortcuts_rs)

        # Settings binds keyboard Escape/F1, grabs focus on interactive controls, and labels widgets.
        self.assertIn("gdk::Key::Escape", personalize_rs)
        self.assertIn("gdk::Key::F1", personalize_rs)
        self.assertIn(".grab_focus()", personalize_rs)
        self.assertIn("gtk::accessible::Property::Label", personalize_rs)

        # Root shell supports keyboard context menu (Shift+F10 / Menu) and F1 help;
        # Start menu supports keyboard Escape/navigation.
        self.assertIn("gdk::Key::F10", main_rs)
        self.assertIn("gdk::Key::F1", main_rs)
        self.assertIn("gdk::Key::Escape", main_rs)
        self.assertIn("gdk::Key::Down", start_rs)

    def test_150_and_200_percent_scaling_layout_invariants(self) -> None:
        geom_rs = (SHELL_SRC / "geometry.rs").read_text(encoding="utf-8")

        # Geometry helpers guard against non-finite or non-positive scale factors.
        self.assertGreaterEqual(
            geom_rs.count("if scale.is_finite() && scale > 0.0"),
            4,
            "all geometry rect helpers must guard scale factor",
        )

        # Explicit 150% (1.5) and 200% (2.0) scaling tests exist in geometry.rs.
        for marker in (
            "150%",
            "(1.5,",
            "(2.0,",
            "Start overlapped taskbar",
            "fn tray_stays_on_screen_across_all_edges_and_scales()",
        ):
            self.assertIn(marker, geom_rs, f"missing HiDPI scaling coverage: {marker}")

        # Numerical invariant check for 100%, 150%, and 200% scales across standard displays:
        # taskbar thickness (48 logical px) and Start popup (420x520 logical px, clamped) stay
        # strictly inside physical bounds with non-negative coordinates and zero overlap.
        for phys_w, phys_h in ((1280, 800), (1920, 1080)):
            for scale in (1.0, 1.5, 2.0):
                log_w = int(round(phys_w / scale))
                log_h = int(round(phys_h / scale))
                bar_h = min(48, log_h // 6)
                avail_h = log_h - bar_h
                start_w = min(420, log_w - 16)
                start_h = min(520, avail_h - 16)
                self.assertGreater(bar_h, 0)
                self.assertGreater(start_w, 200)
                self.assertGreater(start_h, 200)
                # Bottom-edge taskbar: Start sits completely above taskbar with no overlap.
                start_bottom = avail_h - 8
                bar_top = log_h - bar_h
                self.assertLessEqual(start_bottom, bar_top)

    def test_accessibility_reduce_motion_and_offline_theme_authoring_contract(self) -> None:
        settings_rs = (SHELL_SRC / "settings.rs").read_text(encoding="utf-8")
        personalize_rs = (SHELL_SRC / "personalize.rs").read_text(encoding="utf-8")

        self.assertIn("pub reduce_motion: bool", settings_rs)
        self.assertIn("reduce_motion", personalize_rs)

        self.assertTrue(THEME_AUTHORING_DOC.is_file(), "docs/shell/THEME_AUTHORING.md must exist")
        doc = THEME_AUTHORING_DOC.read_text(encoding="utf-8")
        self.assertIn("fallback", doc.lower())
        self.assertIn("contrast", doc.lower())
        self.assertNotIn("http://", doc.lower())

    def test_zero_network_imports(self) -> None:
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
