#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for shell/native center, events, geometry, json, notice, ready, registry, shortcuts, and text modules.

Verifies:
  - ``center.rs``, ``events.rs``, and ``geometry.rs`` titles, line/signal/dimension bounds
    (``MAX_LINE_BYTES=64 KiB``, ``START_WIDTH=420``, ``TRAY_WIDTH=360``), and embedded Rust tests
  - ``json.rs``, ``notice.rs``, and ``ready.rs`` depth/queue caps (``MAX_DEPTH=32``,
    ``MAX_WAITING=8``) and readiness emission helpers
  - ``registry.rs``, ``shortcuts.rs``, and ``text.rs`` bounded file/string caps
    (``MAX_DESKTOP_BYTES=32 KiB``, ``MAX_MIMEAPPS_BYTES=128 KiB``, ``MAX_TITLE_CHARS=120``,
    ``MAX_APP_ID_CHARS=64``) and embedded Rust tests
  - Zero ``unsafe``, zero ``std::net``/network APIs/URLs, and zero ad copy in UI strings
    across all 9 Rust modules
  - ``MPL-2.0`` SPDX headers and AST zero-network guarantees

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"

MODULES = (
    "center.rs",
    "events.rs",
    "geometry.rs",
    "json.rs",
    "notice.rs",
    "ready.rs",
    "registry.rs",
    "shortcuts.rs",
    "text.rs",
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


class TestCenterEventsGeometryAndNoticeModulesContract(unittest.TestCase):
    def test_center_events_and_geometry_contract(self) -> None:
        """center.rs, events.rs, and geometry.rs enforce bounds, signal IDs, and layout constants."""
        center_path = SRC_DIR / "center.rs"
        center = _prod_code(center_path)
        for needle in (
            'pub const TITLE: &str = "Compatibility Center";',
            "pub struct Center",
            "pub fn empty_state_message",
        ):
            self.assertIn(needle, center, f"center.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(center_path), 1)

        events_path = SRC_DIR / "events.rs"
        events = _prod_code(events_path)
        for needle in (
            "pub const MAX_LINE_BYTES: usize = 64 * 1024;",
            "pub const CHECK_SIGNAL: i32 = 10;",
            "pub const END_SIGNAL: i32 = 12;",
            "pub enum Event",
            "pub enum Action",
            "pub struct AppFacts",
            "pub struct StatusReport",
            "pub struct Lines",
            "pub fn parse_status",
            "pub fn parse",
        ):
            self.assertIn(needle, events, f"events.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(events_path), 7)

        geom_path = SRC_DIR / "geometry.rs"
        geom = _prod_code(geom_path)
        for needle in (
            "pub const START_WIDTH: i32 = 420;",
            "pub const START_HEIGHT: i32 = 560;",
            "pub const START_GAP: i32 = 6;",
            "pub const TRAY_WIDTH: i32 = 360;",
            "pub const TRAY_HEIGHT: i32 = 540;",
            "pub enum Edge",
            "pub struct BarAnchors",
            "pub struct Rect",
            "pub struct StartPlacement",
            "pub fn start_placement",
            "pub fn taskbar_rect",
            "pub fn tray_placement",
        ):
            self.assertIn(needle, geom, f"geometry.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(geom_path), 10)

    def test_json_notice_and_ready_contract(self) -> None:
        """json.rs, notice.rs, and ready.rs enforce recursion/queue caps and readiness helpers."""
        json_path = SRC_DIR / "json.rs"
        js = _prod_code(json_path)
        for needle in (
            "pub const MAX_DEPTH: usize = 32;",
            "pub enum Value",
            "pub fn parse",
        ):
            self.assertIn(needle, js, f"json.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(json_path), 2)

        notice = _prod_code(SRC_DIR / "notice.rs")
        for needle in (
            "const MAX_WAITING: usize = 8;",
            "const WIDTH: i32 = 340;",
            "pub struct Notice",
            "pub struct Notices",
        ):
            self.assertIn(needle, notice, f"notice.rs missing {needle!r}")

        ready_path = SRC_DIR / "ready.rs"
        ready = _prod_code(ready_path)
        for needle in (
            "pub enum Part",
            "pub fn ready_line",
            "pub fn theme_line",
            "pub fn edge_line",
            "pub fn wallpaper_line",
            "pub fn tray_closed_line",
            "pub fn emit",
        ):
            self.assertIn(needle, ready, f"ready.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(ready_path), 1)

    def test_registry_shortcuts_and_text_bounds_contract(self) -> None:
        """registry.rs, shortcuts.rs, and text.rs enforce bounded file/text caps and APIs."""
        reg_path = SRC_DIR / "registry.rs"
        reg = _prod_code(reg_path)
        for needle in (
            "const MAX_DESKTOP_BYTES: u64 = 32 * 1024;",
            "const MAX_MIMEAPPS_BYTES: u64 = 128 * 1024;",
            "const MAX_NAME_CHARS: usize = 80;",
            "pub struct RegisteredApp",
            "pub struct MimeAssociations",
            "pub fn discover_user_apps",
            "pub fn parse_mimeapps",
        ):
            self.assertIn(needle, reg, f"registry.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(reg_path), 3)

        sc_path = SRC_DIR / "shortcuts.rs"
        sc = _prod_code(sc_path)
        for needle in (
            'pub const TITLE: &str = "Keyboard Shortcuts & Help";',
            "pub const SHORTCUTS: &[ShortcutItem] = &[",
            "pub enum ShortcutContext",
            "pub struct ShortcutItem",
            "pub struct ShortcutsOverlay",
            "pub fn matches_shortcut",
        ):
            self.assertIn(needle, sc, f"shortcuts.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(sc_path), 1)

        text_path = SRC_DIR / "text.rs"
        txt = _prod_code(text_path)
        for needle in (
            "pub const MAX_TITLE_CHARS: usize = 120;",
            "pub const MAX_APP_ID_CHARS: usize = 64;",
            "pub fn clean",
            "pub fn clean_title",
            "pub fn clean_app_id",
            "pub fn window_label",
        ):
            self.assertIn(needle, txt, f"text.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(text_path), 5)

    def test_nine_modules_zero_unsafe_zero_network_and_quiet_shell(self) -> None:
        """All 9 Rust modules have zero unsafe code, zero network APIs/URLs, and zero ad copy."""
        for name in MODULES:
            text = (SRC_DIR / name).read_text(encoding="utf-8")
            lower = text.lower()
            for forbidden in (
                "unsafe {",
                "unsafe fn",
                "std::net",
                "tcpstream",
                "udpsocket",
                "reqwest",
                "http://",
                "https://",
                "ws://",
                "wss://",
            ):
                self.assertNotIn(forbidden, lower, f"{name} contains forbidden token {forbidden!r}")
            for lit in re.findall(r'"(?:\\.|[^"\\])*"', text):
                lit_lower = lit.lower()
                for ad_word in ("sponsored", "suggested", "promoted", "try microsoft"):
                    self.assertNotIn(ad_word, lit_lower, f"{name} string literal contains ad word {ad_word!r}: {lit}")

    def test_spdx_headers_and_ast_zero_network_invariants(self) -> None:
        """All 9 Rust modules and this test carry MPL-2.0 SPDX headers and zero network imports."""
        for path in [*(SRC_DIR / n for n in MODULES), Path(__file__)]:
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                head,
                f"Missing MPL-2.0 SPDX header in {path.relative_to(REPO_ROOT)}",
            )

        bad_imports = _imported_roots(Path(__file__)) & FORBIDDEN_PY_NET_IMPORTS
        self.assertEqual(bad_imports, set(), f"Forbidden network imports: {bad_imports}")


if __name__ == "__main__":
    unittest.main()
