#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for shell/native apps, launch, pinned, start, tray, tray_flyout, and windows modules.

Verifies:
  - ``apps.rs``, ``launch.rs``, and ``pinned.rs`` application/launcher/pinned-bar contracts
    (``/usr/bin/wcos-open``, ``wcos-explorer.desktop``, ``MAX_PINNED_APPS=12``,
    ``MAX_PINNED_ID_LEN=128``) and embedded Rust ``#[test]`` counts
  - ``start.rs`` built-in destination IDs, ``CatalogLoadState``, ``StartList``,
    ``read_catalog_checked``, and embedded Rust ``#[test]`` count
  - ``tray.rs``, ``tray_flyout.rs``, and ``windows.rs`` bounded caps
    (``MAX_TRAY_ITEMS=16``, ``MAX_WINDOWS=512``), calendar/flyout/window-grouping APIs,
    and embedded Rust ``#[test]`` counts
  - Zero ``unsafe``, zero ``std::net``/network APIs/external URLs, and zero ad wording
    across all 7 Rust modules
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
    "apps.rs",
    "launch.rs",
    "pinned.rs",
    "start.rs",
    "tray.rs",
    "tray_flyout.rs",
    "windows.rs",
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


class TestStartTrayLaunchAndWindowsContract(unittest.TestCase):
    def test_apps_launch_and_pinned_contract(self) -> None:
        """apps.rs, launch.rs, and pinned.rs enforce bounded pinned apps and wcos-open launch."""
        apps_path = SRC_DIR / "apps.rs"
        apps = _prod_code(apps_path)
        self.assertIn("pub struct App", apps)
        self.assertIn("pub struct Notes", apps)
        self.assertGreaterEqual(_test_count(apps_path), 14)

        launch = _prod_code(SRC_DIR / "launch.rs")
        self.assertIn('const WCOS_OPEN: &str = "/usr/bin/wcos-open";', launch)
        self.assertIn("pub struct Launcher", launch)

        pinned_path = SRC_DIR / "pinned.rs"
        pinned = _prod_code(pinned_path)
        for needle in (
            'pub const DEFAULT_PINNED: &[&str] = &["wcos-explorer.desktop"];',
            'pub const FILES_DESKTOP_ID: &str = "wcos-explorer.desktop";',
            'pub const FILES_FALLBACK_EXEC: &str = "/usr/bin/wcos-explorer";',
            "pub const MAX_PINNED_APPS: usize = 12;",
            "pub const MAX_PINNED_ID_LEN: usize = 128;",
            "pub struct PinnedApp",
            "pub fn is_valid_desktop_id",
            "pub fn parse_pinned_ids",
            "pub fn resolve_pinned",
        ):
            self.assertIn(needle, pinned, f"pinned.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(pinned_path), 4)

    def test_start_catalog_and_builtins_contract(self) -> None:
        """start.rs exposes all built-in destination IDs and checked catalog loading."""
        start_path = SRC_DIR / "start.rs"
        start = _prod_code(start_path)
        for needle in (
            'const CENTER_ID: &str = "/compatibility-center";',
            'const SECURITY_ID: &str = "/security-status";',
            'const PERSONALIZATION_ID: &str = "/personalization";',
            'const FILES_FALLBACK_ID: &str = "/files-builtin";',
            'const SHORTCUTS_ID: &str = "/shortcuts-help";',
            'const SETTINGS_SECTION_PREFIX: &str = "/settings-section/";',
            'const CENTER_ENTRY_PREFIX: &str = "/compat-entry/";',
            "pub enum CatalogLoadState",
            "pub struct StartList",
            "pub fn read_catalog_checked",
        ):
            self.assertIn(needle, start, f"start.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(start_path), 7)

    def test_tray_flyout_and_windows_bounds_contract(self) -> None:
        """tray.rs, tray_flyout.rs, and windows.rs enforce bounded tray/window counts and APIs."""
        tray_path = SRC_DIR / "tray.rs"
        tray = _prod_code(tray_path)
        for needle in (
            "pub const MAX_TRAY_ITEMS: usize = 16;",
            'pub const WEEKDAY_HEADERS: [&str; 7] = ["Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"];',
            "pub enum TraySource",
            "pub struct CalendarDate",
            "pub struct MonthGrid",
            "pub struct TrayHistory",
            "pub struct TrayStatus",
        ):
            self.assertIn(needle, tray, f"tray.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(tray_path), 4)

        flyout = _prod_code(SRC_DIR / "tray_flyout.rs")
        for needle in (
            "pub struct TrayCallbacks",
            "pub struct TrayFlyout",
            "pub fn local_today",
        ):
            self.assertIn(needle, flyout, f"tray_flyout.rs missing {needle!r}")

        win_path = SRC_DIR / "windows.rs"
        win = _prod_code(win_path)
        for needle in (
            "pub const MAX_WINDOWS: usize = 512;",
            "pub enum ClickAction",
            "pub struct Window",
            "pub struct WindowList",
            "pub struct TaskButton",
            "pub fn decode_state",
            "pub fn group_for_taskbar",
        ):
            self.assertIn(needle, win, f"windows.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(win_path), 8)

    def test_seven_modules_zero_unsafe_zero_network_and_quiet_shell(self) -> None:
        """All 7 Rust modules have zero unsafe code, zero network APIs/URLs, and zero ad copy in UI strings."""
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
        """All 7 Rust modules and this test carry MPL-2.0 SPDX headers and zero network imports."""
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
