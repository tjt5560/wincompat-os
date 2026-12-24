#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 Areas 1 & 3 structural test: local-only bounded breadcrumbs/recents/pinned
state with safe malformed-file fallback, consistent shared dialog & context-menu action
ordering, and zero duplicate settings controls across shell surfaces."""

from __future__ import annotations

import ast
import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"

ADDRESS_RS = SRC_DIR / "address.rs"
EXPLORER_RS = SRC_DIR / "explorer.rs"
LOCAL_FILES_RS = SRC_DIR / "local_files.rs"
MAIN_RS = SRC_DIR / "main.rs"
PERSONALIZE_RS = SRC_DIR / "personalize.rs"
PINNED_RS = SRC_DIR / "pinned.rs"
SECURITY_PANEL_RS = SRC_DIR / "security_panel.rs"
SETTINGS_RS = SRC_DIR / "settings.rs"
START_RS = SRC_DIR / "start.rs"
CENTER_RS = SRC_DIR / "center.rs"
TRAY_FLYOUT_RS = SRC_DIR / "tray_flyout.rs"

EXPECTED_NORMAL_CONTEXT_MENU = (
    "Open",
    "Open with...",
    "Copy",
    "Cut",
    "Paste",
    "Rename",
    "New folder",
    "Move to Recycle Bin",
    "Delete permanently",
    "Undo",
    "Properties",
)

EXPECTED_TRASH_CONTEXT_MENU = (
    "Restore",
    "Delete permanently",
    "Empty Recycle Bin",
)

SAFE_FIRST_DIALOG_LABELS = {"Cancel", "Keep it"}

FORBIDDEN_NET_IMPORTS = {"urllib", "http", "socket", "requests", "httpx", "aiohttp"}


class TestBreadcrumbsRecentsAndMenuOrder(unittest.TestCase):
    def test_address_navigation_and_places_stay_local_and_safe(self) -> None:
        explorer_src = EXPLORER_RS.read_text(encoding="utf-8")
        address_src = ADDRESS_RS.read_text(encoding="utf-8")

        # Files window exposes Back/Forward/Up, location bar, and local Places sidebar.
        for token in (
            'button("Back", "Back (Alt+Left)")',
            'button("Forward", "Forward (Alt+Right)")',
            'button("Up", "Up one folder (Alt+Up)")',
            'Property::Label("Folder location")',
            'Property::Label("Places")',
            "self.address.set_text(&address::display_path(dir))",
            'self.address.set_text("Recycle Bin")',
            '("Home".into(), Place::Folder(self.home.clone()))',
            '("Recycle Bin".into(), Place::Trash)',
        ):
            self.assertIn(
                token,
                explorer_src,
                f"explorer.rs missing required navigation/location invariant {token!r}",
            )

        # Address resolver stays strictly local: rejects network paths and drive-root escapes.
        for token in (
            "AddressError::NetworkPath",
            "Network locations can't be opened here.",
            "AddressError::AboveDriveRoot",
            "windows_paths_cannot_escape_the_drive",
        ):
            self.assertIn(
                token,
                address_src,
                f"address.rs missing local-only safety invariant {token!r}",
            )

    def test_recents_and_pinned_state_are_local_bounded_and_malformed_safe(self) -> None:
        pinned_src = PINNED_RS.read_text(encoding="utf-8")
        local_files_src = LOCAL_FILES_RS.read_text(encoding="utf-8")
        settings_src = SETTINGS_RS.read_text(encoding="utf-8")
        start_src = START_RS.read_text(encoding="utf-8")
        personalize_src = PERSONALIZE_RS.read_text(encoding="utf-8")

        # Pinned state: strict ID validation, bounded count/lengths, safe fallback on hostile input.
        for token in (
            'pub const DEFAULT_PINNED: &[&str] = &["wcos-explorer.desktop"];',
            "pub const MAX_PINNED_APPS: usize = 12;",
            "pub const MAX_PINNED_ID_LEN: usize = 128;",
            "const MAX_LABEL_CHARS: usize = 32;",
            "pub fn is_valid_desktop_id(id: &str) -> bool",
            "pub fn parse_pinned_ids(value: &str) -> Option<Vec<String>>",
            "if out.len() >= MAX_PINNED_APPS",
            "if saw_token && out.is_empty()",
            "parses_dedupes_and_caps_pinned_ids",
        ):
            self.assertIn(
                token,
                pinned_src,
                f"pinned.rs missing bounded/validation invariant {token!r}",
            )

        # Local recents/files indexing: local-only USER_DIRS, bounded count & depth, symlink-safe,
        # and honours hide_recent_files fail-closed.
        for token in (
            "pub const MAX_FILES_TOTAL: usize = 256;",
            "pub const MAX_DEPTH: usize = 2;",
            'const USER_DIRS: [&str; 3] = ["Documents", "Desktop", "Downloads"];',
            "if hide_recent_files {",
            "fs::symlink_metadata",
            "is_symlink()",
            "missing_directories_and_hide_recent_files_return_empty",
            "skips_symlinks_hidden_files_and_unreadable_dirs_fail_closed",
        ):
            self.assertIn(
                token,
                local_files_src,
                f"local_files.rs missing local-only/bounded invariant {token!r}",
            )

        # Settings file persistence & clear_recent_history: bounded size, symlink refusal,
        # and safe fallback on malformed/unreadable files.
        for token in (
            "pub const MAX_SETTINGS_BYTES: usize = 64 * 1024;",
            "SettingsLoadStatus::Unreadable",
            "SettingsLoadStatus::Malformed",
            "show_recommended: false,",
            "pub fn clear_recent_history(data_dir: &Path) -> io::Result<bool>",
            '"recently-used.xbel"',
            "recent history path is a symlink",
            "pinned_defaults_override_empty_and_hostile",
        ):
            self.assertIn(
                token,
                settings_src,
                f"settings.rs missing bounded/malformed-fallback invariant {token!r}",
            )

        # Start honours hide_recent_files and Settings wires the Clear recent files history action.
        self.assertIn("local_files::index_user_files(home, hide_recent_files)", start_src)
        self.assertIn("settings::clear_recent_history(&p.data_dir)", personalize_src)

    def test_shared_dialog_button_order_is_safe_first_cancel_then_action(self) -> None:
        explorer_src = EXPLORER_RS.read_text(encoding="utf-8")
        main_src = MAIN_RS.read_text(encoding="utf-8")

        # Shared AlertDialog helper defaults both cancel and default button to index 0 (safe choice).
        ask_fn = re.search(
            r"fn ask_buttons\((?P<body>.*?)\n\}",
            explorer_src,
            re.DOTALL,
        )
        self.assertIsNotNone(ask_fn, "ask_buttons() helper missing from explorer.rs")
        ask_body = ask_fn.group("body")
        self.assertIn("dialog.set_cancel_button(0);", ask_body)
        self.assertIn("dialog.set_default_button(0);", ask_body)

        # Every ask_buttons() call site must place a safe Cancel/Keep label first.
        button_arrays = re.findall(
            r"(?<!fn )ask_buttons\([^;]*?&\[([^\]]+)\]",
            explorer_src,
            re.DOTALL,
        )
        self.assertGreaterEqual(
            len(button_arrays),
            4,
            f"Expected at least 4 ask_buttons() confirmation dialogs, found {len(button_arrays)}",
        )
        for arr in button_arrays:
            labels = re.findall(r'"([^"]+)"', arr)
            self.assertEqual(len(labels), 2, f"Expected 2-button confirmation dialog, got {labels}")
            self.assertIn(
                labels[0],
                SAFE_FIRST_DIALOG_LABELS,
                f"First button must be safe cancel/keep choice, got {labels}",
            )
            self.assertNotEqual(labels[0], labels[1])

        # Shared text-input dialog (ask_text) and Open With dialog place Cancel before primary action.
        ask_text_fn = re.search(
            r"fn ask_text\((?P<body>.*?)\n\}",
            explorer_src,
            re.DOTALL,
        )
        self.assertIsNotNone(ask_text_fn, "ask_text() helper missing from explorer.rs")
        ask_text_body = ask_text_fn.group("body")
        self.assertIn("buttons.set_halign(gtk::Align::End);", ask_text_body)
        cancel_idx = ask_text_body.index("buttons.append(&cancel);")
        accept_idx = ask_text_body.index("buttons.append(&accept);")
        self.assertLess(cancel_idx, accept_idx, "ask_text must append Cancel before primary action")

        open_with_idx_cancel = explorer_src.index("buttons.append(&cancel);\n        buttons.append(&open);")
        self.assertGreater(open_with_idx_cancel, 0)

        # Taskbar window popover menu exposes Close via right-click, Menu key, or Shift+F10.
        for token in (
            "fn build_menu(edge: Edge, parent: &gtk::Box) -> (gtk::Popover, gtk::Button)",
            "gdk::Key::Menu",
            "menu_position(edge)",
        ):
            self.assertIn(token, main_src, f"main.rs missing window-menu convention {token!r}")

    def test_context_menu_action_order_matches_wcos_conventions(self) -> None:
        explorer_src = EXPLORER_RS.read_text(encoding="utf-8")
        menu_fn = re.search(
            r"fn show_menu\(self: &Rc<Self>\) \{(?P<body>.*?)\n    \}",
            explorer_src,
            re.DOTALL,
        )
        self.assertIsNotNone(menu_fn, "show_menu() not found in explorer.rs")
        body = menu_fn.group("body")

        blocks = re.findall(r"items\.extend\(\[(.*?)\]\);", body, re.DOTALL)
        self.assertEqual(
            len(blocks),
            2,
            f"Expected 2 context-menu item blocks (trash + normal), found {len(blocks)}",
        )
        trash_labels = tuple(re.findall(r'\("([^"]+)",\s*\d+\)', blocks[0]))
        normal_labels = tuple(re.findall(r'\("([^"]+)",\s*\d+\)', blocks[1]))

        self.assertEqual(
            trash_labels,
            EXPECTED_TRASH_CONTEXT_MENU,
            f"Recycle Bin context-menu order drifted: {trash_labels}",
        )
        self.assertEqual(
            normal_labels,
            EXPECTED_NORMAL_CONTEXT_MENU,
            f"Normal folder context-menu order drifted: {normal_labels}",
        )
        self.assertEqual(len(trash_labels), len(set(trash_labels)))
        self.assertEqual(len(normal_labels), len(set(normal_labels)))

    def test_zero_duplicate_settings_controls_across_shell_surfaces(self) -> None:
        personalize_src = PERSONALIZE_RS.read_text(encoding="utf-8")

        # Settings app keeps unique section headings and unique switch_row titles.
        headings = re.findall(r'section_heading\("([^"]+)"\)', personalize_src)
        self.assertGreaterEqual(len(headings), 8)
        self.assertEqual(
            len(headings),
            len(set(headings)),
            f"Duplicate Settings section headings: {headings}",
        )
        switch_titles = re.findall(r'switch_row\(\s*"([^"]+)"', personalize_src)
        self.assertGreaterEqual(len(switch_titles), 4)
        self.assertEqual(
            len(switch_titles),
            len(set(switch_titles)),
            f"Duplicate Settings switch labels: {switch_titles}",
        )

        # No other desktop surface saves shell.conf or duplicates shell settings switches.
        for path in (START_RS, SECURITY_PANEL_RS, EXPLORER_RS, TRAY_FLYOUT_RS):
            src = path.read_text(encoding="utf-8")
            self.assertNotIn(
                "settings::save_atomic",
                src,
                f"{path.name} must not save shell settings directly",
            )
            self.assertNotIn(
                "gtk::Switch",
                src,
                f"{path.name} must not embed duplicate settings switches",
            )

        # Compatibility Center never writes shell.conf.
        center_src = CENTER_RS.read_text(encoding="utf-8")
        self.assertNotIn("settings::save_atomic", center_src)

    def test_has_zero_network_imports_and_shell_state_is_offline(self) -> None:
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)

        for path in (ADDRESS_RS, PINNED_RS, LOCAL_FILES_RS, SETTINGS_RS):
            src = path.read_text(encoding="utf-8")
            self.assertNotIn("std::net", src, f"{path.name} must not use std::net")


if __name__ == "__main__":
    unittest.main()
