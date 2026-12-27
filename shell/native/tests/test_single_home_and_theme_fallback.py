#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 Areas 3 & 6 structural test: single-home settings inventory (zero duplicate
settings controls across Settings, Start, and Security Status) and faulty community
theme pack fallback contract."""

from __future__ import annotations

import ast
import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"
PERSONALIZE_RS = SRC_DIR / "personalize.rs"
START_RS = SRC_DIR / "start.rs"
SECURITY_PANEL_RS = SRC_DIR / "security_panel.rs"
THEME_RS = SRC_DIR / "theme.rs"
THEME_DOC = REPO_ROOT / "docs" / "shell" / "THEME_AUTHORING.md"

EXPECTED_SETTINGS_HEADINGS = (
    "Theme",
    "Wallpaper",
    "Taskbar position",
    "Taskbar buttons",
    "Start menu and privacy",
    "Web search",
    "Motion",
    "Privacy & updates",
    "About / Live session",
    "Defaults",
)
EXPECTED_SETTINGS_SECTION_SLUGS = (
    "theme-wallpaper",
    "taskbar",
    "privacy-updates",
    "search-provider",
    "about-live",
)
FORBIDDEN_NET_IMPORTS = {"urllib", "http", "socket", "requests", "httpx", "aiohttp"}


class TestSingleHomeAndThemeFallback(unittest.TestCase):
    def test_settings_sections_have_single_canonical_home(self) -> None:
        src = PERSONALIZE_RS.read_text(encoding="utf-8")
        headings = re.findall(r'section_heading\("([^"]+)"\)', src)
        self.assertEqual(
            len(headings),
            len(set(headings)),
            f"Duplicate Settings section headings found: {headings}",
        )
        for expected in EXPECTED_SETTINGS_HEADINGS:
            self.assertIn(
                expected,
                headings,
                f"Expected canonical Settings section {expected!r} missing from personalize.rs",
            )

    def test_start_only_jumps_to_single_settings_home_with_zero_duplicate_controls(self) -> None:
        src = START_RS.read_text(encoding="utf-8")
        # Extract slugs from settings_section_apps()
        fn_match = re.search(
            r"fn settings_section_apps\(\) -> Vec<App> \{(?P<body>.*?)\n\}",
            src,
            re.DOTALL,
        )
        self.assertIsNotNone(fn_match, "settings_section_apps() not found in start.rs")
        body = fn_match.group("body")
        slugs = re.findall(r'\(\s*"([a-z0-9-]+)",\s*"Settings:', body)
        self.assertEqual(
            tuple(slugs),
            EXPECTED_SETTINGS_SECTION_SLUGS,
            f"Unexpected Settings jump slugs in start.rs: {slugs}",
        )
        self.assertEqual(len(slugs), len(set(slugs)), "Duplicate Settings jump slugs in start.rs")
        self.assertIn("SETTINGS_SECTION_PREFIX", body)

        # Start menu must not embed duplicate settings mutation controls.
        for forbidden in ("gtk::Switch", "gtk::CheckButton", "settings::save"):
            self.assertNotIn(
                forbidden,
                src,
                f"start.rs must not contain duplicate settings control {forbidden!r}",
            )

    def test_security_status_is_strictly_read_only_with_zero_settings_controls(self) -> None:
        src = SECURITY_PANEL_RS.read_text(encoding="utf-8")
        # The only permitted entry is the search field that filters displayed activity.
        # It changes visibility only and cannot edit settings or stored receipts.
        field = "activity_search: std::cell::RefCell<Option<gtk::Entry>>,"
        constructor = "let search = gtk::Entry::new();"
        self.assertEqual(src.count(field), 1)
        self.assertEqual(src.count(constructor), 1)
        activity = src.split("app_receipts::Section::Activity(activity) => {", 1)[1]
        activity = activity.split("const MAX_SNAPSHOT_BYTES", 1)[0]
        self.assertIn(constructor, activity)
        search = activity.split(constructor, 1)[1].split(
            "search.grab_focus_without_selecting();", 1)[0]
        self.assertIn(
            "search.connect_changed(move |entry| apply_search(entry.text().as_str()));", search)
        self.assertIn("let visible = app_receipts::matches(receipt, query)", search)
        self.assertIn("card.set_visible(visible);", search)
        self.assertIn("let apply = Rc::new(apply);", search)
        self.assertIn("let apply_search = apply.clone();", search)
        self.assertEqual(src.count("gtk::ToggleButton::with_label"), 1)
        self.assertIn("let button = gtk::ToggleButton::with_label(label);", search)
        self.assertIn("selected_outcome.set(index);", search)
        self.assertIn("let visible = app_receipts::matches(receipt, query)", search)
        self.assertIn("&& app_receipts::matches_outcome(receipt, outcome);", search)
        src = src.replace(field, "", 1).replace(constructor, "", 1)
        for forbidden in (
            "gtk::Switch",
            "gtk::CheckButton",
            "gtk::Entry",
            "settings::save",
        ):
            self.assertNotIn(
                forbidden,
                src,
                f"security_panel.rs must stay read-only without {forbidden!r}",
            )

    def test_faulty_community_theme_pack_fallback_contract(self) -> None:
        src = THEME_RS.read_text(encoding="utf-8")
        for required_symbol in (
            "pub const MAX_THEME_PACK_BYTES",
            "pub enum ThemePackLoad",
            "pub fn load_community_theme_pack",
            "symlink_metadata",
            "is_symlink()",
            "kept: fallback",
            "community_theme_pack_rejects_malformed_empty_missing_and_oversized_keeping_fallback",
            "community_theme_pack_rejects_missing_or_invalid_tokens_and_low_contrast_keeping_fallback",
            "community_theme_pack_rejects_symlink_even_to_valid_pack_keeping_fallback",
        ):
            self.assertIn(
                required_symbol,
                src,
                f"theme.rs missing required fallback contract element {required_symbol!r}",
            )

        doc = THEME_DOC.read_text(encoding="utf-8")
        self.assertIn("Safe fallback on faulty packs", doc)
        self.assertIn("load_community_theme_pack", doc)

    def test_has_zero_network_imports(self) -> None:
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
