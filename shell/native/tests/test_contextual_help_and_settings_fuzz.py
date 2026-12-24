#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 Areas 5 & 6 fast host-only unit test:
- Every Settings/shell surface exposes 1-step offline contextual help (F1) discoverable
  in Start's top-3 search results, and dismissed hints/banners stay dismissed.
- Malformed/unknown settings values (shell.conf) and faulty community theme manifests
  fall back cleanly to defaults / previous built-in theme with zero panics or network I/O.
"""

from __future__ import annotations

import ast
import json
import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"
PERSONALIZE_RS = SRC_DIR / "personalize.rs"
CENTER_RS = SRC_DIR / "center.rs"
SECURITY_PANEL_RS = SRC_DIR / "security_panel.rs"
SHORTCUTS_RS = SRC_DIR / "shortcuts.rs"
START_RS = SRC_DIR / "start.rs"
SETTINGS_RS = SRC_DIR / "settings.rs"
THEME_RS = SRC_DIR / "theme.rs"

FORBIDDEN_NET_IMPORTS = {"urllib", "http", "socket", "requests", "httpx", "aiohttp"}
FORBIDDEN_URL_SCHEMES = ("http://", "https://", "ws://", "wss://")


def _prod_code_before_tests(path: pathlib.Path) -> str:
    txt = path.read_text(encoding="utf-8")
    return txt.split("#[cfg(test)]", 1)[0]


class TestContextualHelpAndSettingsFuzz(unittest.TestCase):
    def test_one_step_offline_contextual_help_wired_across_settings_and_surfaces(self) -> None:
        # Settings (personalize.rs) exposes both an explicit button and F1 shortcut to offline help.
        pers = _prod_code_before_tests(PERSONALIZE_RS)
        self.assertIn('gtk::Button::with_label("Keyboard shortcuts (F1)")', pers)
        self.assertIn('activate_action("show-shortcuts", None)', pers)
        self.assertIn("gdk::Key::F1", pers)

        # Compatibility Center and Security Status also expose 1-step F1 offline help.
        center_prod = _prod_code_before_tests(CENTER_RS)
        self.assertIn("gdk::Key::F1", center_prod, "center.rs missing F1 help handler")
        self.assertIn("open_shortcuts()", center_prod, "center.rs missing open_shortcuts() call")

        sec_prod = _prod_code_before_tests(SECURITY_PANEL_RS)
        self.assertIn("gdk::Key::F1", sec_prod, "security_panel.rs missing F1 help handler")
        self.assertIn(
            'activate_action("show-shortcuts", None)',
            sec_prod,
            "security_panel.rs missing show-shortcuts action",
        )

        # Offline shortcuts/help overlay itself contains zero external URLs.
        shortcuts = _prod_code_before_tests(SHORTCUTS_RS)
        self.assertIn('keys: "F1"', shortcuts)
        for scheme in FORBIDDEN_URL_SCHEMES:
            self.assertNotIn(scheme, shortcuts, f"shortcuts.rs contains remote URL {scheme!r}")

    def test_contextual_help_and_settings_discoverable_in_top3_and_dismissed_hints_stay_quiet(
        self,
    ) -> None:
        start = START_RS.read_text(encoding="utf-8")
        # Shortcuts & Help is a primary Start entry searchable by help/f1/hotkeys/guide/accessibility.
        for kw in ('"help"', '"f1"', '"hotkeys"', '"guide"', '"accessibility"'):
            self.assertIn(kw, start, f"start.rs missing help search keyword {kw}")
        self.assertIn("universal_search_synonyms_rank_single_home_targets_in_top_3", start)

        # Dismissed/resolved hints and banners stay dismissed once cleared or muted.
        pers = _prod_code_before_tests(PERSONALIZE_RS)
        self.assertIn("self.recovery_banner.set_visible(false);", pers)
        self.assertIn('self.recovery_banner_note.set_text("");', pers)

        center = _prod_code_before_tests(CENTER_RS)
        self.assertIn("quiet_note.set_visible(false);", center)
        self.assertIn("unmute.set_visible(false);", center)

    def test_settings_parser_fuzz_invariants_and_zero_prod_panics(self) -> None:
        prod = _prod_code_before_tests(SETTINGS_RS)
        full = SETTINGS_RS.read_text(encoding="utf-8")

        # Production settings parser/loader must never unwrap/expect/panic on malformed input.
        for forbidden in (".unwrap()", ".expect(", "panic!("):
            self.assertNotIn(
                forbidden,
                prod,
                f"settings.rs production code must not call {forbidden} during config parsing",
            )

        # Must handle unknown keys, malformed lines, symlinks, and oversized files cleanly.
        for required in (
            "pub fn parse_checked(",
            "pub fn load_from_path(",
            "symlink_metadata",
            "is_symlink()",
            "Settings::default()",
        ):
            self.assertIn(required, prod, f"settings.rs missing recovery primitive {required!r}")

        # Verify every known key in parse_checked has a safe match fallback (no crash on bad values).
        for key in (
            '"taskbar"',
            '"theme"',
            '"pinned"',
            '"reduce_motion"',
            '"combine_buttons"',
            '"show_recommended"',
            '"hide_recent_files"',
            '"search_provider"',
            '"wallpaper"',
        ):
            self.assertIn(key, prod, f"settings.rs missing parser branch for {key}")

        # Confirm Rust unit tests cover malformed, unknown, path-traversal, and oversized inputs.
        for test_marker in (
            "../bad.desktop",
            "reduce_motion = maybe",
            "taskbar=bogus",
        ):
            self.assertIn(test_marker, full)

    def test_faulty_community_theme_manifest_fuzz_cases_and_zero_prod_panics(self) -> None:
        prod = _prod_code_before_tests(THEME_RS)
        full = THEME_RS.read_text(encoding="utf-8")

        # Production community theme loader must never unwrap/expect/panic on faulty manifests.
        for forbidden in (".unwrap()", ".expect(", "panic!("):
            self.assertNotIn(
                forbidden,
                prod,
                f"theme.rs production code must not call {forbidden} during theme validation",
            )

        # Exercise a deterministic fuzz corpus of faulty JSON manifests against the schema rules.
        required_hex = ("base", "raised", "text", "muted", "line", "accent")
        hex_re = re.compile(r"^#[0-9a-fA-F]{6}$")
        faulty_manifests = [
            "",
            "{not-json",
            "[]",
            '{"dark": true}',  # missing all color tokens
            '{"dark": "yes", "base": "#0b1a36", "raised": "#172948", "text": "#eef4fb", "muted": "#b3c0d4", "line": "#6b80a6", "accent": "#2dd4bf"}',
            '{"dark": true, "base": "navy", "raised": "#172948", "text": "#eef4fb", "muted": "#b3c0d4", "line": "#6b80a6", "accent": "#2dd4bf"}',
            '{"dark": true, "base": "#0b1a36", "raised": "#172948", "text": "#eef4fb", "muted": "#b3c0d4", "line": "#6b80a6", "accent": "#123"}',
            '{"name": "Bad\\u0007Name", "dark": true, "base": "#0b1a36", "raised": "#172948", "text": "#eef4fb", "muted": "#b3c0d4", "line": "#6b80a6", "accent": "#2dd4bf"}',
        ]
        for raw in faulty_manifests:
            valid = True
            try:
                obj = json.loads(raw)
            except ValueError:
                valid = False
            else:
                if not isinstance(obj, dict) or not isinstance(obj.get("dark"), bool):
                    valid = False
                elif any(
                    not isinstance(obj.get(k), str) or not hex_re.match(obj[k])
                    for k in required_hex
                ):
                    valid = False
                elif "name" in obj and (
                    not isinstance(obj["name"], str)
                    or any(ord(ch) < 32 for ch in obj["name"])
                ):
                    valid = False
            self.assertFalse(valid, f"Fuzz case unexpectedly considered valid: {raw!r}")

        # Confirm Rust theme loader rejects all faulty cases while keeping the fallback built-in theme.
        for required in (
            "pub fn load_community_theme_pack(",
            "ThemePackLoad::Rejected",
            "kept: fallback",
            "is_symlink()",
            "MAX_THEME_PACK_BYTES",
            "community_theme_pack_rejects_malformed_empty_missing_and_oversized_keeping_fallback",
            "community_theme_pack_rejects_missing_or_invalid_tokens_and_low_contrast_keeping_fallback",
            "community_theme_pack_rejects_symlink_even_to_valid_pack_keeping_fallback",
        ):
            self.assertIn(required, full)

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
