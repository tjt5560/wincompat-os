#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test for Settings (personalize.rs) & OOBE privacy/theme defaults parity.

Verifies lockstep across ``shell/native/src/{personalize,oobe,settings,theme,geometry,wallpaper}.rs``,
``docs/design/DESKTOP_THEMES.md``, ``installer/answer_file.py``, and ``installer/install_plan.py``:
  1. All three original themes (Aurora Dark preselected first, Glass Silk Light, Dusk Ridges Dark)
     stay in lockstep across Rust UI, wallpaper CSS, design doc, and installer answer schema.
  2. 150% and 200% HiDPI scaling tokens and dynamic ``window_size_for_screen`` clamping in
     ``geometry.rs``, ``personalize.rs``, and ``oobe.rs``, plus focus-visible outlines in ``theme.rs``.
  3. Default-OFF telemetry/data-sharing & optional-AI/ad-free posture (with separate opt-out
     anonymous update checks and neutral un-preselected search choice) in lockstep with
     ``installer/answer_file.py`` and ``installer/install_plan.py`` ``firstboot_oobe.json``.
  4. Keyboard-only navigation (``Escape``, ``F1``, ``grab_focus``, ``connect_activate``),
     accessible labels, and plain-text-only labels (no Pango markup).
  5. Strict ``MPL-2.0`` SPDX headers, safe Rust (zero ``unsafe``), and zero-network invariants.

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import importlib.util
import re
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"

PERSONALIZE_RS = SRC_DIR / "personalize.rs"
OOBE_RS = SRC_DIR / "oobe.rs"
SETTINGS_RS = SRC_DIR / "settings.rs"
THEME_RS = SRC_DIR / "theme.rs"
GEOMETRY_RS = SRC_DIR / "geometry.rs"
WALLPAPER_RS = SRC_DIR / "wallpaper.rs"
THEMES_DOC = REPO_ROOT / "docs" / "design" / "DESKTOP_THEMES.md"
ANSWER_FILE_PY = REPO_ROOT / "installer" / "answer_file.py"
INSTALL_PLAN_PY = REPO_ROOT / "installer" / "install_plan.py"

RUST_MODULES = (
    PERSONALIZE_RS,
    OOBE_RS,
    SETTINGS_RS,
    THEME_RS,
    GEOMETRY_RS,
    WALLPAPER_RS,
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


def _load_answer_file_module():
    spec = importlib.util.spec_from_file_location("wcos_answer_file_parity", ANSWER_FILE_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestSettingsPersonalizeAndOobePrivacyThemeParityContract(unittest.TestCase):
    def test_three_original_themes_parity_across_personalize_oobe_theme_and_answer_file(self) -> None:
        """Aurora (dark, first/default), Glass Silk (light), and Dusk Ridges (dark) stay in lockstep."""
        answer_file = _load_answer_file_module()
        theme_src = _prod_code(THEME_RS)
        personalize_src = _prod_code(PERSONALIZE_RS)
        oobe_src = _prod_code(OOBE_RS)
        settings_src = _prod_code(SETTINGS_RS)
        wallpaper_src = _prod_code(WALLPAPER_RS)
        doc_src = THEMES_DOC.read_text(encoding="utf-8")

        # Shared theme slugs and default across installer answer schema and Rust Theme/Settings.
        self.assertEqual(
            answer_file.ALLOWED_THEMES,
            frozenset({"aurora", "glass-silk", "dusk-ridges"}),
        )
        self.assertEqual(answer_file.AnswerConfig().theme, "aurora")
        self.assertIn("#[default]\n    Aurora,", theme_src)
        self.assertIn("theme: Theme::Aurora,", settings_src)
        self.assertIn("theme: Theme::Aurora,", oobe_src)

        # Theme slugs and dark/light polarity in theme.rs.
        for slug in ('"aurora"', '"glass-silk"', '"dusk-ridges"'):
            self.assertIn(slug, theme_src, f"theme.rs missing slug {slug}")
        self.assertRegex(theme_src, r"Theme::Aurora\s*=>\s*Palette\s*\{\s*dark:\s*true,")
        self.assertRegex(theme_src, r"Theme::GlassSilk\s*=>\s*Palette\s*\{\s*dark:\s*false,")
        self.assertRegex(theme_src, r"Theme::DuskRidges\s*=>\s*Palette\s*\{\s*dark:\s*true,")

        # Settings > Personalize display names and exact button order.
        for label in ('"Aurora (Dark)"', '"Glass Silk (Light)"', '"Dusk Ridges (Dark)"'):
            self.assertIn(label, personalize_src, f"personalize.rs missing theme label {label}")
        self.assertIn(
            "[Theme::Aurora, Theme::GlassSilk, Theme::DuskRidges]",
            personalize_src,
        )

        # OOBE THEME_CARDS order, mode labels, and swatch classes match theme.rs CSS + DESKTOP_THEMES.md.
        oobe_titles = re.findall(r'title:\s*"(Aurora|Glass Silk|Dusk Ridges)"', oobe_src)
        self.assertEqual(oobe_titles, ["Aurora", "Glass Silk", "Dusk Ridges"])
        for swatch in (
            "wcos-oobe-swatch-aurora",
            "wcos-oobe-swatch-glass-silk",
            "wcos-oobe-swatch-dusk-ridges",
        ):
            self.assertIn(swatch, oobe_src, f"oobe.rs missing swatch class {swatch}")
            self.assertIn(swatch, theme_src, f"theme.rs missing swatch class {swatch}")

        # Per-theme clean-room default wallpaper CSS exists for all three themes.
        for variant in ("Theme::Aurora =>", "Theme::GlassSilk =>", "Theme::DuskRidges =>"):
            self.assertIn(variant, wallpaper_src, f"wallpaper.rs missing branch {variant}")

        # Design doc lists Aurora first, then Glass Silk, then Dusk Ridges.
        idx_a = doc_src.index("**Aurora** (dark)")
        idx_g = doc_src.index("**Glass Silk** (light)")
        idx_d = doc_src.index("**Dusk Ridges** (dark)")
        self.assertLess(idx_a, idx_g)
        self.assertLess(idx_g, idx_d)

    def test_hidpi_150_and_200_dpi_scaling_tokens_and_panel_clamping(self) -> None:
        """150%/200% DPI scaling tokens, panel clamping, and focus outlines stay intact."""
        geom_full = GEOMETRY_RS.read_text(encoding="utf-8")
        personalize_src = _prod_code(PERSONALIZE_RS)
        oobe_src = _prod_code(OOBE_RS)
        theme_src = _prod_code(THEME_RS)

        # geometry.rs clamps windows for 100%, 150%, and 200% scaling and covers them in unit tests.
        for token in (
            "pub fn window_size_for_screen(",
            "fn bottom_bar_at_100_150_200()",
            "fn p2_p3_all_four_edges_and_start_stay_on_screen_at_100_150_200_scaling()",
            "fn window_size_clamps_for_150_and_200_percent_scaling()",
            "(1.5, 853, 480)",
            "(2.0, 640, 360)",
            "window_size_for_screen(540, 560, 853, 480)",
            "window_size_for_screen(540, 560, 640, 360)",
        ):
            self.assertIn(token, geom_full, f"geometry.rs missing HiDPI token {token!r}")

        # Both Personalize and OOBE clamp window size to logical screen geometry on show.
        self.assertIn(
            "crate::geometry::window_size_for_screen(540, 560, g.width(), g.height())",
            personalize_src,
        )
        self.assertIn(
            "crate::geometry::window_size_for_screen(580, 620, g.width(), g.height())",
            oobe_src,
        )

        # Theme stylesheet provides crisp focus-visible rings for keyboard users at all scales.
        for selector in (
            "button:focus-visible { outline: 2px solid @wcos_accent; }",
            "switch:focus-visible { outline: 2px solid @wcos_accent; outline-offset: 2px; }",
            "expander > title:focus-visible { outline: 2px solid @wcos_accent; outline-offset: 2px; }",
            ".wcos-oobe-theme-card:focus-visible {{ outline: 2px solid @wcos_accent; outline-offset: 2px; }}",
        ):
            self.assertIn(selector, theme_src, f"theme.rs missing focus-visible rule {selector!r}")

    def test_default_off_telemetry_privacy_and_zero_ai_or_ad_bloat_parity(self) -> None:
        """Telemetry, data-sharing, optional AI/ads, and search defaults stay locked OFF across schemas."""
        answer_file = _load_answer_file_module()
        cfg = answer_file.AnswerConfig()
        oobe_src = _prod_code(OOBE_RS)
        personalize_src = _prod_code(PERSONALIZE_RS)
        settings_src = _prod_code(SETTINGS_RS)
        install_plan_src = INSTALL_PLAN_PY.read_text(encoding="utf-8")

        # Installer AnswerConfig defaults: local account, all telemetry/data-sharing/ads OFF,
        # anonymous updates ON (separate opt-out), neutral search OFF.
        self.assertEqual(cfg.account_type, "local")
        self.assertTrue(cfg.offline_mode)
        self.assertFalse(cfg.diagnostic_reports)
        self.assertFalse(cfg.security_cloud_lookups)
        self.assertFalse(cfg.security_sample_upload)
        self.assertFalse(cfg.location_services)
        self.assertFalse(cfg.ads_and_promotions)
        self.assertFalse(cfg.bundled_third_party_apps)
        self.assertTrue(cfg.anonymous_update_checks)
        self.assertEqual(cfg.search_choice, "none")

        # OOBE PrivacyChoices::default() matches AnswerConfig 1:1.
        for token in (
            "diagnostic_reports: false,",
            "security_cloud_lookups: false,",
            "location_services: false,",
            "anonymous_update_checks: true,",
            "oobe_completed: false,",
            "pub fn all_data_sharing_off(&self) -> bool",
            "search: SearchSelection::Unselected,",
        ):
            self.assertIn(token, oobe_src, f"oobe.rs missing privacy default {token!r}")

        # Every DATA_SHARING_ITEMS entry defaults OFF; UPDATES_ITEM is separate and defaults ON.
        ds_block = re.search(
            r"pub const DATA_SHARING_ITEMS:\s*&\[PrivacyItemSpec\]\s*=\s*&\[(?P<body>.*?)\n\];",
            oobe_src,
            re.DOTALL,
        )
        self.assertIsNotNone(ds_block, "DATA_SHARING_ITEMS missing from oobe.rs")
        ds_body = ds_block.group("body")
        self.assertEqual(
            re.findall(r'id:\s*"([^"]+)"', ds_body),
            ["diagnostic_reports", "security_cloud_lookups", "location_services"],
        )
        self.assertNotIn("default_on: true", ds_body)
        self.assertNotIn("is_updates: true", ds_body)
        self.assertRegex(
            oobe_src,
            r'pub const UPDATES_ITEM:\s*PrivacyItemSpec\s*=\s*PrivacyItemSpec\s*\{[^}]*default_on:\s*true,[^}]*is_updates:\s*true,',
        )

        # Settings::default() keeps Recommended OFF and web search OFF.
        self.assertIn("show_recommended: false,", settings_src)
        self.assertIn("search_provider: SearchProvider::None,", settings_src)

        # Personalize wires all three DATA_SHARING_ITEMS + UPDATES_ITEM with "What is sent"
        # disclosures and resets both shell.conf and privacy.conf to safe defaults on Reset.
        for token in (
            "privacy_disclosure_row(&DATA_SHARING_ITEMS[0])",
            "privacy_disclosure_row(&DATA_SHARING_ITEMS[1])",
            "privacy_disclosure_row(&DATA_SHARING_ITEMS[2])",
            "privacy_disclosure_row(&UPDATES_ITEM)",
            'gtk::Expander::new(Some("What is sent"))',
            "let def = Settings::default();",
            "p.commit_privacy(def_priv);",
        ):
            self.assertIn(token, personalize_src, f"personalize.rs missing privacy control {token!r}")

        # firstboot_oobe.json schema lockstep between installer/install_plan.py and oobe.rs,
        # including atomic 0600 symlink-safe saves.
        for key in (
            "schema_version",
            "oobe_pending",
            "offline_mode",
            "account_type",
            "username",
            "theme",
            "diagnostic_reports",
            "security_cloud_lookups",
            "security_sample_upload",
            "location_services",
            "ads_and_promotions",
            "bundled_third_party_apps",
            "anonymous_update_checks",
        ):
            self.assertIn(f'"{key}"', install_plan_src, f"install_plan.py missing OOBE flag key {key!r}")
            self.assertRegex(
                oobe_src,
                rf'\\?"{re.escape(key)}\\?"',
                f"oobe.rs missing OOBE flag key {key!r}",
            )
        self.assertIn(".mode(0o600)", oobe_src)
        self.assertIn("fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))", oobe_src)

        # Zero forced/default-ON optional AI assistant or ad/promotion toggles in shell UI.
        for path in (PERSONALIZE_RS, OOBE_RS, SETTINGS_RS):
            lower = _prod_code(path).lower()
            for forbidden in (
                "copilot",
                "ai_assistant",
                "enable_ai",
                "sponsored",
                "suggested",
                "telemetry_enabled: true",
            ):
                self.assertNotIn(
                    forbidden,
                    lower,
                    f"{path.name} must not contain forced AI/ad/telemetry token {forbidden!r}",
                )

    def test_keyboard_only_navigation_and_accessible_labels_in_personalize_and_oobe(self) -> None:
        """Both Personalize and OOBE support full keyboard-only navigation and plain-text a11y labels."""
        personalize_src = _prod_code(PERSONALIZE_RS)
        oobe_src = _prod_code(OOBE_RS)

        for token in (
            "pub fn should_close_on_key(key: gdk::Key) -> bool",
            "key == gdk::Key::Escape",
            "key == gdk::Key::F1",
            "gtk::EventControllerKey::new()",
            "btn.grab_focus();",
            "p.custom_search_entry.grab_focus();",
            "panel.wallpaper_entry.connect_activate(",
            ".custom_search_entry\n                .connect_activate(",
            "sw.update_property(&[gtk::accessible::Property::Label(title)]);",
            'Property::Label("Web search provider")',
            'Property::Label("Reset to defaults")',
            '"Clear recent files history"',
        ):
            self.assertIn(token, personalize_src, f"personalize.rs missing keyboard/a11y token {token!r}")

        for token in (
            "key == gdk::Key::Escape",
            "gtk::EventControllerKey::new()",
            "cont.grab_focus();",
            "centry.grab_focus();",
            "Property::Label(",
        ):
            self.assertIn(token, oobe_src, f"oobe.rs missing keyboard/a11y token {token!r}")

        # Plain-text labels only (never parse Pango markup on untrusted or settings strings).
        self.assertIn("set_use_markup(false)", personalize_src)
        for path in (PERSONALIZE_RS, OOBE_RS):
            src = _prod_code(path)
            self.assertNotIn("set_markup(", src, f"{path.name} must not call set_markup")
            self.assertNotIn("set_use_markup(true)", src, f"{path.name} must not enable markup")

    def test_spdx_safe_rust_and_zero_network_invariants(self) -> None:
        """All covered Python and Rust files keep MPL-2.0 SPDX, safe Rust, and zero network."""
        this_file = Path(__file__).resolve()
        for py_path in (this_file, ANSWER_FILE_PY):
            head = "\n".join(py_path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"{py_path.name} missing MPL-2.0 SPDX")
            imported = _imported_roots(py_path)
            self.assertEqual(
                imported & FORBIDDEN_PY_NET_IMPORTS,
                set(),
                f"{py_path.name} imported forbidden network module(s): {imported & FORBIDDEN_PY_NET_IMPORTS}",
            )

        for rs_path in RUST_MODULES:
            full = rs_path.read_text(encoding="utf-8")
            head = "\n".join(full.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"{rs_path.name} missing MPL-2.0 SPDX")
            self.assertIsNone(
                re.search(r"\bunsafe\s*(?:\{|fn\b|impl\b|trait\b|extern\b)", full),
                f"{rs_path.name} must not contain unsafe Rust",
            )
            lower = full.lower()
            for forbidden in ("std::net", "tcpstream", "udpsocket", "reqwest", "http://", "https://", "ws://", "wss://"):
                self.assertNotIn(forbidden, lower, f"{rs_path.name} contains forbidden network token {forbidden!r}")


if __name__ == "__main__":
    unittest.main()
