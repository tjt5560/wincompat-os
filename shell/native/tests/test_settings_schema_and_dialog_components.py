#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 Areas 3, 4 & 6 structural test: shared shell/installer settings schema
validation & safe defaults, <=3-step progressive disclosure without a terminal,
shared system dialog components, and neutral/un-preselected search choice (ADR-0006 #8)."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import pathlib
import re
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"

SETTINGS_RS = SRC_DIR / "settings.rs"
SEARCH_PROVIDER_RS = SRC_DIR / "search_provider.rs"
INSTALL_HANDOFF_RS = SRC_DIR / "install_handoff.rs"
PERSONALIZE_RS = SRC_DIR / "personalize.rs"
OOBE_RS = SRC_DIR / "oobe.rs"
EXPLORER_RS = SRC_DIR / "explorer.rs"
SECURITY_PANEL_RS = SRC_DIR / "security_panel.rs"
SHORTCUTS_RS = SRC_DIR / "shortcuts.rs"
CENTER_RS = SRC_DIR / "center.rs"
ANSWER_FILE_PY = REPO_ROOT / "installer" / "answer_file.py"

FORBIDDEN_NET_IMPORTS = {"urllib", "http", "socket", "requests", "httpx", "aiohttp"}


def _load_answer_file_module():
    spec = importlib.util.spec_from_file_location("wcos_installer_answer_file", ANSWER_FILE_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestSettingsSchemaAndDialogComponents(unittest.TestCase):
    def test_shared_shell_and_installer_settings_schema_validates_and_falls_back(self) -> None:
        answer_file = _load_answer_file_module()
        settings_src = SETTINGS_RS.read_text(encoding="utf-8")
        handoff_src = INSTALL_HANDOFF_RS.read_text(encoding="utf-8")

        # Both shell.conf and installer answer_file share the 64 KiB cap and 3 clean-room themes.
        self.assertEqual(answer_file.MAX_INPUT_BYTES, 64 * 1024)
        self.assertIn("pub const MAX_SETTINGS_BYTES: usize = 64 * 1024;", settings_src)
        self.assertEqual(answer_file.ALLOWED_THEMES, frozenset({"aurora", "glass-silk", "dusk-ridges"}))
        for slug in ("aurora", "glass-silk", "dusk-ridges"):
            self.assertIn(f'"{slug}"', handoff_src)

        # Shell Settings::default() keeps safe, private defaults.
        for token in (
            "taskbar: Edge::Bottom,",
            "theme: Theme::Aurora,",
            "reduce_motion: false,",
            "combine_buttons: true,",
            "show_recommended: false,",
            "hide_recent_files: false,",
            "search_provider: SearchProvider::None,",
            "wallpaper: WallpaperChoice::ThemeDefault,",
            "pub fn parse_checked(text: &str) -> (Settings, bool)",
        ):
            self.assertIn(token, settings_src, f"settings.rs missing default/schema invariant {token!r}")

        # Exercise live installer/answer_file.py validation and safe fallback on unknown/corrupt inputs.
        with tempfile.TemporaryDirectory(prefix="wcos-schema-fuzz-") as td:
            root = pathlib.Path(td)

            # 1. Corrupt JSON falls back cleanly to safe defaults.
            bad_json = root / "corrupt.json"
            bad_json.write_text("{not valid json", encoding="utf-8")
            cfg, findings = answer_file.load_answer_file_or_defaults(bad_json)
            self.assertTrue(findings, "corrupt JSON must produce validation findings")
            self.assertEqual(cfg.theme, "aurora")
            self.assertEqual(cfg.search_choice, "none")
            self.assertFalse(cfg.diagnostic_reports)
            self.assertFalse(cfg.security_cloud_lookups)
            self.assertFalse(cfg.location_services)
            self.assertTrue(cfg.anonymous_update_checks)

            # 2. Unknown section, unknown key, invalid theme, and invalid search choice are rejected
            #    by load_answer_file and fall back safely in load_answer_file_or_defaults.
            hostile = root / "hostile.json"
            hostile.write_text(
                json.dumps(
                    {
                        "meta": {"schema_version": 1, "mode": "interactive"},
                        "install": {"theme": "neon-invalid", "unknown_key": True},
                        "search": {"choice": "bogus-engine", "custom_url": ""},
                        "rogue_section": {"x": 1},
                    }
                ),
                encoding="utf-8",
            )
            _cfg_strict, strict_findings = answer_file.load_answer_file(hostile)
            self.assertGreaterEqual(len(strict_findings), 1)
            cfg_fallback, fallback_findings = answer_file.load_answer_file_or_defaults(hostile)
            self.assertTrue(fallback_findings)
            self.assertEqual(cfg_fallback.theme, "aurora")
            self.assertEqual(cfg_fallback.search_choice, "none")

            # 3. Symlinked answer file is refused fail-closed.
            target = root / "real.json"
            target.write_text("{}", encoding="utf-8")
            link = root / "link.json"
            os.symlink(target, link)
            cfg_link, link_findings = answer_file.load_answer_file_or_defaults(link)
            self.assertTrue(link_findings, "symlinked answer file must be rejected")
            self.assertEqual(cfg_link.theme, "aurora")

    def test_advanced_options_reachable_in_three_steps_without_terminal(self) -> None:
        personalize_src = PERSONALIZE_RS.read_text(encoding="utf-8")
        handoff_src = INSTALL_HANDOFF_RS.read_text(encoding="utf-8")

        # Progressive disclosure expanders in Settings and Install Handoff (1 click from simple view).
        self.assertIn('gtk::Expander::new(Some("What is sent"))', personalize_src)
        self.assertIn('gtk::Expander::new(Some("What is sent"))', handoff_src)

        # Custom wallpaper, custom search URL, recovery/defaults, and linked panels are all
        # direct GUI controls (1-2 clicks, zero terminal needed).
        for token in (
            'Property::Label("Custom wallpaper path")',
            'Property::Label("Apply custom wallpaper")',
            '"Custom search URL template"',
            '"Apply custom search provider"',
            'app_clone.activate_action("show-install", None);',
            'app_clone.activate_action("show-shortcuts", None);',
            'app_clone.activate_action("show-center", None);',
            'app_clone.activate_action("show-security", None);',
            'Property::Label("Reset to defaults")',
        ):
            self.assertIn(token, personalize_src, f"personalize.rs missing GUI advanced path {token!r}")

        # Default installer handoff stays well within the <=6-click budget (4 screens / 4 clicks).
        self.assertIn("pub const INSTALL_TOTAL_SCREENS: u8 = 4;", handoff_src)
        self.assertIn("pub const INSTALL_DEFAULT_CLICKS: u8 = 4;", handoff_src)

    def test_system_dialogs_use_shared_components_and_styles(self) -> None:
        explorer_src = EXPLORER_RS.read_text(encoding="utf-8")
        for token in (
            "fn ask_buttons(",
            "gtk::AlertDialog::builder()",
            ".modal(true)",
            "dialog.set_cancel_button(0);",
            "dialog.set_default_button(0);",
            "fn ask_text(",
            'dialog.add_css_class("wcos-files");',
            'accept.add_css_class("wcos-action");',
        ):
            self.assertIn(token, explorer_src, f"explorer.rs missing shared dialog component {token!r}")

        # Shared window surfaces use the WCOS panel stylesheet class and plain-text labels.
        for path, required_class in (
            (PERSONALIZE_RS, "wcos-center"),
            (SECURITY_PANEL_RS, "wcos-center"),
            (SHORTCUTS_RS, "wcos-center"),
            (CENTER_RS, "wcos-center"),
            (INSTALL_HANDOFF_RS, "wcos-center-win"),
        ):
            src = path.read_text(encoding="utf-8")
            self.assertIn(
                f'"{required_class}"',
                src,
                f"{path.name} missing shared panel style class {required_class!r}",
            )

        for path in (PERSONALIZE_RS, SECURITY_PANEL_RS, INSTALL_HANDOFF_RS):
            src = path.read_text(encoding="utf-8")
            self.assertIn("fn plain_label(", src, f"{path.name} must use plain_label helper")
            self.assertNotIn("set_markup(", src, f"{path.name} must not enable Pango markup on labels")
            self.assertNotIn("set_use_markup(true)", src, f"{path.name} must not enable Pango markup on labels")

    def test_neutral_search_engine_choice_with_nothing_preselected(self) -> None:
        answer_file = _load_answer_file_module()
        sp_src = SEARCH_PROVIDER_RS.read_text(encoding="utf-8")
        handoff_src = INSTALL_HANDOFF_RS.read_text(encoding="utf-8")
        oobe_src = OOBE_RS.read_text(encoding="utf-8")

        # Built-in providers in search_provider.rs are strictly alphabetical and default to None.
        self.assertIn("#[default]\n    None,", sp_src)
        sp_block = re.search(
            r"pub const BUILTIN_PROVIDERS: &\[BuiltinProvider\] = &\[(?P<body>.*?)\n\];",
            sp_src,
            re.DOTALL,
        )
        self.assertIsNotNone(sp_block, "BUILTIN_PROVIDERS missing from search_provider.rs")
        sp_names = re.findall(r'name:\s*"([^"]+)"', sp_block.group("body"))
        self.assertGreaterEqual(len(sp_names), 5)
        self.assertEqual(
            sp_names,
            sorted(sp_names, key=str.lower),
            f"BUILTIN_PROVIDERS must stay strictly alphabetical: {sp_names}",
        )

        # Install handoff choices are strictly alphabetical, valid in answer_file, and default to decide_later.
        ah_block = re.search(
            r"pub const ANSWER_SEARCH_CHOICES: &\[\(&str, &str\)\] = &\[(?P<body>.*?)\n\];",
            handoff_src,
            re.DOTALL,
        )
        self.assertIsNotNone(ah_block, "ANSWER_SEARCH_CHOICES missing from install_handoff.rs")
        ah_pairs = re.findall(r'\("([^"]+)",\s*"([^"]+)"\)', ah_block.group("body"))
        ah_ids = [p[0] for p in ah_pairs]
        ah_names = [p[1] for p in ah_pairs]
        self.assertEqual(ah_names, sorted(ah_names, key=str.lower))
        for cid in ah_ids:
            self.assertIn(cid, answer_file.ALLOWED_SEARCH_CHOICES)
        self.assertIn('search_choice: "decide_later".to_string(),', handoff_src)
        self.assertIn("No search engine is preselected.", handoff_src)

        # OOBE starts with SearchSelection::Unselected and nothing preselected.
        self.assertIn("Starts as `Unselected` — nothing is ever preselected", oobe_src)
        self.assertIn("Nothing is preselected — pick a provider, choose None, or click Decide later.", oobe_src)

    def test_has_zero_network_imports_and_offline_schema_modules(self) -> None:
        for py_path in (pathlib.Path(__file__), ANSWER_FILE_PY):
            tree = ast.parse(py_path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(
                            alias.name.split(".")[0],
                            FORBIDDEN_NET_IMPORTS,
                            f"{py_path.name} must not import network module {alias.name}",
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(
                        node.module.split(".")[0],
                        FORBIDDEN_NET_IMPORTS,
                        f"{py_path.name} must not import network module {node.module}",
                    )

        for rs_path in (SETTINGS_RS, SEARCH_PROVIDER_RS, INSTALL_HANDOFF_RS, PERSONALIZE_RS):
            self.assertNotIn("std::net", rs_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
