#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 Areas 1 & 4 unit test: unified Start search (apps, settings, files in one
deduplicated plain-language list without internal binary names) and progressive disclosure
for advanced options."""

from __future__ import annotations

import ast
import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"
START_RS = SRC_DIR / "start.rs"
PERSONALIZE_RS = SRC_DIR / "personalize.rs"
CENTER_RS = SRC_DIR / "center.rs"
SECURITY_PANEL_RS = SRC_DIR / "security_panel.rs"

FORBIDDEN_INTERNAL_NAMES = (
    "wcos-shell",
    "wcos-explorer",
    "wcos-open",
    "wcos-run",
    "labwc",
    "gtk4",
    ".desktop",
    "systemd",
    "dbus",
    "binfmt",
)
FORBIDDEN_NET_IMPORTS = {"urllib", "http", "socket", "requests", "httpx", "aiohttp"}


class TestStartSearchAndProgressiveDisclosure(unittest.TestCase):
    def test_unified_start_search_deduplicates_apps_settings_and_files(self) -> None:
        src = START_RS.read_text(encoding="utf-8")
        for required in (
            "fn assemble_unified_entries(",
            "settings_section_apps()",
            "local_files::index_user_files(",
            "compat_entry_apps(",
            "found.retain(|a| seen.insert(a.id.clone()));",
            "fn is_search_only_jump(",
            "unified_start_search_deduplicates_apps_settings_and_files_with_plain_names",
        ):
            self.assertIn(required, src, f"start.rs missing unified search invariant {required!r}")

    def test_builtin_start_display_names_hide_internal_binaries(self) -> None:
        start_src = START_RS.read_text(encoding="utf-8")
        # Collect static display names from built-in App entries and settings_section_apps().
        names = re.findall(r'"(Settings: [^"]+)"', start_src)
        for path in (PERSONALIZE_RS, CENTER_RS, SECURITY_PANEL_RS):
            m = re.search(r'pub const TITLE: &str = "([^"]+)";', path.read_text(encoding="utf-8"))
            self.assertIsNotNone(m, f"Missing TITLE constant in {path.name}")
            names.append(m.group(1))
        names.extend(("Files", "Keyboard Shortcuts & Help"))

        self.assertGreaterEqual(len(names), 10)
        for label in names:
            lower = label.lower()
            for token in FORBIDDEN_INTERNAL_NAMES:
                self.assertNotIn(
                    token,
                    lower,
                    f"Display name {label!r} leaks internal binary/plumbing token {token!r}",
                )

    def test_advanced_options_stay_behind_explicit_progressive_disclosure(self) -> None:
        pers_src = PERSONALIZE_RS.read_text(encoding="utf-8")
        self.assertIn('gtk::Expander::new(Some("What is sent"))', pers_src)
        self.assertNotIn("details.set_expanded(true)", pers_src)

        center_src = CENTER_RS.read_text(encoding="utf-8")
        self.assertIn('gtk::Expander::new(Some("Graphics tiers (DXVK vs WineD3D)"))', center_src)
        self.assertNotIn("gpu_expander.set_expanded(true)", center_src)

        start_src = START_RS.read_text(encoding="utf-8")
        self.assertIn("!empty_query || !is_search_only_jump(", start_src)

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
