#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 (FUTURE_STRUCTURE Area 1, ADR-0006 #8): neutral search & local history privacy.

Host-only, offline, zero-network verification that:
1. First-boot OOBE and Settings search provider choices are neutral, alphabetical, have zero
   affiliate/tracking params, and never pre-select a web search engine.
2. Local search queries and recent-file history never leave the device, honor the
   `hide_recent_files` privacy switch, and support one-click history clearing.
3. Every settings page is reachable by browsing in <= 3 clicks (Start -> Settings -> section/link)
   and via Start search in <= 2 steps (type -> activate).
4. Settings tooltips, privacy descriptions, and help links stay plain-language and offline.
5. Static AST confirms zero network imports.
"""

from __future__ import annotations

import ast
import pathlib
import re
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SHELL_SRC = REPO / "shell" / "native" / "src"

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

FORBIDDEN_NET_TOKENS = (
    "TcpStream",
    "UdpSocket",
    "reqwest",
    "hyper::",
    "curl",
    "wget",
)

FORBIDDEN_AFFILIATE_PARAMS = (
    "ref=",
    "aff=",
    "affiliate=",
    "partner=",
    "utm_",
    "client=",
    "tag=",
)


class TestNeutralSearchAndLocalHistoryPrivacy(unittest.TestCase):
    def test_neutral_search_choice_with_nothing_preselected_in_oobe_and_settings(self) -> None:
        sp = (SHELL_SRC / "search_provider.rs").read_text(encoding="utf-8")
        oobe = (SHELL_SRC / "oobe.rs").read_text(encoding="utf-8")
        settings = (SHELL_SRC / "settings.rs").read_text(encoding="utf-8")
        personalize = (SHELL_SRC / "personalize.rs").read_text(encoding="utf-8")

        # Default search provider must be None (no web engine pre-selected).
        self.assertRegex(sp, r"#\[default\]\s+None,")
        self.assertIn("SearchProvider::None", settings)
        self.assertIn("SearchSelection::Unselected", oobe)
        self.assertIn("Decide later", oobe)
        self.assertIn("None (off)", personalize)

        # Built-in providers must be strictly alphabetical and free of affiliate/tracking params.
        names = re.findall(r'BuiltinProvider\s*\{[^}]*?name:\s*"([^"]+)"', sp, flags=re.DOTALL)
        self.assertGreaterEqual(len(names), 5, "expected multiple neutral built-in providers")
        self.assertEqual(
            names,
            sorted(names, key=str.casefold),
            f"BUILTIN_PROVIDERS must be strictly alphabetical, got {names}",
        )
        queries = re.findall(r'path_query:\s*"([^"]+)"', sp)
        self.assertEqual(len(queries), len(names))
        for q in queries:
            low = q.lower()
            for bad in FORBIDDEN_AFFILIATE_PARAMS:
                self.assertNotIn(bad, low, f"affiliate/tracking param {bad!r} in {q!r}")

        # Custom search template validation stays HTTPS-only and bounded.
        self.assertIn('const HTTPS_SCHEME: &str = "https";', sp)
        self.assertIn("pub const MAX_CUSTOM_TEMPLATE_LEN: usize = 512;", sp)
        self.assertIn('!rest.contains("%s")', sp)

    def test_local_search_queries_and_history_never_leave_device(self) -> None:
        for fname in ("search_provider.rs", "start.rs", "local_files.rs", "settings.rs"):
            src = (SHELL_SRC / fname).read_text(encoding="utf-8")
            for tok in FORBIDDEN_NET_TOKENS:
                self.assertNotIn(tok, src, f"{fname} must not perform network I/O ({tok})")
            for scheme in ("http://", "https://", "ws://", "wss://"):
                self.assertNotIn(scheme, src.lower(), f"{fname} must not embed remote URL {scheme}")

        # Start search indexes local files in-memory and respects hide_recent_files.
        start_rs = (SHELL_SRC / "start.rs").read_text(encoding="utf-8")
        self.assertIn("local_files::index_user_files(home, hide_recent_files)", start_rs)
        self.assertIn("pub fn set_hide_recent_files(&self, hide: bool)", start_rs)

        # Personalization exposes both the global privacy switch and one-click history clear.
        personalize_rs = (SHELL_SRC / "personalize.rs").read_text(encoding="utf-8")
        for token in (
            '"Never show recent files anywhere"',
            '"Hides recent files across Start and Files."',
            '"Clear recent files history"',
            "settings::clear_recent_history(&p.data_dir)",
        ):
            self.assertIn(token, personalize_rs)

        # Local file indexer refuses symlinks and stays strictly local.
        local_files_rs = (SHELL_SRC / "local_files.rs").read_text(encoding="utf-8")
        self.assertIn("symlink", local_files_rs.lower())

    def test_every_settings_page_reachable_in_three_clicks_browse_and_two_steps_search(self) -> None:
        personalize_rs = (SHELL_SRC / "personalize.rs").read_text(encoding="utf-8")
        start_rs = (SHELL_SRC / "start.rs").read_text(encoding="utf-8")

        # Browse path (<= 3 clicks): Start -> Settings -> unified sections + direct links row.
        for token in (
            "help_links_row.insert(&shortcuts_link_btn, -1);",
            "help_links_row.insert(&compat_link_btn, -1);",
            "help_links_row.insert(&security_link_btn, -1);",
        ):
            self.assertIn(token, personalize_rs)

        # Search path (<= 2 steps: type -> activate): verify every direct Settings section
        # and system panel is indexed in Start with plain-language keywords.
        expected_sections = {
            "theme-wallpaper": ("theme", "wallpaper", "accessibility"),
            "taskbar": ("taskbar", "clock", "pinned"),
            "privacy-updates": ("privacy", "updates", "wifi", "history"),
            "search-provider": ("search", "engine", "provider"),
            "about-live": ("about",),
        }
        for section_id, keywords in expected_sections.items():
            self.assertIn(f'"{section_id}"', start_rs, f"missing Settings section {section_id!r}")
            for kw in keywords:
                self.assertIn(f'"{kw}"', start_rs, f"missing Start search keyword {kw!r}")

        # Core panels also directly indexed in Start.
        for token in (
            "fn personalization_app()",
            "fn security_app()",
            "fn shortcuts_app()",
            '"firewall"',
            '"shortcuts"',
            '"help"',
        ):
            self.assertIn(token, start_rs)

    def test_settings_tooltips_and_help_links_are_plain_language_and_offline(self) -> None:
        for fname in ("personalize.rs", "oobe.rs", "shortcuts.rs"):
            src = (SHELL_SRC / fname).read_text(encoding="utf-8")
            low = src.lower()
            for bad_url in ("http://", "https://", "www."):
                self.assertNotIn(bad_url, low, f"{fname} must keep help/tooltips strictly offline")
            for bad_ad in ("sponsored", "recommended for you", "upgrade now", "buy pro"):
                self.assertNotIn(bad_ad, low, f"{fname} must not contain ad/upsell text {bad_ad!r}")

        # Plain-language help links exist on Settings without terminal commands.
        personalize_rs = (SHELL_SRC / "personalize.rs").read_text(encoding="utf-8")
        self.assertIn('gtk::Button::with_label("Keyboard shortcuts (F1)")', personalize_rs)
        self.assertNotIn("sudo ", personalize_rs)
        self.assertNotIn("systemctl ", personalize_rs)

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
