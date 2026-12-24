#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 (FUTURE_STRUCTURE Areas 1 & 5): settings browse depth & help/search ranking.

Host-only, offline, zero-network verification that:
1. Every settings page/section is reachable in <= 3 browsing clicks from Settings home
   (single flat unified Settings window + 1-click links to Shortcuts, Compat Center, Security).
2. Common settings and plain-language synonyms (e.g. "wallpaper", "background", "wifi",
   "search engine", "firewall", "rollback") rank in the top 3 of Start's universal search
   (<= 2 steps: type -> activate), evaluated against the live entries parsed from `start.rs`
   and `compat/apps/compat_center.json` using the exact `apps::search()` ranking rules.
3. Offline contextual help is reachable in 1 step (`F1` / Shortcuts button) from every
   settings/system page, and common troubleshooting/help topics rank in the top 3.
4. `apps.rs` ranking contract stays intact and all Settings section IDs are unique.
5. Static AST confirms zero network imports.
"""

from __future__ import annotations

import ast
import json
import pathlib
import re
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SHELL_SRC = REPO / "shell" / "native" / "src"
COMPAT_CENTER_JSON = REPO / "compat" / "apps" / "compat_center.json"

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


def _extract_quoted_strings(block: str) -> list[str]:
    return re.findall(r'"([^"]+)"', block)


def _extract_fn_words(src: str, fn_name: str) -> list[str]:
    m = re.search(
        rf"fn {re.escape(fn_name)}\([^)]*\)\s*->\s*App\s*\{{(.*?)\n\}}",
        src,
        flags=re.DOTALL,
    )
    if not m:
        raise AssertionError(f"could not locate {fn_name}() in start.rs")
    body = m.group(1)
    wm = re.search(r"words:\s*\[(.*?)\]", body, flags=re.DOTALL)
    if not wm:
        return []
    return [w.lower() for w in _extract_quoted_strings(wm.group(1))]


def _parse_settings_sections(src: str) -> list[tuple[str, str, list[str]]]:
    m = re.search(
        r"fn settings_section_apps\(\)\s*->\s*Vec<App>\s*\{(.*?)\n\}",
        src,
        flags=re.DOTALL,
    )
    if not m:
        raise AssertionError("could not locate settings_section_apps() in start.rs")
    body = m.group(1)
    entries: list[tuple[str, str, list[str]]] = []
    for sm in re.finditer(
        r'\(\s*"([^"]+)",\s*"([^"]+)",\s*&\[(.*?)\],?\s*\)',
        body,
        flags=re.DOTALL,
    ):
        slug, title, words_raw = sm.group(1), sm.group(2), sm.group(3)
        entries.append((f"/settings-section/{slug}", title, [w.lower() for w in _extract_quoted_strings(words_raw)]))
    return entries


def _build_live_unified_index() -> list[tuple[str, str, list[str]]]:
    start_rs = (SHELL_SRC / "start.rs").read_text(encoding="utf-8")
    entries: list[tuple[str, str, list[str]]] = [
        ("/personalization", "Personalization", _extract_fn_words(start_rs, "personalization_app")),
        ("/security-status", "Security Status", _extract_fn_words(start_rs, "security_app")),
        ("/shortcuts-help", "Keyboard Shortcuts & Help", _extract_fn_words(start_rs, "shortcuts_app")),
    ]
    entries.extend(_parse_settings_sections(start_rs))

    # Include the real Compatibility Center catalog entries just like start.rs::compat_entry_apps().
    if COMPAT_CENTER_JSON.is_file():
        data = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        for app in data.get("apps", []):
            app_id = str(app.get("id", ""))
            name = str(app.get("name", app_id))
            words = [app_id.lower(), "compatibility", "center", "windows"]
            alt = app.get("alternative")
            if isinstance(alt, dict) and alt.get("name"):
                words.append(str(alt["name"]).lower())
            entries.append((f"/compat-center/{app_id}", f"{name} — Compatibility Center", words))

    # Exact sort order from apps.rs::index(): (&a.name_lower, &a.app.id).
    entries.sort(key=lambda e: (e[1].lower(), e[0]))
    return entries


def _rank_word(name_lower: str, words: list[str], word: str) -> int | None:
    if name_lower.startswith(word):
        return 0
    parts = re.split(r"[^0-9a-zA-Z]+", name_lower)
    if any(p.startswith(word) for p in parts if p):
        return 1
    if word in name_lower:
        return 2
    if any(w.startswith(word) for w in words):
        return 3
    return None


def _search_index(entries: list[tuple[str, str, list[str]]], query: str) -> list[str]:
    q_words = query.lower().split()
    hits: list[tuple[int, int]] = []
    for idx, (_eid, name, words) in enumerate(entries):
        name_lower = name.lower()
        worst = 0
        matched = True
        for w in q_words:
            r = _rank_word(name_lower, words, w)
            if r is None:
                matched = False
                break
            worst = max(worst, r)
        if matched:
            hits.append((worst, idx))
    hits.sort()
    return [entries[i][0] for _, i in hits]


class TestSettingsDepthAndHelpSearchRanking(unittest.TestCase):
    def test_settings_browse_depth_at_most_three_clicks_from_settings_home(self) -> None:
        personalize = (SHELL_SRC / "personalize.rs").read_text(encoding="utf-8")

        # Single unified scrollable Settings home (click 1: Start -> click 2: Settings -> click 3: control).
        self.assertIn("gtk::ScrolledWindow", personalize)
        self.assertNotIn("gtk::Notebook", personalize)
        self.assertNotIn("gtk::Assistant", personalize)

        # Every major settings section is directly hosted on the unified home (depth <= 2 from Settings).
        for section_marker in (
            '"Aurora (Dark)"',
            '"Custom wallpaper path"',
            '"Custom search URL template"',
            '"Never show recent files anywhere"',
            '"Clear recent files history"',
            "help_links_row.insert(&shortcuts_link_btn, -1);",
            "help_links_row.insert(&compat_link_btn, -1);",
            "help_links_row.insert(&security_link_btn, -1);",
        ):
            self.assertIn(section_marker, personalize)

    def test_common_settings_and_synonyms_rank_in_top_three_universal_search(self) -> None:
        index = _build_live_unified_index()
        self.assertGreaterEqual(len(index), 20, "expected unified index with settings + compat apps")

        expected_top3 = {
            "wallpaper": "/settings-section/theme-wallpaper",
            "background": "/settings-section/theme-wallpaper",
            "theme": "/settings-section/theme-wallpaper",
            "reduce motion": "/settings-section/theme-wallpaper",
            "taskbar": "/settings-section/taskbar",
            "privacy": "/settings-section/privacy-updates",
            "wifi": "/settings-section/privacy-updates",
            "updates": "/settings-section/privacy-updates",
            "search engine": "/settings-section/search-provider",
            "rollback": "/settings-section/about-live",
            "firewall": "/security-status",
            "antivirus": "/security-status",
        }
        for query, target_id in expected_top3.items():
            top3 = _search_index(index, query)[:3]
            self.assertIn(
                target_id,
                top3,
                f"query {query!r} expected {target_id!r} in top 3, got {top3}",
            )

    def test_offline_help_one_step_from_every_settings_page_and_top_three_troubleshooting_search(self) -> None:
        # 1-step offline contextual help across every settings/system surface.
        personalize = (SHELL_SRC / "personalize.rs").read_text(encoding="utf-8")
        center = (SHELL_SRC / "center.rs").read_text(encoding="utf-8")
        security = (SHELL_SRC / "security_panel.rs").read_text(encoding="utf-8")
        main_rs = (SHELL_SRC / "main.rs").read_text(encoding="utf-8")
        shortcuts = (SHELL_SRC / "shortcuts.rs").read_text(encoding="utf-8")

        self.assertIn("gdk::Key::F1", personalize)
        self.assertIn('gtk::Button::with_label("Keyboard shortcuts (F1)")', personalize)
        self.assertIn("gdk::Key::F1", center)
        self.assertIn('gtk::Button::with_label("Shortcuts")', center)
        self.assertIn("gdk::Key::F1", security)
        self.assertIn("gdk::Key::F1", main_rs)
        for bad in ("http://", "https://", "www."):
            self.assertNotIn(bad, shortcuts.lower())

        # Common troubleshooting and help queries rank in top 3 of universal search.
        index = _build_live_unified_index()
        troubleshooting_top3 = {
            "help": "/shortcuts-help",
            "shortcuts": "/shortcuts-help",
            "f1": "/shortcuts-help",
            "accessibility": "/shortcuts-help",
            "recovery": "/settings-section/about-live",
            "blocked": "/security-status",
            "quarantine": "/security-status",
            "malware": "/security-status",
        }
        for query, target_id in troubleshooting_top3.items():
            top3 = _search_index(index, query)[:3]
            self.assertIn(
                target_id,
                top3,
                f"troubleshooting query {query!r} expected {target_id!r} in top 3, got {top3}",
            )

    def test_start_ranking_algorithm_parity_and_unique_settings_ids(self) -> None:
        apps_rs = (SHELL_SRC / "apps.rs").read_text(encoding="utf-8")
        for token in (
            "fn rank(a: &Indexed, word: &str) -> Option<u8>",
            "if a.name.starts_with(word)",
            "return Some(0);",
            "if parts.any(|p| p.starts_with(word))",
            "else if a.name.contains(word)",
            "else if a.words.iter().any(|w| w.starts_with(word))",
        ):
            self.assertIn(token, apps_rs)

        start_rs = (SHELL_SRC / "start.rs").read_text(encoding="utf-8")
        sections = _parse_settings_sections(start_rs)
        ids = [s[0] for s in sections]
        self.assertEqual(len(ids), len(set(ids)), f"duplicate Settings section IDs: {ids}")
        self.assertGreaterEqual(len(ids), 5)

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
