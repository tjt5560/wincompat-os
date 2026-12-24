#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 parity test for D-0005, D-0008, D-0009, DESKTOP_THEMES.md,
and PRODUCT_DIRECTION.md against shell/native/src/*.rs and theme/wallpaper code.

Verifies offline-by-default, quiet desktop, local-only search, anonymous update
checks, and original WCOS branding/themes with zero network access and no QEMU.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SHELL_NATIVE = REPO_ROOT / "shell" / "native"
SHELL_SRC = SHELL_NATIVE / "src"

DOC_D0005 = REPO_ROOT / "docs" / "decisions" / "D-0005-product-name.md"
DOC_D0008 = REPO_ROOT / "docs" / "decisions" / "D-0008-search-provider.md"
DOC_D0009 = REPO_ROOT / "docs" / "decisions" / "D-0009-update-checks.md"
DOC_THEMES = REPO_ROOT / "docs" / "design" / "DESKTOP_THEMES.md"
DOC_DIRECTION = REPO_ROOT / "docs" / "PRODUCT_DIRECTION.md"

NETWORK_MODULES = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
    }
)

FORBIDDEN_CARGO_NET_CRATES = (
    "reqwest",
    "ureq",
    "hyper",
    "curl",
    "surf",
    "isahc",
    "tungstenite",
)

FORBIDDEN_PROPRIETARY_BRANDING = (
    "segoe ui",
    "fluent ui",
    "microsoft edge",
    "cortana",
    "onedrive",
    "windows spotlight",
)

URL_SCHEME_RE = re.compile(r"\b(?:https?|wss?)://", re.IGNORECASE)
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def _strip_rust_tests_and_comments(src: str) -> str:
    """Return production Rust source prior to #[cfg(test)] with // comments stripped."""
    prod = src.split("#[cfg(test)]", 1)[0]
    lines = []
    for line in prod.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("//"):
            continue
        lines.append(line)
    return "\n".join(lines)


class TestProductDirectionBrandingAndCoreDecisionsParity(unittest.TestCase):
    def test_core_decisions_d0005_d0008_d0009_and_product_direction_doc_parity(self) -> None:
        docs = [DOC_D0005, DOC_D0008, DOC_D0009, DOC_THEMES, DOC_DIRECTION]
        for doc in docs:
            self.assertTrue(doc.is_file(), f"missing doc: {doc}")

        d0005 = DOC_D0005.read_text(encoding="utf-8")
        self.assertIn("- id: D-0005", d0005)
        self.assertIn("- owner: tjt5560", d0005)
        self.assertIn("- status: accepted", d0005)
        self.assertIn('"WCOS"', d0005)

        d0008 = DOC_D0008.read_text(encoding="utf-8")
        self.assertIn("- id: D-0008", d0008)
        self.assertIn("- owner: tjt5560", d0008)
        self.assertIn("- status: accepted", d0008)
        self.assertIn("neutral choice screen on first boot", d0008.lower())
        self.assertIn("no default engine is forced", d0008.lower())

        d0009 = DOC_D0009.read_text(encoding="utf-8")
        self.assertIn("- id: D-0009", d0009)
        self.assertIn("- owner: tjt5560", d0009)
        self.assertIn("- status: accepted", d0009)
        self.assertIn("anonymous", d0009.lower())
        self.assertIn("on by default", d0009.lower())
        self.assertIn("easy opt-out", d0009.lower())
        self.assertIn("no personal data", d0009.lower())

        direction = DOC_DIRECTION.read_text(encoding="utf-8")
        for expected in (
            "Privacy-first by default.",
            "No telemetry unless the user opts in.",
            "No forced\n   accounts, ever; a local account is the default",
            "Smoother than Windows.",
            "Security that stays quiet when healthy.",
            "No nag screens,\n   no upsell, no alert noise.",
            "Aurora, Glass Silk, Dusk Ridges",
            'keep "WCOS" as the working name',
            "neutral choice screen on first boot",
            "anonymous, on by default, with an easy opt-out",
        ):
            self.assertIn(expected, direction, f"PRODUCT_DIRECTION.md missing: {expected!r}")

        themes_doc = DOC_THEMES.read_text(encoding="utf-8")
        for expected in (
            "**Aurora** (dark)",
            "**Glass Silk** (light)",
            "**Dusk Ridges** (dark)",
            "Aurora preselected",
            "no restart/log-out",
            "reduce-motion",
            "no Microsoft wallpapers, icons or UI copying",
        ):
            self.assertIn(expected, themes_doc, f"DESKTOP_THEMES.md missing: {expected!r}")

        # Verify all relative Markdown links across all 5 docs resolve cleanly.
        for doc in docs:
            text = doc.read_text(encoding="utf-8")
            for target in MD_LINK_RE.findall(text):
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                rel_path = target.split("#", 1)[0]
                if not rel_path:
                    continue
                resolved = (doc.parent / rel_path).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"broken relative link {target!r} in {doc.relative_to(REPO_ROOT)}",
                )

    def test_original_branding_and_three_themes_parity(self) -> None:
        cargo = (SHELL_NATIVE / "Cargo.toml").read_text(encoding="utf-8")
        self.assertIn('name = "wcos-shell"', cargo)
        self.assertIn('license = "MPL-2.0"', cargo)
        self.assertIn("publish = false", cargo)

        lib_rs = (SHELL_SRC / "lib.rs").read_text(encoding="utf-8")
        self.assertIn("#![forbid(unsafe_code)]", lib_rs)

        oobe_rs = (SHELL_SRC / "oobe.rs").read_text(encoding="utf-8")
        self.assertIn('pub const TITLE: &str = "Welcome to WCOS";', oobe_rs)

        theme_rs = (SHELL_SRC / "theme.rs").read_text(encoding="utf-8")
        enum_match = re.search(r"pub enum Theme\s*\{([^}]+)\}", theme_rs)
        self.assertIsNotNone(enum_match, "Theme enum not found in theme.rs")
        enum_body = enum_match.group(1)
        variants = re.findall(r"^\s*([A-Z][A-Za-z0-9]+),", enum_body, re.MULTILINE)
        self.assertEqual(
            variants,
            ["Aurora", "GlassSilk", "DuskRidges"],
            "Built-in themes must be Aurora, GlassSilk, DuskRidges in order",
        )
        self.assertRegex(enum_body, r"#\[default\]\s+Aurora,")

        # Verify dark/light modes match DESKTOP_THEMES.md: Aurora dark, GlassSilk light, DuskRidges dark.
        self.assertRegex(theme_rs, r"Theme::Aurora\s*=>\s*Palette\s*\{\s*dark:\s*true,")
        self.assertRegex(theme_rs, r"Theme::GlassSilk\s*=>\s*Palette\s*\{\s*dark:\s*false,")
        self.assertRegex(theme_rs, r"Theme::DuskRidges\s*=>\s*Palette\s*\{\s*dark:\s*true,")

        # Instant theme switching (no transition delay), frosted taskbar/menus, clean-room fonts.
        self.assertIn("transition: none;", theme_rs)
        self.assertIn("alpha(@wcos_base,0.96)", theme_rs)
        self.assertIn('Inter, \\"Noto Sans\\", \\"DejaVu Sans\\", sans-serif', theme_rs)

        # Native gradient wallpapers + fail-closed custom local wallpaper validation.
        wallpaper_rs = (SHELL_SRC / "wallpaper.rs").read_text(encoding="utf-8")
        self.assertRegex(wallpaper_rs, r"pub enum WallpaperChoice\s*\{\s*#\[default\]\s*ThemeDefault,")
        self.assertIn("Symlink,", wallpaper_rs)
        self.assertIn("ParentTraversal,", wallpaper_rs)
        self.assertIn("UnsupportedFormat,", wallpaper_rs)

        # Confirm zero proprietary Microsoft font/brand strings in production Rust code.
        for rs_file in sorted(SHELL_SRC.glob("*.rs")):
            prod = _strip_rust_tests_and_comments(rs_file.read_text(encoding="utf-8")).lower()
            for token in FORBIDDEN_PROPRIETARY_BRANDING:
                self.assertNotIn(
                    token,
                    prod,
                    f"forbidden proprietary branding token {token!r} in {rs_file.name}",
                )

    def test_neutral_search_and_anonymous_updates_parity(self) -> None:
        sp_rs = (SHELL_SRC / "search_provider.rs").read_text(encoding="utf-8")
        self.assertRegex(sp_rs, r"pub enum SearchProvider\s*\{\s*#\[default\]\s*None,")

        # Extract BUILTIN_PROVIDERS display names and confirm strictly alphabetical neutral ordering.
        names = re.findall(r'BuiltinProvider\s*\{[^}]*name:\s*"([^"]+)"', sp_rs)
        self.assertGreaterEqual(len(names), 5, "expected built-in search providers list")
        self.assertEqual(
            names,
            sorted(names, key=str.casefold),
            f"BUILTIN_PROVIDERS must be strictly alphabetical: {names}",
        )

        # Settings defaults to SearchProvider::None (local-only search until user opts in).
        settings_rs = (SHELL_SRC / "settings.rs").read_text(encoding="utf-8")
        self.assertIn("search_provider: SearchProvider::None,", settings_rs)

        # OOBE privacy defaults: all data-sharing off, anonymous update checks on, local account only.
        oobe_rs = (SHELL_SRC / "oobe.rs").read_text(encoding="utf-8")
        self.assertIn("diagnostic_reports: false,", oobe_rs)
        self.assertIn("security_cloud_lookups: false,", oobe_rs)
        self.assertIn("location_services: false,", oobe_rs)
        self.assertIn("anonymous_update_checks: true,", oobe_rs)
        self.assertIn("s.contains('@')", oobe_rs)
        self.assertIn("no email address or online account", oobe_rs)
        self.assertIn("Decide later", oobe_rs)

    def test_quiet_desktop_and_offline_by_default_parity(self) -> None:
        settings_rs = (SHELL_SRC / "settings.rs").read_text(encoding="utf-8")
        for expected in (
            "taskbar: Edge::Bottom,",
            "theme: Theme::Aurora,",
            "reduce_motion: false,",
            "show_recommended: false,",
            "search_provider: SearchProvider::None,",
            "wallpaper: WallpaperChoice::ThemeDefault,",
        ):
            self.assertIn(expected, settings_rs, f"settings.rs default missing: {expected}")

        # Security status stays event-driven and calm when healthy, fail-closed when broken.
        sec_rs = (SHELL_SRC / "security_status.rs").read_text(encoding="utf-8")
        for expected in (
            'pub const BUS_NAME: &str = "org.wcos.Security1";',
            'pub const METHOD_GET_STATUS: &str = "GetStatus";',
            'pub const SIGNAL_STATUS_CHANGED: &str = "StatusChanged";',
            'pub const MSG_READY: &str = "Scanner ready. Windows apps are checked before they start.";',
            'pub const MSG_BLOCKED: &str = "Scanner problem. Windows apps can\'t start.";',
            'pub const MSG_UNAVAILABLE: &str = "Security status unavailable.";',
            'pub const MSG_NOTHING_DETECTED: &str = "Nothing detected so far";',
        ):
            self.assertIn(expected, sec_rs, f"security_status.rs missing: {expected}")

        # Cargo.toml has zero HTTP/network client crates.
        cargo_lower = (SHELL_NATIVE / "Cargo.toml").read_text(encoding="utf-8").lower()
        for crate in FORBIDDEN_CARGO_NET_CRATES:
            self.assertNotIn(crate, cargo_lower, f"unexpected network crate {crate!r} in Cargo.toml")

    def test_zero_network_static_checks(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    self.assertNotIn(top, NETWORK_MODULES, f"network import forbidden: {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".", 1)[0]
                self.assertNotIn(top, NETWORK_MODULES, f"network import forbidden: {node.module}")

        # No std::net imports anywhere in shell/native/src/*.rs.
        for rs_file in sorted(SHELL_SRC.glob("*.rs")):
            prod = _strip_rust_tests_and_comments(rs_file.read_text(encoding="utf-8"))
            self.assertNotIn("std::net", prod, f"std::net forbidden in {rs_file.name}")

        # No literal remote URL schemes in production code of core branding/settings/OOBE/security files.
        for name in (
            "theme.rs",
            "wallpaper.rs",
            "search_provider.rs",
            "settings.rs",
            "oobe.rs",
            "security_status.rs",
        ):
            prod = _strip_rust_tests_and_comments((SHELL_SRC / name).read_text(encoding="utf-8"))
            self.assertIsNone(
                URL_SCHEME_RE.search(prod),
                f"literal URL scheme found in production code of {name}",
            )


if __name__ == "__main__":
    unittest.main()
