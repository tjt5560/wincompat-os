#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Functional theme, WCAG AA contrast, local wallpaper, and panic-free config contract."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell/native/src"
DESIGN_DOC = REPO_ROOT / "docs/design/DESKTOP_THEMES.md"
WALLPAPER_DIR = REPO_ROOT / "docs/design/wallpapers"

TARGET_MODULES = (
    "theme.rs",
    "palette.rs",
    "wallpaper.rs",
    "personalize.rs",
    "settings.rs",
)
CANONICAL_WALLPAPERS = (
    "aurora.jpg",
    "dusk-ridges.jpg",
    "glass-silk.jpg",
)
URL_RE = re.compile(r"https?://", re.IGNORECASE)


def _prod_code(text: str) -> str:
    idx = text.find("#[cfg(test)]")
    return text[:idx] if idx != -1 else text


def _hex_to_rgb(hex_color: str) -> tuple[float, float, float]:
    h = hex_color.lstrip("#")
    return (
        int(h[0:2], 16) / 255.0,
        int(h[2:4], 16) / 255.0,
        int(h[4:6], 16) / 255.0,
    )


def _rel_luminance(rgb: tuple[float, float, float]) -> float:
    def _lin(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = (_lin(v) for v in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _wcag_contrast(fg_hex: str, bg_hex: str) -> float:
    l1 = _rel_luminance(_hex_to_rgb(fg_hex))
    l2 = _rel_luminance(_hex_to_rgb(bg_hex))
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


class ThemeAccessibilityWcagWallpaperAndConfigSafetyContractTest(unittest.TestCase):
    """Verify theme parity, WCAG AA contrast, local wallpapers, and panic-free prod config."""

    def test_three_themes_parity_and_wcag_aa_contrast(self) -> None:
        theme_src = _prod_code((SRC_DIR / "theme.rs").read_text(encoding="utf-8"))
        design_doc = DESIGN_DOC.read_text(encoding="utf-8")

        # Aurora is dark and default; Glass Silk is light; Dusk Ridges is dark.
        self.assertRegex(theme_src, r"#\[default\]\s*Aurora\b")
        self.assertIn("**Aurora** (dark)", design_doc)
        self.assertIn("**Glass Silk** (light)", design_doc)
        self.assertIn("**Dusk Ridges** (dark)", design_doc)

        pal_match = re.search(r"fn palette\(self\) -> Palette \{.*?\n    \}", theme_src, re.S)
        self.assertIsNotNone(pal_match, "fn palette(self) not found in theme.rs")
        pal_block = pal_match.group(0)

        expected_dark = {"Aurora": "true", "GlassSilk": "false", "DuskRidges": "true"}
        for variant, dark_flag in expected_dark.items():
            m = re.search(rf"Theme::{variant}\s*=>\s*Palette\s*\{{(.*?)\}}", pal_block, re.S)
            self.assertIsNotNone(m, f"Palette missing for Theme::{variant}")
            fields = {
                k: v.strip('"')
                for k, v in re.findall(r'(\w+):\s*(true|false|"#[0-9a-fA-F]{6}")', m.group(1))
            }
            self.assertEqual(fields.get("dark"), dark_flag, f"Theme::{variant} dark flag mismatch")
            for key in ("base", "raised", "text", "muted", "line", "accent"):
                self.assertRegex(fields.get(key, ""), r"^#[0-9a-fA-F]{6}$", f"{variant}.{key} invalid hex")

            # WCAG AA normal text >= 4.5:1 on primary and muted foreground/background pairs
            for fg in ("text", "muted"):
                for bg in ("base", "raised"):
                    ratio = _wcag_contrast(fields[fg], fields[bg])
                    self.assertGreaterEqual(
                        ratio,
                        4.5,
                        f"Theme::{variant} {fg}/{bg} ({fields[fg]}/{fields[bg]}) contrast {ratio:.2f}:1 < 4.5:1",
                    )
            # WCAG AA large/UI >= 3.0:1 (and in fact >= 4.5:1) for accent against base & raised
            for bg in ("base", "raised"):
                ratio = _wcag_contrast(fields["accent"], fields[bg])
                self.assertGreaterEqual(
                    ratio,
                    3.0,
                    f"Theme::{variant} accent/{bg} ({fields['accent']}/{fields[bg]}) contrast {ratio:.2f}:1 < 3.0:1",
                )

    def test_local_wallpapers_and_zero_remote_urls(self) -> None:
        wp_files = sorted(p.name for p in WALLPAPER_DIR.iterdir() if not p.name.startswith("."))
        self.assertEqual(wp_files, sorted(CANONICAL_WALLPAPERS))
        for fname in CANONICAL_WALLPAPERS:
            raw = (WALLPAPER_DIR / fname).read_bytes()
            self.assertTrue(raw.startswith(b"\xff\xd8") and raw.endswith(b"\xff\xd9"), f"{fname} invalid JPEG")

        wp_src = _prod_code((SRC_DIR / "wallpaper.rs").read_text(encoding="utf-8"))
        for variant in ("Theme::Aurora", "Theme::GlassSilk", "Theme::DuskRidges"):
            self.assertIn(variant, wp_src)
        self.assertIsNone(URL_RE.search(wp_src), "wallpaper.rs must not contain remote URLs")

    def test_zero_unwrap_panic_urls_or_host_paths_in_prod_modules(self) -> None:
        forbidden_home = re.compile(r"/" + r"home/(?!user\b)[A-Za-z0-9._-]+")
        forbidden_users = re.compile(r"/" + r"Users/[A-Za-z0-9._-]+")
        forbidden_ws = re.compile(r"/" + r"workspace/[A-Za-z0-9._-]+")

        for mod in TARGET_MODULES:
            full = (SRC_DIR / mod).read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(full.splitlines()[:5]))
            prod = _prod_code(full)
            self.assertNotIn(".unwrap(", prod, f"{mod} has .unwrap() in production code")
            self.assertNotIn("panic!(", prod, f"{mod} has panic!() in production code")
            self.assertIsNone(URL_RE.search(prod), f"{mod} has external URL in production code")
            for pat in (forbidden_home, forbidden_users, forbidden_ws):
                self.assertIsNone(pat.search(full), f"{mod} leaks host/personal path")

        self.assertEqual(
            (SRC_DIR / "json.rs").read_bytes(),
            (REPO_ROOT / "security/rust-verifier/src/json.rs").read_bytes(),
            "json.rs files diverged",
        )
        suite_text = (REPO_ROOT / "testing/smoke/suite.toml").read_text(encoding="utf-8")
        self.assertNotIn("PYTHONPATH=", suite_text)


if __name__ == "__main__":
    unittest.main()
