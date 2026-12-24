#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 theme-pack validator: verifies all built-in WCOS themes in shell/native/src/theme.rs
pass token-completeness and WCAG AA contrast checks, and that docs/shell/THEME_AUTHORING.md
documents every token and clean-room/offline rule."""

from __future__ import annotations

import ast
import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
THEME_RS = REPO_ROOT / "shell" / "native" / "src" / "theme.rs"
THEME_DOC = REPO_ROOT / "docs" / "shell" / "THEME_AUTHORING.md"

EXPECTED_THEMES = ("Aurora", "GlassSilk", "DuskRidges")
REQUIRED_FIELDS = ("dark", "base", "raised", "text", "muted", "line", "accent")
HEX_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
FORBIDDEN_NET_IMPORTS = {"urllib", "http", "socket", "requests", "httpx", "aiohttp"}
FORBIDDEN_URL_TOKENS = ("http://", "https://", "ws://", "wss://")


def _hex_to_rgb(hex_color: str) -> tuple[float, float, float]:
    return (
        int(hex_color[1:3], 16) / 255.0,
        int(hex_color[3:5], 16) / 255.0,
        int(hex_color[5:7], 16) / 255.0,
    )


def _mix(
    top: tuple[float, float, float],
    under: tuple[float, float, float],
    alpha: float,
) -> tuple[float, float, float]:
    return (
        top[0] * alpha + under[0] * (1.0 - alpha),
        top[1] * alpha + under[1] * (1.0 - alpha),
        top[2] * alpha + under[2] * (1.0 - alpha),
    )


def _relative_luminance(rgb: tuple[float, float, float]) -> float:
    def _lin(c: float) -> float:
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = (_lin(c) for c in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast_ratio(
    a: tuple[float, float, float],
    b: tuple[float, float, float],
) -> float:
    la = _relative_luminance(a)
    lb = _relative_luminance(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


def _parse_palettes(src: str) -> dict[str, dict[str, object]]:
    palettes: dict[str, dict[str, object]] = {}
    pat = re.compile(
        r"Theme::(?P<name>\w+)\s*=>\s*Palette\s*\{(?P<body>[^}]+)\}",
        re.MULTILINE | re.DOTALL,
    )
    for m in pat.finditer(src):
        name = m.group("name")
        body = m.group("body")
        fields: dict[str, object] = {}
        for line in body.splitlines():
            line = line.strip().rstrip(",")
            if not line or line.startswith("//"):
                continue
            k, _, v = line.partition(":")
            k = k.strip()
            v = v.strip()
            if v in ("true", "false"):
                fields[k] = v == "true"
            elif v.startswith('"') and v.endswith('"'):
                fields[k] = v[1:-1]
        palettes[name] = fields
    return palettes


class TestThemePackValidation(unittest.TestCase):
    def test_builtin_themes_token_complete_and_wcag_aa(self) -> None:
        src = THEME_RS.read_text(encoding="utf-8")
        palettes = _parse_palettes(src)
        self.assertEqual(
            tuple(sorted(palettes.keys())),
            tuple(sorted(EXPECTED_THEMES)),
            f"Unexpected built-in themes in theme.rs: {palettes.keys()}",
        )

        for name in EXPECTED_THEMES:
            p = palettes[name]
            for field in REQUIRED_FIELDS:
                self.assertIn(field, p, f"{name} missing required token {field!r}")
            self.assertIsInstance(p["dark"], bool, f"{name}.dark must be bool")
            for color_key in ("base", "raised", "text", "muted", "line", "accent"):
                val = p[color_key]
                self.assertIsInstance(val, str)
                self.assertRegex(val, HEX_RE, f"{name}.{color_key}={val!r} invalid hex")

            base = _hex_to_rgb(str(p["base"]))
            raised = _hex_to_rgb(str(p["raised"]))
            text = _hex_to_rgb(str(p["text"]))
            muted = _hex_to_rgb(str(p["muted"]))
            line = _hex_to_rgb(str(p["line"]))
            accent = _hex_to_rgb(str(p["accent"]))
            selected = _mix(accent, base, 0.20)

            # Dark/light classification matches base luminance.
            base_lum = _relative_luminance(base)
            if p["dark"]:
                self.assertLess(base_lum, 0.25, f"{name} marked dark but base luminance={base_lum:.3f}")
            else:
                self.assertGreater(base_lum, 0.60, f"{name} marked light but base luminance={base_lum:.3f}")

            # WCAG AA normal text >= 4.5:1
            for label, fg, bg in (
                ("text/base", text, base),
                ("text/raised", text, raised),
                ("text/selected", text, selected),
                ("muted/base", muted, base),
                ("muted/raised", muted, raised),
            ):
                ratio = _contrast_ratio(fg, bg)
                self.assertGreaterEqual(
                    ratio, 4.5, f"{name} {label} contrast {ratio:.2f}:1 < 4.5:1 (WCAG AA)"
                )

            # WCAG AA UI components & focus outline >= 3.0:1
            for label, fg, bg in (
                ("accent/base", accent, base),
                ("accent/raised", accent, raised),
                ("line/base", line, base),
                ("line/raised", line, raised),
            ):
                ratio = _contrast_ratio(fg, bg)
                self.assertGreaterEqual(
                    ratio, 3.0, f"{name} {label} contrast {ratio:.2f}:1 < 3.0:1 (WCAG AA UI)"
                )

    def test_theme_authoring_guide_covers_schema_and_rules(self) -> None:
        self.assertTrue(THEME_DOC.is_file(), f"Missing {THEME_DOC}")
        doc = THEME_DOC.read_text(encoding="utf-8")
        for token in (
            "@wcos_base",
            "@wcos_raised",
            "@wcos_text",
            "@wcos_muted",
            "@wcos_line",
            "@wcos_accent",
            "`dark`",
            "Aurora",
            "Glass Silk",
            "Dusk Ridges",
            "WCAG",
            "MPL-2.0",
        ):
            self.assertIn(token, doc, f"THEME_AUTHORING.md missing required topic {token!r}")
        for forbidden in FORBIDDEN_URL_TOKENS:
            self.assertNotIn(forbidden, doc, f"THEME_AUTHORING.md contains forbidden URL token {forbidden!r}")

    def test_validator_has_zero_network_imports(self) -> None:
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
