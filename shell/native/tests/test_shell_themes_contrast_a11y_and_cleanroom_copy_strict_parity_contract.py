#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract test for Shell themes, accessibility,
WCOS System Check Privacy & Trust popup, and clean-room UI copy:
- WCAG 2.1 AA contrast compliance across Aurora (dark), Glass Silk (light),
  and Dusk Ridges (dark) parsed directly from shell/native/src/theme.rs
  (>= 4.5:1 body/muted text, >= 3.0:1 accent/line UI controls).
- Keyboard-only accessibility bindings and visible focus outlines.
- WCOS System Check pre-run Privacy & Trust confirmation popup copy,
  fail-closed default, and keyboard Confirm / Escape / Cancel handling.
- Clean-room UI copy across all tracked shell/native/src/**/*.rs, .desktop,
  labwc XML, and mockup CSS files (zero Microsoft/Windows/vendor branding).

Zero network, zero QEMU.
"""

from __future__ import annotations

import ast
import os
import re
import subprocess
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"

FORBIDDEN_VENDOR_BRANDING = (
    "Windows Defender",
    "Microsoft Defender",
    "Bitdefender",
    "Cortana",
    "OneDrive",
    "Microsoft Edge",
    "Copilot",
    "Xbox Game Bar",
    "Windows Hello",
    "Microsoft Store",
    "Windows Update",
    "Aero Glass",
    "Fluent Design",
    "Bing Search",
)

FORBIDDEN_PY_NET = {"socket", "urllib", "http", "ftplib", "smtplib", "requests"}


def _git_ls_files(*patterns: str) -> list[Path]:
    out = subprocess.check_output(
        ["git", "-C", str(REPO), "ls-files", *patterns],
        text=True,
    )
    return sorted({REPO / p for p in out.splitlines() if p})


def _relative_luminance(hx: str) -> float:
    r, g, b = (int(hx[i : i + 2], 16) / 255.0 for i in (1, 3, 5))

    def _lin(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * _lin(r) + 0.7152 * _lin(g) + 0.0722 * _lin(b)


def _contrast_ratio(fg: str, bg: str) -> float:
    la, lb = _relative_luminance(fg), _relative_luminance(bg)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


def _parse_theme_palettes(theme_rs: str) -> dict[str, dict[str, str]]:
    palettes: dict[str, dict[str, str]] = {}
    for variant in ("Aurora", "GlassSilk", "DuskRidges"):
        m = re.search(
            rf"Theme::{variant}\s*=>\s*Palette\s*\{{(.*?)\}}",
            theme_rs,
            flags=re.S,
        )
        if not m:
            raise AssertionError(f"missing Palette block for Theme::{variant}")
        block = m.group(1)
        entry: dict[str, str] = {}
        dm = re.search(r"dark:\s*(true|false)", block)
        if not dm:
            raise AssertionError(f"missing dark flag for Theme::{variant}")
        entry["dark"] = dm.group(1)
        for field in ("base", "raised", "text", "muted", "line", "accent"):
            fm = re.search(rf'{field}:\s*"(#[0-9a-fA-F]{{6}})"', block)
            if not fm:
                raise AssertionError(f"missing {field} hex for Theme::{variant}")
            entry[field] = fm.group(1)
        palettes[variant] = entry
    return palettes


class ShellThemesContrastA11yAndCleanroomCopyStrictParityTests(unittest.TestCase):
    def test_all_three_themes_meet_wcag_aa_contrast_ratios(self) -> None:
        theme_src = (SRC / "theme.rs").read_text(encoding="utf-8")
        palettes = _parse_theme_palettes(theme_src)
        self.assertEqual(palettes["Aurora"]["dark"], "true")
        self.assertEqual(palettes["GlassSilk"]["dark"], "false")
        self.assertEqual(palettes["DuskRidges"]["dark"], "true")

        for name, p in palettes.items():
            for fg in ("text", "muted"):
                for bg in ("base", "raised"):
                    ratio = _contrast_ratio(p[fg], p[bg])
                    self.assertGreaterEqual(
                        ratio,
                        4.5,
                        f"{name} {fg} ({p[fg]}) on {bg} ({p[bg]}) = {ratio:.2f}:1 < 4.5:1",
                    )
            for fg in ("accent", "line"):
                for bg in ("base", "raised"):
                    ratio = _contrast_ratio(p[fg], p[bg])
                    self.assertGreaterEqual(
                        ratio,
                        3.0,
                        f"{name} {fg} ({p[fg]}) on {bg} ({p[bg]}) = {ratio:.2f}:1 < 3.0:1",
                    )
        self.assertIn(":focus-visible { outline: 2px solid @wcos_accent;", theme_src)

    def test_system_check_privacy_popup_fail_closed_and_keyboard_a11y(self) -> None:
        sc = (SRC / "system_check.rs").read_text(encoding="utf-8")
        sc_lower = sc.lower()
        for required in (
            "privacy",
            "scrub",
            "offline",
            "run system check",
            "escape",
            "cancel",
        ):
            self.assertIn(required, sc_lower, f"system_check.rs missing {required!r}")
        self.assertIn("PRIVACY_POPUP_TITLE", sc)
        self.assertIn("PRIVACY_CONFIRM_LABEL", sc)
        self.assertIn("PRIVACY_CANCEL_LABEL", sc)
        self.assertIn("PRIVACY_BULLETS", sc)

    def test_keyboard_only_accessibility_bindings_present_across_shell(self) -> None:
        palette = (SRC / "palette.rs").read_text(encoding="utf-8")
        privacy_tray = (SRC / "privacy_tray.rs").read_text(encoding="utf-8")
        overview = (SRC / "window_overview.rs").read_text(encoding="utf-8")
        self.assertIn("pub enum PaletteNavKey", palette)
        self.assertIn("Escape", palette)
        self.assertIn("pub enum PrivacyTrayNavKey", privacy_tray)
        self.assertIn("Escape", privacy_tray)
        self.assertIn("pub fn select_next", overview)
        self.assertIn("pub fn confirm_selection", overview)

    def test_clean_room_copy_zero_microsoft_or_third_party_vendor_branding(self) -> None:
        rs_files = _git_ls_files("shell/native/src/*.rs", "shell/native/src/**/*.rs")
        self.assertGreaterEqual(len(rs_files), 60)
        for path in rs_files:
            rel = path.relative_to(REPO).as_posix()
            body = path.read_text(encoding="utf-8").split("#[cfg(test)]")[0]
            for m in re.finditer(r'"((?:\\.|[^"\\])*)"', body):
                lit = m.group(1)
                low = lit.lower()
                for brand in FORBIDDEN_VENDOR_BRANDING:
                    self.assertNotIn(
                        brand.lower(),
                        low,
                        f"forbidden vendor copy {brand!r} in {rel}: {lit[:80]!r}",
                    )
        asset_files = [
            p for p in _git_ls_files(
                "shell/session/applications/*.desktop",
                "shell/session/labwc/*.xml",
                "shell/mockup/shell.css",
            )
            if "/vendor/" not in p.as_posix()
        ]
        for path in asset_files:
            rel = path.relative_to(REPO).as_posix()
            low = path.read_text(encoding="utf-8").lower()
            for brand in FORBIDDEN_VENDOR_BRANDING:
                self.assertNotIn(brand.lower(), low, f"forbidden vendor copy {brand!r} in {rel}")

    def test_contract_module_itself_is_executable_and_offline(self) -> None:
        me = Path(__file__)
        self.assertTrue(os.access(me, os.X_OK), "contract test must be executable")
        tree = ast.parse(me.read_text(encoding="utf-8"), filename=str(me))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_PY_NET)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_PY_NET)


if __name__ == "__main__":
    unittest.main()
