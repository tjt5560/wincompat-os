#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity contract for docs/design/wallpapers/*.jpg and theme/wallpaper references."""

from __future__ import annotations

import os
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
WALLPAPERS_DIR = REPO_ROOT / "docs/design/wallpapers"
DESKTOP_THEMES_MD = REPO_ROOT / "docs/design/DESKTOP_THEMES.md"
THEME_AUTHORING_MD = REPO_ROOT / "docs/shell/THEME_AUTHORING.md"
PHASE6_PERF_MD = REPO_ROOT / "docs/shell/PHASE6_PERF_BUDGET.md"
THEME_RS = REPO_ROOT / "shell/native/src/theme.rs"
WALLPAPER_RS = REPO_ROOT / "shell/native/src/wallpaper.rs"
OOBE_RS = REPO_ROOT / "shell/native/src/oobe.rs"

EXPECTED_WALLPAPERS = ("aurora.jpg", "dusk-ridges.jpg", "glass-silk.jpg")
MIN_WALLPAPER_BYTES = 16 * 1024
MAX_REPO_WALLPAPER_BYTES = 512 * 1024
EXPECTED_DIMS = (1280, 720)

EXPECTED_PALETTES = {
    "aurora": ("true", "#0b1a36", "#172948", "#eef4fb", "#b3c0d4", "#6b80a6", "#2dd4bf"),
    "glass-silk": ("false", "#f8f6f7", "#ffffff", "#2a2333", "#5f5568", "#94889a", "#c2414f"),
    "dusk-ridges": ("true", "#273d67", "#182c54", "#f6f1f2", "#cdd3e2", "#8b98b8", "#ffb59c"),
}


def _parse_jpeg_header(data: bytes) -> tuple[tuple[int, int] | None, set[int]]:
    if not (data.startswith(b"\xff\xd8") and data.endswith(b"\xff\xd9")):
        raise AssertionError("JPEG missing SOI/EOI markers")
    idx = 2
    dims: tuple[int, int] | None = None
    markers: set[int] = set()
    while idx < len(data):
        if data[idx] != 0xFF:
            break
        while idx < len(data) and data[idx] == 0xFF:
            idx += 1
        if idx >= len(data):
            break
        marker = data[idx]
        idx += 1
        markers.add(marker)
        if marker in (0xD9, 0xDA):
            break
        if 0xD0 <= marker <= 0xD7 or marker == 0x01:
            continue
        seg_len = struct.unpack(">H", data[idx : idx + 2])[0]
        seg = data[idx + 2 : idx + seg_len]
        if marker in (0xC0, 0xC1, 0xC2):
            height, width = struct.unpack(">HH", seg[1:5])
            dims = (width, height)
        idx += seg_len
    return dims, markers


class WallpapersMetadataAndThemeReferencesParityTest(unittest.TestCase):
    """Lock JPEG metadata hygiene, size/dimension budgets, and theme/wallpaper parity."""

    def test_wallpapers_jpeg_segment_integrity_budget_and_zero_exif_gps_pii(self) -> None:
        found = tuple(sorted(p.name for p in WALLPAPERS_DIR.iterdir() if p.is_file()))
        self.assertEqual(found, EXPECTED_WALLPAPERS)

        forbidden_home = ("/" + "home" + "/").encode("ascii")
        forbidden_users = ("/" + "Users" + "/").encode("ascii")
        forbidden_win = ("C:" + "\\" + "Users" + "\\").encode("ascii")

        for name in EXPECTED_WALLPAPERS:
            data = (WALLPAPERS_DIR / name).read_bytes()
            self.assertGreaterEqual(len(data), MIN_WALLPAPER_BYTES, f"{name} unexpectedly small")
            self.assertLessEqual(len(data), MAX_REPO_WALLPAPER_BYTES, f"{name} exceeds repo budget")

            dims, markers = _parse_jpeg_header(data)
            self.assertEqual(dims, EXPECTED_DIMS, f"{name} dimensions mismatch: {dims}")
            self.assertNotIn(0xE1, markers, f"{name} contains forbidden APP1 (EXIF/XMP) segment")
            self.assertNotIn(0xED, markers, f"{name} contains forbidden APP13 (IPTC/Photoshop) segment")
            self.assertNotIn(0xFE, markers, f"{name} contains forbidden COM comment segment")

            for needle in (
                b"Exif\x00\x00",
                b"GPSInfo",
                b"http://ns.adobe.com/xap/",
                forbidden_home,
                forbidden_users,
                forbidden_win,
            ):
                self.assertNotIn(needle, data, f"{name} contains forbidden bytes: {needle!r}")

    def test_theme_palettes_and_wallpaper_refs_parity_across_docs_and_shell(self) -> None:
        desktop_md = DESKTOP_THEMES_MD.read_text(encoding="utf-8")
        self.assertIn("`wallpapers/`", desktop_md)
        pos_aurora = desktop_md.find("**Aurora**")
        pos_glass = desktop_md.find("**Glass Silk**")
        pos_dusk = desktop_md.find("**Dusk Ridges**")
        self.assertTrue(0 <= pos_aurora < pos_glass < pos_dusk, "Aurora must be listed first in DESKTOP_THEMES.md")

        authoring_md = THEME_AUTHORING_MD.read_text(encoding="utf-8")
        theme_rs = THEME_RS.read_text(encoding="utf-8")
        self.assertRegex(theme_rs, r"#\[default\]\s+Aurora,")

        variant_map = {
            "aurora": "Theme::Aurora",
            "glass-silk": "Theme::GlassSilk",
            "dusk-ridges": "Theme::DuskRidges",
        }
        for slug, (dark, base, raised, text, muted, line, accent) in EXPECTED_PALETTES.items():
            # Verify THEME_AUTHORING.md table row
            row_re = (
                rf"\|\s*`{re.escape(slug)}`\s*\|[^|]+\|\s*`{dark}`\s*\|"
                rf"\s*`{base}`\s*\|\s*`{raised}`\s*\|\s*`{text}`\s*\|"
                rf"\s*`{muted}`\s*\|\s*`{line}`\s*\|\s*`{accent}`\s*\|"
            )
            self.assertRegex(authoring_md, row_re, f"THEME_AUTHORING.md row mismatch for {slug}")

            # Verify shell/native/src/theme.rs Palette block
            variant = variant_map[slug]
            rs_re = (
                rf"{re.escape(variant)}\s*=>\s*Palette\s*{{"
                rf"\s*dark:\s*{dark},"
                rf'\s*base:\s*"{base}",'
                rf'\s*raised:\s*"{raised}",'
                rf'\s*text:\s*"{text}",'
                rf'\s*muted:\s*"{muted}",'
                rf'\s*line:\s*"{line}",'
                rf'\s*accent:\s*"{accent}",'
            )
            self.assertRegex(theme_rs, rs_re, f"theme.rs palette mismatch for {variant}")

        wallpaper_rs = WALLPAPER_RS.read_text(encoding="utf-8")
        self.assertIn("pub const MAX_WALLPAPER_BYTES: u64 = 16 * 1024 * 1024;", wallpaper_rs)
        self.assertIn("ThemeDefault", wallpaper_rs)
        self.assertIn("Custom(PathBuf)", wallpaper_rs)
        self.assertIn("theme_wallpaper_css", wallpaper_rs)
        for variant in variant_map.values():
            self.assertIn(variant, wallpaper_rs, f"wallpaper.rs missing {variant}")

        oobe_rs = OOBE_RS.read_text(encoding="utf-8")
        for swatch in ("wcos-oobe-swatch-aurora", "wcos-oobe-swatch-glass-silk", "wcos-oobe-swatch-dusk-ridges"):
            self.assertIn(swatch, oobe_rs, f"oobe.rs missing swatch {swatch}")

        forbidden_home = "/" + "home" + "/"
        forbidden_users = "/" + "Users" + "/"
        for path in (
            THEME_AUTHORING_MD,
            PHASE6_PERF_MD,
            REPO_ROOT / "shell/session/wcos-desktop-session",
            REPO_ROOT / "shell/session/labwc/rc.xml",
            REPO_ROOT / "shell/session/labwc/menu.xml",
        ):
            content = path.read_text(encoding="utf-8")
            self.assertNotIn(forbidden_home, content, f"{path} leaks host path")
            self.assertNotIn(forbidden_users, content, f"{path} leaks personal path")
            self.assertNotIn("http://", content, f"{path} contains remote http:// URL")
            self.assertNotIn("https://", content, f"{path} contains remote https:// URL")

    def test_shell_quiet_json_rs_and_suite_pythonpath_hygiene(self) -> None:
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env["HOME"] = "/nonexistent"
        proc = subprocess.run(
            [sys.executable, "testing/smoke/shell_quiet.py", "--scan-only"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"shell_quiet failed: {proc.stdout}\n{proc.stderr}")
        self.assertIn("SHELL-QUIET-TEXT: PASS", proc.stdout)

        self.assertEqual(
            (REPO_ROOT / "shell/native/src/json.rs").read_bytes(),
            (REPO_ROOT / "security/rust-verifier/src/json.rs").read_bytes(),
            "json.rs files must remain byte-identical",
        )
        suite_text = (REPO_ROOT / "testing/smoke/suite.toml").read_text(encoding="utf-8")
        self.assertNotIn("PYTHONPATH=", suite_text)


if __name__ == "__main__":
    unittest.main()
