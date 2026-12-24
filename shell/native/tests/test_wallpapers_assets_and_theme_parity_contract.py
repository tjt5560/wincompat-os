#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for docs/design/wallpapers/* and theme/wallpaper Rust & doc parity.

Covers:
  - ``docs/design/wallpapers/{aurora.jpg,dusk-ridges.jpg,glass-silk.jpg}`` inventory,
    regular-file / no-symlink checks, sane size bounds, distinct SHA-256 digests, and
    JPEG SOI/EOI/SOF0 (1280x720) structural integrity
  - Metadata hygiene: zero APP1/EXIF/XMP segments, zero GPS/PII/Microsoft markers, and
    zero external URLs (allowing only the standard IPTC C2PA digitalSourceType URI)
  - 1:1 parity across wallpaper stems, ``shell/native/src/{theme.rs,wallpaper.rs}``,
    ``docs/design/DESKTOP_THEMES.md``, and ``docs/shell/THEME_AUTHORING.md``
  - ``MPL-2.0`` SPDX headers and AST zero-network guarantees

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import hashlib
import re
import struct
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
WALLPAPERS_DIR = REPO_ROOT / "docs" / "design" / "wallpapers"
DESKTOP_THEMES_DOC = REPO_ROOT / "docs" / "design" / "DESKTOP_THEMES.md"
THEME_AUTHORING_DOC = REPO_ROOT / "docs" / "shell" / "THEME_AUTHORING.md"
THEME_RS = REPO_ROOT / "shell" / "native" / "src" / "theme.rs"
WALLPAPER_RS = REPO_ROOT / "shell" / "native" / "src" / "wallpaper.rs"

EXPECTED_WALLPAPERS = ("aurora.jpg", "dusk-ridges.jpg", "glass-silk.jpg")
ALLOWED_C2PA_URIS = frozenset(
    {b"http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"}
)
MIN_BYTES = 10 * 1024
MAX_BYTES = 2 * 1024 * 1024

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


def _parse_jpeg_segments(data: bytes) -> tuple[list[int], tuple[int, int] | None]:
    """Return (marker_bytes_before_SOS, (width, height) from SOF) for a JPEG buffer."""
    if len(data) < 4 or data[:2] != b"\xff\xd8" or data[-2:] != b"\xff\xd9":
        raise AssertionError("Not a valid JPEG (missing SOI/EOI)")
    i = 2
    markers: list[int] = []
    dims: tuple[int, int] | None = None
    while i < len(data) - 1:
        if data[i] != 0xFF:
            break
        while i < len(data) and data[i] == 0xFF:
            i += 1
        if i >= len(data):
            break
        marker = data[i]
        i += 1
        markers.append(marker)
        if marker in (0xD9, 0xDA):  # EOI or SOS
            break
        if 0xD0 <= marker <= 0xD8 or marker == 0x01:
            continue
        seg_len = struct.unpack(">H", data[i : i + 2])[0]
        if seg_len < 2 or i + seg_len > len(data):
            raise AssertionError(f"Truncated JPEG segment 0x{marker:02X}")
        seg = data[i + 2 : i + seg_len]
        if marker in (0xC0, 0xC1, 0xC2) and len(seg) >= 5:
            height, width = struct.unpack(">HH", seg[1:5])
            dims = (width, height)
        i += seg_len
    return markers, dims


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


class TestWallpapersAssetsAndThemeParityContract(unittest.TestCase):
    def test_wallpaper_inventory_regular_files_bounds_and_jpeg_integrity(self) -> None:
        """All 3 wallpaper JPEGs are regular non-symlink files, within bounds, distinct, and valid 1280x720 JPEGs."""
        entries = sorted(p.name for p in WALLPAPERS_DIR.iterdir())
        self.assertEqual(tuple(entries), EXPECTED_WALLPAPERS)

        digests: set[str] = set()
        for name in EXPECTED_WALLPAPERS:
            path = WALLPAPERS_DIR / name
            self.assertFalse(path.is_symlink(), f"{name} must not be a symlink")
            self.assertTrue(path.is_file(), f"{name} must be a regular file")

            data = path.read_bytes()
            self.assertGreaterEqual(len(data), MIN_BYTES, f"{name} unexpectedly small ({len(data)} bytes)")
            self.assertLessEqual(len(data), MAX_BYTES, f"{name} unexpectedly large ({len(data)} bytes)")
            self.assertTrue(data.startswith(b"\xff\xd8\xff"), f"{name} missing JPEG SOI magic")
            self.assertTrue(data.endswith(b"\xff\xd9"), f"{name} missing JPEG EOI trailer")

            markers, dims = _parse_jpeg_segments(data)
            self.assertIn(0xDA, markers, f"{name} missing SOS scan marker")
            self.assertEqual(dims, (1280, 720), f"{name} dimensions {dims!r} != (1280, 720)")

            digests.add(hashlib.sha256(data).hexdigest())

        self.assertEqual(len(digests), 3, "Wallpaper assets must be 3 distinct images")

    def test_wallpaper_metadata_zero_exif_gps_pii_and_external_urls(self) -> None:
        """Wallpaper JPEGs carry zero APP1/EXIF/GPS/PII/Microsoft markers and no non-C2PA URLs."""
        url_re = re.compile(rb"(?:https?|wss?)://[A-Za-z0-9._/~:#?=&%-]+", re.IGNORECASE)
        forbidden_bytes = (
            b"Exif\x00\x00",
            b"GPSLatitude",
            b"GPSLongitude",
            b"GPSInfo",
            b"http://ns.adobe.com/xap",
            b"Microsoft",
            b"Windows",
            b"/home/",
            b"/Users/",
            b"Burlington",
        )
        for name in EXPECTED_WALLPAPERS:
            data = (WALLPAPERS_DIR / name).read_bytes()
            markers, _ = _parse_jpeg_segments(data)
            self.assertNotIn(0xE1, markers, f"{name} must not contain an APP1 (EXIF/XMP) segment")

            lower = data.lower()
            for needle in forbidden_bytes:
                self.assertNotIn(needle.lower(), lower, f"{name} contains forbidden metadata {needle!r}")

            urls = set(url_re.findall(data))
            unexpected = urls - ALLOWED_C2PA_URIS
            self.assertEqual(unexpected, set(), f"{name} contains unexpected URLs: {unexpected}")

    def test_wallpaper_theme_rs_and_wallpaper_rs_parity(self) -> None:
        """Wallpaper stems match Theme::parse/name, wallpaper.rs CSS/labels, and fail-closed validation."""
        stems = sorted(Path(n).stem for n in EXPECTED_WALLPAPERS)
        theme_rs = THEME_RS.read_text(encoding="utf-8")
        self.assertIn("#[default]\n    Aurora,", theme_rs)
        for stem in stems:
            self.assertIn(f'"{stem}" => Some(Theme::', theme_rs)
            self.assertIn(f'"{stem}"', theme_rs)

        wp_rs = WALLPAPER_RS.read_text(encoding="utf-8")
        for needle in (
            "pub const MAX_WALLPAPER_BYTES: u64 = 16 * 1024 * 1024;",
            "pub const MAX_PATH_LEN: usize = 1024;",
            'Theme::Aurora => "Theme default (Aurora)"',
            'Theme::GlassSilk => "Theme default (Glass Silk)"',
            'Theme::DuskRidges => "Theme default (Dusk Ridges)"',
            "[0xFF, 0xD8, 0xFF]",
            "WallpaperError::Symlink",
            "WallpaperError::ParentTraversal",
            "WallpaperError::RelativePath",
            "WallpaperError::TooLarge",
            "WallpaperError::UnsupportedFormat",
        ):
            self.assertIn(needle, wp_rs, f"wallpaper.rs missing {needle!r}")

        for forbidden in ("unsafe {", "unsafe fn", "std::net", "http://", "https://"):
            self.assertNotIn(forbidden, wp_rs, f"wallpaper.rs must not contain {forbidden!r}")

    def test_desktop_themes_and_theme_authoring_docs_parity(self) -> None:
        """DESKTOP_THEMES.md and THEME_AUTHORING.md reference all 3 themes and wallpaper rules."""
        self.assertTrue(DESKTOP_THEMES_DOC.is_file())
        dt = DESKTOP_THEMES_DOC.read_text(encoding="utf-8")
        for needle in ("`wallpapers/`", "**Aurora** (dark)", "**Glass Silk** (light)", "**Dusk Ridges** (dark)", "no Microsoft wallpapers"):
            self.assertIn(needle, dt, f"DESKTOP_THEMES.md missing {needle!r}")

        ta = THEME_AUTHORING_DOC.read_text(encoding="utf-8")
        for needle in ("`aurora`", "`glass-silk`", "`dusk-ridges`", "shell/native/src/wallpaper.rs", "PNG, JPEG, or WebP", "no symlinks"):
            self.assertIn(needle, ta, f"THEME_AUTHORING.md missing {needle!r}")

    def test_spdx_headers_and_ast_zero_network_invariants(self) -> None:
        """theme.rs, wallpaper.rs, and this test carry MPL-2.0 SPDX headers and zero network imports."""
        for path in (THEME_RS, WALLPAPER_RS, Path(__file__)):
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                head,
                f"Missing MPL-2.0 SPDX header in {path.relative_to(REPO_ROOT)}",
            )

        bad_imports = _imported_roots(Path(__file__)) & FORBIDDEN_PY_NET_IMPORTS
        self.assertEqual(bad_imports, set(), f"Forbidden network imports: {bad_imports}")


if __name__ == "__main__":
    unittest.main()
