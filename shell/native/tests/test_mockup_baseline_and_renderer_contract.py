#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for shell/mockup baselines, renderer, fonts, and HTML hygiene.

Complements ``test_explorer_desktop_and_mockup_assets_contract.py`` (CSS/JS internals)
and ``test_shell_tooling_and_native_modules_contract.py`` (``fonts.problem()`` unit logic)
by verifying:
  - 1:1 inventory and binary PNG integrity of ``shell/mockup/baseline/*.png`` against
    ``SHOTS`` and ``(VW, VH)`` in ``shell/mockup/screenshot.py``
  - ``shell/mockup/screenshot.py`` AST/CLI ``--help`` hygiene, ``SKIP_EXIT = 77``,
    loopback-only ``127.0.0.1`` server binding, and external-request failure guard
  - ``shell/mockup/fonts.py`` clean-room 64-hex SHA-256 font manifest
  - ``shell/mockup/index.html`` local-only ``<link>``/``<script>`` asset resolution and
    zero external URLs/CDNs
  - ``MPL-2.0`` SPDX headers and zero-network AST invariants across ``shell/mockup/``

Host-only, zero network, no QEMU, no browser launch.
"""

from __future__ import annotations

import ast
import html.parser
import os
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
MOCKUP_DIR = REPO_ROOT / "shell" / "mockup"
BASELINE_DIR = MOCKUP_DIR / "baseline"
SCREENSHOT_PY = MOCKUP_DIR / "screenshot.py"
FONTS_PY = MOCKUP_DIR / "fonts.py"
INDEX_HTML = MOCKUP_DIR / "index.html"
SHELL_CSS = MOCKUP_DIR / "shell.css"
SHELL_JS = MOCKUP_DIR / "shell.js"

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_IEND_TRAILER = b"\x00\x00\x00\x00IEND\xaeB`\x82"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

FORBIDDEN_NET_IMPORTS = frozenset(
    {
        "urllib",
        "urllib3",
        "requests",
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

FORBIDDEN_MS_FONTS = ("segoe", "calibri", "consolas", "cambria", "tahoma", "trebuchet")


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


def _extract_shots_and_viewport(path: Path) -> tuple[list[str], tuple[int, int]]:
    """Parse SHOTS keys and (VW, VH) from screenshot.py without executing module top-level."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    shots: list[str] = []
    viewport: tuple[int, int] | None = None
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "SHOTS":
                    if isinstance(node.value, ast.Dict):
                        for key in node.value.keys:
                            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                                shots.append(key.value)
                elif isinstance(target, ast.Tuple) and len(target.elts) == 2:
                    names = [e.id for e in target.elts if isinstance(e, ast.Name)]
                    if names == ["VW", "VH"] and isinstance(node.value, ast.Tuple):
                        vals = [
                            e.value
                            for e in node.value.elts
                            if isinstance(e, ast.Constant) and isinstance(e.value, int)
                        ]
                        if len(vals) == 2:
                            viewport = (vals[0], vals[1])
    assert viewport is not None, "VW, VH tuple not found in screenshot.py"
    return shots, viewport


class _AssetCollector(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.media_srcs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if tag == "link" and attr_map.get("href") is not None:
            self.links.append(attr_map["href"] or "")
        elif tag == "script" and attr_map.get("src") is not None:
            self.scripts.append(attr_map["src"] or "")
        elif tag in {"img", "iframe", "object", "embed", "audio", "video", "source"}:
            for key in ("src", "data"):
                if attr_map.get(key):
                    self.media_srcs.append(attr_map[key] or "")


class TestMockupBaselineAndRendererContract(unittest.TestCase):
    def test_baseline_png_inventory_and_binary_integrity(self) -> None:
        """All 6 baseline PNGs match screenshot.py SHOTS 1:1 and have valid PNG headers/dimensions."""
        self.assertTrue(BASELINE_DIR.is_dir(), f"Missing baseline dir: {BASELINE_DIR}")
        shots, (vw, vh) = _extract_shots_and_viewport(SCREENSHOT_PY)
        self.assertEqual(len(shots), 6, f"Expected 6 SHOTS in screenshot.py, got {shots}")
        self.assertEqual((vw, vh), (1366, 768))

        entries = sorted(BASELINE_DIR.iterdir())
        self.assertEqual(
            [p.name for p in entries],
            sorted(shots),
            "shell/mockup/baseline/ must match screenshot.py SHOTS 1:1 with no stray files",
        )

        for png_path in entries:
            self.assertFalse(png_path.is_symlink(), f"Baseline must not be a symlink: {png_path}")
            self.assertTrue(png_path.is_file())
            data = png_path.read_bytes()
            self.assertGreater(len(data), 1024, f"Unexpectedly small PNG: {png_path.name}")
            self.assertLessEqual(len(data), 2 * 1024 * 1024, f"Baseline PNG exceeds 2 MiB: {png_path.name}")
            self.assertTrue(data.startswith(PNG_SIGNATURE), f"Bad PNG signature: {png_path.name}")

            # IHDR chunk immediately follows 8-byte PNG signature
            ihdr_len = struct.unpack(">I", data[8:12])[0]
            ihdr_type = data[12:16]
            self.assertEqual(ihdr_len, 13, f"Bad IHDR length in {png_path.name}")
            self.assertEqual(ihdr_type, b"IHDR", f"Missing IHDR in {png_path.name}")
            width, height, bit_depth, color_type = struct.unpack(">IIBB", data[16:26])
            self.assertEqual((width, height), (vw, vh), f"Dimension mismatch in {png_path.name}")
            self.assertIn(bit_depth, (8, 16), f"Unexpected bit depth in {png_path.name}")
            self.assertIn(color_type, (2, 6), f"Unexpected RGB/RGBA color type in {png_path.name}")
            self.assertTrue(data.endswith(PNG_IEND_TRAILER), f"Missing IEND trailer in {png_path.name}")

    def test_renderer_cli_help_and_loopback_contract(self) -> None:
        """screenshot.py parses cleanly, is executable, supports --help, and binds loopback only."""
        self.assertTrue(os.access(SCREENSHOT_PY, os.X_OK), "screenshot.py must be executable")
        src = SCREENSHOT_PY.read_text(encoding="utf-8")
        ast.parse(src, filename=str(SCREENSHOT_PY))

        for needle in (
            "SKIP_EXIT = 77",
            'ThreadingHTTPServer(("127.0.0.1", 0)',
            "PIXEL_THRESHOLD",
            "MAX_CHANGED_FRACTION",
            "READY_TIMEOUT_MS",
            "--out",
            "--update-baselines",
            "external",
        ):
            self.assertIn(needle, src, f"screenshot.py missing {needle!r}")

        self.assertNotIn("0.0.0.0", src, "screenshot.py must never bind 0.0.0.0")

        # Invoking --help must exit 0 quickly without launching Playwright or an HTTP server
        res = subprocess.run(
            [sys.executable, str(SCREENSHOT_PY), "--help"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(res.returncode, 0, f"screenshot.py --help failed: {res.stderr}")
        self.assertIn("--out", res.stdout)
        self.assertIn("--update-baselines", res.stdout)

    def test_fonts_manifest_clean_room_sha256_contract(self) -> None:
        """shell/mockup/fonts.py pins valid 64-hex SHA-256 digests and zero Microsoft fonts."""
        src = FONTS_PY.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(FONTS_PY))
        required_dict: dict[str, tuple[str, str]] = {}
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "REQUIRED":
                        val = ast.literal_eval(node.value)
                        self.assertIsInstance(val, dict)
                        required_dict = val

        self.assertGreaterEqual(len(required_dict), 4)
        for req_name, entry in required_dict.items():
            self.assertIsInstance(entry, tuple)
            self.assertEqual(len(entry), 2)
            family, digest = entry
            self.assertTrue(family.strip(), f"Empty font family for {req_name}")
            self.assertRegex(digest, HEX64_RE, f"Invalid SHA-256 digest for {req_name}")
            for ms_font in FORBIDDEN_MS_FONTS:
                self.assertNotIn(ms_font, family.lower(), f"Proprietary font {family!r} in fonts.py")

    def test_index_html_local_assets_and_zero_external_urls(self) -> None:
        """index.html loads only existing local assets and embeds zero external URLs/CDNs."""
        raw = INDEX_HTML.read_text(encoding="utf-8")
        collector = _AssetCollector()
        collector.feed(raw)

        self.assertEqual(collector.scripts, ["shell.js"])
        self.assertIn("shell.css", collector.links)
        self.assertEqual(collector.media_srcs, [], f"Unexpected embedded media sources: {collector.media_srcs}")

        for href in collector.links:
            if href.startswith("data:"):
                continue
            self.assertFalse(href.startswith(("http://", "https://", "//")), f"External link: {href}")
            self.assertTrue((MOCKUP_DIR / href).is_file(), f"Missing local linked asset: {href}")
        for src in collector.scripts:
            self.assertFalse(src.startswith(("http://", "https://", "//")), f"External script: {src}")
            self.assertTrue((MOCKUP_DIR / src).is_file(), f"Missing local script asset: {src}")

        lower = raw.lower()
        for bad in ("http://", "https://", "ws://", "wss://", "fonts.googleapis", "cdnjs", "unpkg", "jsdelivr"):
            self.assertNotIn(bad, lower, f"Forbidden external URL/CDN {bad!r} in index.html")

    def test_spdx_headers_and_zero_network_invariants(self) -> None:
        """All commentable shell/mockup code files have MPL-2.0 headers and zero outbound network."""
        for path in (SCREENSHOT_PY, FONTS_PY, SHELL_CSS, SHELL_JS):
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                head,
                f"Missing MPL-2.0 SPDX header in {path.relative_to(REPO_ROOT)}",
            )

        # fonts.py and this test module must import zero network modules (including http)
        for py_path in (FONTS_PY, Path(__file__)):
            bad = _imported_roots(py_path) & (FORBIDDEN_NET_IMPORTS | {"http"})
            self.assertEqual(bad, set(), f"Forbidden network imports in {py_path.name}: {bad}")

        # screenshot.py may import http.server solely for loopback 127.0.0.1, never client libs
        bad_renderer = _imported_roots(SCREENSHOT_PY) & FORBIDDEN_NET_IMPORTS
        self.assertEqual(bad_renderer, set(), f"Forbidden network imports in screenshot.py: {bad_renderer}")

        # Any http:// occurrence in screenshot.py must be strictly 127.0.0.1 loopback
        renderer_text = SCREENSHOT_PY.read_text(encoding="utf-8")
        urls = re.findall(r"https?://[^\s'\"`<>)]+", renderer_text)
        for url in urls:
            self.assertTrue(
                url.startswith("http://127.0.0.1"),
                f"Non-loopback URL in screenshot.py: {url!r}",
            )


if __name__ == "__main__":
    unittest.main()
