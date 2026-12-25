#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test for productivity tools privacy & a11y parity.

Verifies local-only defaults (no cloud sync), bounded history/buffer limits,
sensitive-entry exclusion & redaction, keyboard-only navigation & HiDPI layout
metrics, embedded Rust unit tests, and strict MPL-2.0 / safe-Rust / zero-network
invariants across Phase 7 Tier 1 productivity modules:
  - ``shell/native/src/clipboard.rs`` (P7-04 clipboard history)
  - ``shell/native/src/palette.rs`` (P7-03 command palette & P7-06 Windows words)
  - ``shell/native/src/quick_look.rs`` (P7-07 Space-bar instant preview)
  - ``shell/native/src/capture.rs`` (P7-05 screenshot, annotation, recording, offline OCR)
  - ``shell/session/labwc/rc.xml``

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"

CLIPBOARD_RS = SRC_DIR / "clipboard.rs"
PALETTE_RS = SRC_DIR / "palette.rs"
QUICK_LOOK_RS = SRC_DIR / "quick_look.rs"
CAPTURE_RS = SRC_DIR / "capture.rs"
LABWC_RC_XML = REPO_ROOT / "shell" / "session" / "labwc" / "rc.xml"

RUST_MODULES = (
    CLIPBOARD_RS,
    PALETTE_RS,
    QUICK_LOOK_RS,
    CAPTURE_RS,
)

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


def _prod_code(path: Path) -> str:
    return path.read_text(encoding="utf-8").split("#[cfg(test)]", 1)[0]


def _test_count(path: Path) -> int:
    return len(re.findall(r"#\[test\]", path.read_text(encoding="utf-8")))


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


class TestProductivityToolsPrivacyAndA11yParityContract(unittest.TestCase):
    def test_local_only_defaults_and_bounded_history_buffer_limits(self) -> None:
        """All four productivity modules default to local-only privacy and bounded buffers."""
        clipboard = _prod_code(CLIPBOARD_RS)
        palette = _prod_code(PALETTE_RS)
        quick_look = _prod_code(QUICK_LOOK_RS)
        capture = _prod_code(CAPTURE_RS)

        for token in (
            "pub const MAX_CLIPBOARD_ENTRIES: usize = 40;",
            "pub const MAX_PINS: usize = 12;",
            "pub const MAX_ENTRY_BYTES: usize = 64 * 1024;",
            "pub const MAX_PREVIEW_CHARS: usize = 120;",
            "Self::Session",
            "pub fn prune_expired(",
            "pub fn clear_unpinned(",
            "pub fn clear_all(",
        ):
            self.assertIn(token, clipboard, f"clipboard.rs missing bound/default {token!r}")

        for token in (
            "pub const MAX_PALETTE_QUERY_BYTES: usize = 256;",
            "pub const MAX_PALETTE_RESULTS: usize = 8;",
            "const MAX_MATH_DEPTH: usize = 32;",
            "pub fn eval_math(",
            "pub fn eval_unit_conversion(",
            "pub fn match_windows_words(",
        ):
            self.assertIn(token, palette, f"palette.rs missing bound/offline token {token!r}")

        for token in (
            "pub const MAX_TEXT_PREVIEW_BYTES: usize = 256 * 1024;",
            "pub const MAX_PREVIEW_LINES: usize = 400;",
            "pub const MAX_ARCHIVE_ENTRIES: usize = 200;",
            "fs::symlink_metadata(path)",
            "meta.file_type().is_symlink() || !meta.is_file()",
            "if buf.contains(&0)",
            '"exe" | "msi" | "dll" | "bat" | "cmd" | "com" | "scr" | "elf" | "so" | "desktop"',
        ):
            self.assertIn(token, quick_look, f"quick_look.rs missing bound/safety token {token!r}")

        for token in (
            "pub const MAX_ANNOTATIONS: usize = 64;",
            "pub const MAX_OCR_BYTES: usize = 64 * 1024;",
            "pub const MAX_RECORDING_SECS: u16 = 300;",
            "pub const MIN_RECORDING_FPS: u8 = 15;",
            "pub const MAX_RECORDING_FPS: u8 = 60;",
            "include_audio: false,",
            "pub fn grim_screenshot_argv(",
            "pub fn wf_recorder_argv(",
            "pub fn tesseract_ocr_argv(",
            "pub fn is_valid_ocr_lang(",
            "pub fn clean_ocr_text(",
        ):
            self.assertIn(token, capture, f"capture.rs missing bound/offline token {token!r}")

    def test_sensitive_entry_exclusion_redaction_and_sandbox_isolation(self) -> None:
        """Secret clipboard entries are skipped, screenshots support BlurRedact, and previewers run network-isolated."""
        clipboard = _prod_code(CLIPBOARD_RS)
        quick_look = _prod_code(QUICK_LOOK_RS)
        capture = _prod_code(CAPTURE_RS)

        for token in (
            "SkippedSecret,",
            "pub fn has_secret_mime_hint(",
            "pub fn looks_like_private_key_block(",
            "pub fn skipped_secret_count(",
            "pub fn strip_markup_to_plain_text(",
            "pub fn plain_text_for_paste(",
        ):
            self.assertIn(token, clipboard, f"clipboard.rs missing secret/plain-text guard {token!r}")

        self.assertIn("BlurRedact {", capture)
        self.assertIn("pub fn undo(&mut self) -> Option<Annotation>", capture)

        for token in (
            "pub fn sandboxed_previewer_argv(",
            "if matches!(kind, PreviewKind::Unsupported)",
            "if !file_path.is_absolute()",
            "--unshare-net",
        ):
            self.assertIn(token, quick_look, f"quick_look.rs missing sandbox isolation guard {token!r}")

    def test_keyboard_only_navigation_and_hidpi_a11y_metrics(self) -> None:
        """Clipboard, palette, and quick-look expose keyboard navigation, status copy, and HiDPI layout metrics."""
        clipboard = _prod_code(CLIPBOARD_RS)
        palette = _prod_code(PALETTE_RS)
        quick_look = _prod_code(QUICK_LOOK_RS)
        rc_xml = LABWC_RC_XML.read_text(encoding="utf-8")

        for token in (
            "pub enum ClipboardNavKey",
            "pub struct ClipboardNavState",
            "pub fn handle_key(&mut self, key: ClipboardNavKey)",
            "pub fn clipboard_status_banner(",
            "pub struct ClipboardLayoutMetrics",
        ):
            self.assertIn(token, clipboard, f"clipboard.rs missing keyboard/a11y token {token!r}")

        for token in (
            "pub enum PaletteNavKey",
            "pub struct PaletteNavState",
            "pub fn handle_key(&mut self, key: PaletteNavKey)",
            "pub fn palette_empty_state_message(",
            "pub struct PaletteLayoutMetrics",
        ):
            self.assertIn(token, palette, f"palette.rs missing keyboard/a11y token {token!r}")

        for token in (
            "pub enum QuickLookNavKey",
            "pub fn toggle_space(&mut self) -> bool",
            "pub fn next_item(&mut self) -> Option<&Path>",
            "pub fn prev_item(&mut self) -> Option<&Path>",
            "pub fn handle_key(&mut self, key: QuickLookNavKey)",
            "pub fn status_banner(&self, preview_error: Option<&str>) -> String",
            "pub struct QuickLookLayoutMetrics",
        ):
            self.assertIn(token, quick_look, f"quick_look.rs missing keyboard/a11y token {token!r}")

        for keybind in ('<keybind key="W-v">', '<keybind key="W-S-s">'):
            self.assertIn(keybind, rc_xml, f"labwc/rc.xml missing productivity keybind {keybind!r}")

    def test_embedded_unit_tests_cover_all_four_productivity_modules(self) -> None:
        """Each productivity Rust module ships live unit tests."""
        total = 0
        for rs_path in RUST_MODULES:
            count = _test_count(rs_path)
            self.assertGreaterEqual(count, 4, f"{rs_path.name} expected >=4 #[test] functions, got {count}")
            total += count
        self.assertGreaterEqual(total, 20)

    def test_spdx_safe_rust_and_zero_network_invariants(self) -> None:
        """Test file and all four Rust modules enforce MPL-2.0 SPDX, safe Rust, and zero network."""
        this_file = Path(__file__).resolve()
        head = "\n".join(this_file.read_text(encoding="utf-8").splitlines()[:5])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", head)
        self.assertEqual(_imported_roots(this_file) & FORBIDDEN_PY_NET_IMPORTS, set())

        for rs_path in RUST_MODULES:
            full = rs_path.read_text(encoding="utf-8")
            rs_head = "\n".join(full.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", rs_head, f"{rs_path.name} missing MPL-2.0 SPDX")
            self.assertIsNone(
                re.search(r"\bunsafe\s*(?:\{|fn\b|impl\b|trait\b|extern\b)", full),
                f"{rs_path.name} must not contain unsafe Rust",
            )
            lower = full.lower()
            for forbidden in ("std::net", "tcpstream", "udpsocket", "reqwest", "http://", "https://", "ws://", "wss://"):
                self.assertNotIn(forbidden, lower, f"{rs_path.name} contains forbidden network token {forbidden!r}")


if __name__ == "__main__":
    unittest.main()
