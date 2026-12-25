#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary & parity contract test for:
- shell/native/src/snippets_cheatsheet.rs
- shell/native/src/clipboard.rs
- shell/native/src/privacy_tray.rs
- shell/native/src/security_panel.rs

Verifies:
1. Bounded stores & payload caps (`MAX_SNIPPETS`, `MAX_SNIPPET_BODY_BYTES`,
   `MAX_CLIPBOARD_ENTRIES`, `MAX_ENTRY_BYTES`, `MAX_IMAGE_META_BYTES`,
   `MAX_PRIVACY_JSON_BYTES`, `MAX_SNAPSHOT_BYTES`).
2. Fail-closed path/symlink/ancestor/`..`/`/dev|/proc|/sys`/bounded `.take(...)` guards
   in file-reading modules (`privacy_tray.rs`, `security_panel.rs`).
3. Plain-text rendering (`set_use_markup(false)` in `security_panel.rs`, `text::clean` in
   `snippets_cheatsheet.rs`, `clipboard.rs`, `privacy_tray.rs`) and secret-skipping in `clipboard.rs`.
4. Zero `unsafe` Rust, zero `sh -c`, and embedded `#[cfg(test)]` Rust unit tests.
5. Strict MPL-2.0 SPDX headers and zero-network invariants.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"
SNIPPETS_RS = SRC / "snippets_cheatsheet.rs"
CLIPBOARD_RS = SRC / "clipboard.rs"
PRIVACY_TRAY_RS = SRC / "privacy_tray.rs"
SECURITY_PANEL_RS = SRC / "security_panel.rs"

FORBIDDEN_NET_PATTERNS = (
    r"\bstd::net\b",
    r"\breqwest\b",
    r"\bhyper\b",
    r"\bureq\b",
    r"\bcurl\b",
    r"\bwget\b",
    r"https?://",
)
FORBIDDEN_PY_IMPORTS = {"socket", "urllib", "http", "requests", "httpx", "aiohttp"}


class SnippetsClipboardPrivacyTraySecurityPanelBoundaryContractTest(unittest.TestCase):
    def test_01_bounded_stores_and_payload_caps(self) -> None:
        sn = SNIPPETS_RS.read_text(encoding="utf-8")
        self.assertIn("MAX_SNIPPETS", sn)
        self.assertIn("MAX_SNIPPET_BODY_BYTES", sn)

        cb = CLIPBOARD_RS.read_text(encoding="utf-8")
        for tok in ("MAX_CLIPBOARD_ENTRIES", "MAX_PINS", "MAX_ENTRY_BYTES", "MAX_IMAGE_META_BYTES"):
            self.assertIn(tok, cb, f"missing {tok} in clipboard.rs")

        self.assertIn("MAX_PRIVACY_JSON_BYTES", PRIVACY_TRAY_RS.read_text(encoding="utf-8"))
        self.assertIn("MAX_SNAPSHOT_BYTES", SECURITY_PANEL_RS.read_text(encoding="utf-8"))

    def test_02_fail_closed_file_snapshot_boundaries(self) -> None:
        for path in (PRIVACY_TRAY_RS, SECURITY_PANEL_RS):
            src = path.read_text(encoding="utf-8")
            self.assertIn("is_safe_snapshot_path", src, f"missing is_safe_snapshot_path in {path.name}")
            self.assertIn("Component::ParentDir", src, f"missing ParentDir guard in {path.name}")
            self.assertIn("ancestors()", src, f"missing ancestor symlink walk in {path.name}")
            self.assertIn("symlink_metadata", src, f"missing symlink_metadata in {path.name}")
            self.assertIn(".take(", src, f"missing bounded .take() read in {path.name}")
            for sys_prefix in ('"/dev/"', '"/proc/"', '"/sys/"'):
                self.assertIn(sys_prefix, src, f"missing {sys_prefix} guard in {path.name}")

    def test_03_sanitization_plain_text_and_secret_skipping(self) -> None:
        self.assertIn("text::clean(", SNIPPETS_RS.read_text(encoding="utf-8"))
        cb = CLIPBOARD_RS.read_text(encoding="utf-8")
        self.assertIn("text::clean(", cb)
        self.assertIn("has_secret_mime_hint", cb)
        self.assertIn("looks_like_private_key_block", cb)
        self.assertIn("PRIVATE KEY BLOCK-----", cb)
        self.assertIn("text::clean(", PRIVACY_TRAY_RS.read_text(encoding="utf-8"))
        self.assertIn("set_use_markup(false)", SECURITY_PANEL_RS.read_text(encoding="utf-8"))

    def test_04_zero_unsafe_zero_shell_interp_and_embedded_tests(self) -> None:
        for path in (SNIPPETS_RS, CLIPBOARD_RS, PRIVACY_TRAY_RS, SECURITY_PANEL_RS):
            src = path.read_text(encoding="utf-8")
            self.assertNotIn("unsafe {", src, f"unsafe block in {path.name}")
            self.assertNotIn("unsafe fn", src, f"unsafe fn in {path.name}")
            self.assertNotIn("sh -c", src, f"shell interpolation in {path.name}")
            self.assertIn("#[cfg(test)]", src, f"missing #[cfg(test)] in {path.name}")
            self.assertGreaterEqual(src.count("#[test]"), 3, f"expected >=3 tests in {path.name}")

    def test_05_spdx_and_zero_network_invariants(self) -> None:
        for path in (SNIPPETS_RS, CLIPBOARD_RS, PRIVACY_TRAY_RS, SECURITY_PANEL_RS, Path(__file__)):
            txt = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(txt.splitlines()[:5]))
            if path.suffix == ".rs":
                for pat in FORBIDDEN_NET_PATTERNS:
                    self.assertIsNone(re.search(pat, txt), f"forbidden net pattern {pat} in {path.name}")

        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_PY_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_PY_IMPORTS)


if __name__ == "__main__":
    unittest.main()
