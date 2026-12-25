#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary contract test for:
- shell/native/src/capture.rs
- shell/native/src/center.rs
- shell/native/src/clipboard.rs
- shell/native/src/controller_launcher.rs

Verifies:
1. Capture path safety (`has_symlink_ancestor`, `Component::ParentDir`, control-char
   refusal, `/dev|/proc|/sys`) and strict `is_valid_ocr_lang()`.
2. Compatibility Center bounds (`MAX_CENTER_ROWS`, `MAX_CENTER_GPU_TIERS`,
   `MAX_CENTER_QUERY_BYTES`) and `sanitize_center_query()`.
3. Clipboard bounds (`MAX_RETENTION_SETTING_BYTES`, `MAX_SEARCH_QUERY_BYTES`,
   `MAX_IMAGE_META_BYTES`), control-char MIME/query refusal, and saturating nav.
4. Controller launcher symlinked-ancestor + control-char CLI path refusal and
   `MAX_DETECTED_CONTROLLERS`, `MAX_LAUNCH_ARGV`, `MAX_LAUNCH_ARG_BYTES` caps.
5. Zero `unsafe` Rust, zero `sh -c`, embedded `#[cfg(test)]` Rust unit tests, strict
   MPL-2.0 SPDX headers, and zero-network invariants.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"
CAP_RS = SRC / "capture.rs"
CEN_RS = SRC / "center.rs"
CB_RS = SRC / "clipboard.rs"
CL_RS = SRC / "controller_launcher.rs"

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


class CaptureCenterClipboardControllerBoundaryContractTest(unittest.TestCase):
    def test_01_capture_ancestor_control_char_and_ocr_lang_guards(self) -> None:
        cap = CAP_RS.read_text(encoding="utf-8")
        for tok in (
            "has_symlink_ancestor",
            "Component::ParentDir",
            "is_control()",
            'lang.contains("++")',
            '"/dev/"',
            '"/proc/"',
            '"/sys/"',
        ):
            self.assertIn(tok, cap, f"missing {tok} in capture.rs")

    def test_02_center_row_tier_and_query_bounds(self) -> None:
        cen = CEN_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_CENTER_ROWS",
            "MAX_CENTER_GPU_TIERS",
            "MAX_CENTER_QUERY_BYTES",
            "sanitize_center_query",
            "is_control()",
        ):
            self.assertIn(tok, cen, f"missing {tok} in center.rs")

    def test_03_clipboard_query_setting_mime_and_nav_bounds(self) -> None:
        cb = CB_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_RETENTION_SETTING_BYTES",
            "MAX_SEARCH_QUERY_BYTES",
            "MAX_IMAGE_META_BYTES",
            "saturating_add(1)",
            "is_control()",
        ):
            self.assertIn(tok, cb, f"missing {tok} in clipboard.rs")

    def test_04_controller_launcher_ancestor_and_argv_bounds(self) -> None:
        cl = CL_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_CATALOG_JSON_BYTES",
            "MAX_CATALOG_ITEMS",
            "MAX_DETECTED_CONTROLLERS",
            "MAX_LAUNCH_ARGV",
            "MAX_LAUNCH_ARG_BYTES",
            "refusing symlink ancestor",
            "is_control()",
        ):
            self.assertIn(tok, cl, f"missing {tok} in controller_launcher.rs")

    def test_05_zero_unsafe_embedded_tests_spdx_and_zero_network(self) -> None:
        for path in (CAP_RS, CEN_RS, CB_RS, CL_RS, Path(__file__)):
            txt = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(txt.splitlines()[:5]))
            if path.suffix == ".rs":
                self.assertNotIn("unsafe {", txt, f"unsafe block in {path.name}")
                self.assertNotIn("unsafe fn", txt, f"unsafe fn in {path.name}")
                self.assertNotIn("sh -c", txt, f"shell interpolation in {path.name}")
                self.assertIn("#[cfg(test)]", txt, f"missing #[cfg(test)] in {path.name}")
                self.assertGreaterEqual(txt.count("#[test]"), 1, f"expected >=1 test in {path.name}")
                prod = txt.split("#[cfg(test)]", 1)[0]
                for pat in FORBIDDEN_NET_PATTERNS:
                    self.assertIsNone(re.search(pat, prod), f"forbidden net pattern {pat} in {path.name}")

        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_PY_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_PY_IMPORTS)


if __name__ == "__main__":
    unittest.main()
