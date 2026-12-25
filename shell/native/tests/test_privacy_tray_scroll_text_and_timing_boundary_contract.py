#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary contract test for:
- shell/native/src/privacy_tray.rs
- shell/native/src/scroll.rs
- shell/native/src/text.rs
- shell/native/src/timing.rs

Verifies:
1. Privacy tray `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` regular-file opens,
   control-char path refusal, and NUL snapshot rejection.
2. Scroll saturating `elapsed_us_clamped()` and `next_idle_ticks()` helpers.
3. Text `MAX_INPUT_SCAN_BYTES` cap, `max_chars == 0` guard, and saturating counts.
4. Timing finite-float `is_finite()` checks, `sanitize_surface_label()` single-line
   tokenization, and `saturating_add` / `saturating_mul` arithmetic.
5. Zero `unsafe` Rust, zero `sh -c`, embedded `#[cfg(test)]` Rust unit tests in all
   4 modules, strict MPL-2.0 SPDX headers, and zero-network invariants.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"
PT_RS = SRC / "privacy_tray.rs"
SC_RS = SRC / "scroll.rs"
TX_RS = SRC / "text.rs"
TM_RS = SRC / "timing.rs"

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


class PrivacyTrayScrollTextTimingBoundaryContractTest(unittest.TestCase):
    def test_01_privacy_tray_nofollow_open_and_control_char_guards(self) -> None:
        pt = PT_RS.read_text(encoding="utf-8")
        for tok in (
            "O_NOFOLLOW",
            "O_NONBLOCK",
            "O_CLOEXEC",
            "MAX_PRIVACY_JSON_BYTES",
            "is_control()",
            "raw.contains('\\0')",
        ):
            self.assertIn(tok, pt, f"missing {tok} in privacy_tray.rs")

    def test_02_scroll_saturating_helpers(self) -> None:
        sc = SC_RS.read_text(encoding="utf-8")
        for tok in (
            "IDLE_FLUSH_TICKS",
            "elapsed_us_clamped",
            "next_idle_ticks",
            "saturating_add(1)",
        ):
            self.assertIn(tok, sc, f"missing {tok} in scroll.rs")

    def test_03_text_input_scan_cap_and_saturating_counts(self) -> None:
        tx = TX_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_INPUT_SCAN_BYTES",
            "is_char_boundary",
            "saturating_add(1)",
            "is_control()",
        ):
            self.assertIn(tok, tx, f"missing {tok} in text.rs")

    def test_04_timing_finite_float_surface_sanitization_and_saturation(self) -> None:
        tm = TM_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_SURFACE_LABEL_BYTES",
            "sanitize_surface_label",
            "is_finite()",
            "u64::saturating_add",
            "saturating_mul",
        ):
            self.assertIn(tok, tm, f"missing {tok} in timing.rs")

    def test_05_zero_unsafe_embedded_tests_spdx_and_zero_network(self) -> None:
        for path in (PT_RS, SC_RS, TX_RS, TM_RS, Path(__file__)):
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
