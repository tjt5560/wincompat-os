#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary contract test for:
- shell/native/src/events.rs
- shell/native/src/geometry.rs
- shell/native/src/notice.rs
- shell/native/src/ready.rs

Verifies:
1. Events bounds (`MAX_LINE_BYTES`, `MAX_LINES_PER_PUSH`, `MAX_CARD_TITLE_BYTES`,
   `MAX_APP_ID_BYTES`), NUL/control-char refusal, and `sanitize_card_text()`.
2. Geometry bounds (`MAX_EDGE_PARSE_BYTES`), saturating arithmetic (`saturating_sub`,
   `saturating_add`, `i64` TwoThirds scaling), and finite-float `popup_item_rect()`.
3. Notice queue and card bounds (`MAX_WAITING`, `MAX_NOTICE_LINES`, `MAX_NOTICE_ACTIONS`,
   `MAX_NOTICE_TEXT_BYTES`), `sanitize_notice_text()`, and `sanitize_card()`.
4. Ready-line single-line token sanitization (`MAX_READY_MODE_BYTES`,
   `sanitize_ready_token()`) preventing newline/control-char log injection.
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
EV_RS = SRC / "events.rs"
GEO_RS = SRC / "geometry.rs"
NO_RS = SRC / "notice.rs"
RD_RS = SRC / "ready.rs"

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


class EventsGeometryNoticeReadyBoundaryContractTest(unittest.TestCase):
    def test_01_events_bounds_and_control_char_sanitization(self) -> None:
        ev = EV_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_LINE_BYTES",
            "MAX_LINES_PER_PUSH",
            "MAX_CARD_TITLE_BYTES",
            "MAX_APP_ID_BYTES",
            "sanitize_card_text",
            "is_control()",
        ):
            self.assertIn(tok, ev, f"missing {tok} in events.rs")

    def test_02_geometry_saturating_and_finite_guards(self) -> None:
        geo = GEO_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_EDGE_PARSE_BYTES",
            "saturating_sub",
            "saturating_add",
            "is_finite()",
            "(i64::from(w) * 2) / 3",
            "is_control()",
        ):
            self.assertIn(tok, geo, f"missing {tok} in geometry.rs")

    def test_03_notice_card_sanitization_and_caps(self) -> None:
        no = NO_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_WAITING",
            "MAX_NOTICE_LINES",
            "MAX_NOTICE_ACTIONS",
            "MAX_NOTICE_TEXT_BYTES",
            "sanitize_notice_text",
            "sanitize_card",
            "is_control()",
        ):
            self.assertIn(tok, no, f"missing {tok} in notice.rs")

    def test_04_ready_single_line_token_sanitization(self) -> None:
        rd = RD_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_READY_MODE_BYTES",
            "sanitize_ready_token",
            "is_control()",
            "is_whitespace()",
        ):
            self.assertIn(tok, rd, f"missing {tok} in ready.rs")

    def test_05_zero_unsafe_embedded_tests_spdx_and_zero_network(self) -> None:
        for path in (EV_RS, GEO_RS, NO_RS, RD_RS, Path(__file__)):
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
