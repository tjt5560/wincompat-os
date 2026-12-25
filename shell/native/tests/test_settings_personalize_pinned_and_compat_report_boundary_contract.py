#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary & parity contract test for:
- shell/native/src/settings.rs
- shell/native/src/personalize.rs
- shell/native/src/pinned.rs
- shell/native/src/compat_report.rs

Verifies:
1. Bounded file/input caps (`MAX_SETTINGS_BYTES`, `MAX_BOOT_ENTRIES_BYTES`,
   `MAX_PINNED_APPS`, `MAX_PINNED_INPUT_BYTES`, `MAX_REPORT_BYTES`, `MAX_COMMENT_CHARS`).
2. Fail-closed path/symlink/ancestor/`..`/`/dev|/proc|/sys`/bounded `.take(...)` guards
   and `0600` atomic writes across `settings.rs`, `personalize.rs`, and `compat_report.rs`.
3. Plain-text rendering (`set_use_markup(false)` in `personalize.rs`, `clean(` in
   `personalize.rs` and `pinned.rs`) and opt-in + PII redaction invariants in `compat_report.rs`.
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
SETTINGS_RS = SRC / "settings.rs"
PERSONALIZE_RS = SRC / "personalize.rs"
PINNED_RS = SRC / "pinned.rs"
COMPAT_REPORT_RS = SRC / "compat_report.rs"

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


class SettingsPersonalizePinnedCompatReportBoundaryContractTest(unittest.TestCase):
    def test_01_bounded_caps_and_input_limits(self) -> None:
        self.assertIn("MAX_SETTINGS_BYTES", SETTINGS_RS.read_text(encoding="utf-8"))
        self.assertIn("MAX_BOOT_ENTRIES_BYTES", PERSONALIZE_RS.read_text(encoding="utf-8"))
        pi = PINNED_RS.read_text(encoding="utf-8")
        for tok in ("MAX_PINNED_APPS", "MAX_PINNED_ID_LEN", "MAX_PINNED_INPUT_BYTES"):
            self.assertIn(tok, pi, f"missing {tok} in pinned.rs")
        cr = COMPAT_REPORT_RS.read_text(encoding="utf-8")
        for tok in ("MAX_REPORT_BYTES", "MAX_COMMENT_CHARS"):
            self.assertIn(tok, cr, f"missing {tok} in compat_report.rs")

    def test_02_fail_closed_path_symlink_ancestor_and_bounded_reads(self) -> None:
        for path in (SETTINGS_RS, PERSONALIZE_RS, COMPAT_REPORT_RS):
            src = path.read_text(encoding="utf-8")
            self.assertIn("Component::ParentDir", src, f"missing ParentDir guard in {path.name}")
            self.assertIn("ancestors()", src, f"missing ancestor symlink walk in {path.name}")
            self.assertIn("symlink_metadata", src, f"missing symlink_metadata in {path.name}")
            self.assertIn(".take(", src, f"missing bounded .take() read in {path.name}")
            for sys_prefix in ('"/dev/"', '"/proc/"', '"/sys/"'):
                self.assertIn(sys_prefix, src, f"missing {sys_prefix} guard in {path.name}")
        self.assertIn("mode(0o600)", SETTINGS_RS.read_text(encoding="utf-8"))
        self.assertIn("mode(0o600)", COMPAT_REPORT_RS.read_text(encoding="utf-8"))

    def test_03_sanitization_plain_text_and_opt_in_redaction(self) -> None:
        pe = PERSONALIZE_RS.read_text(encoding="utf-8")
        self.assertIn("set_use_markup(false)", pe)
        self.assertIn("clean(", pe)
        self.assertIn("clean(", PINNED_RS.read_text(encoding="utf-8"))
        cr = COMPAT_REPORT_RS.read_text(encoding="utf-8")
        for tok in ("if !opt_in", "redact_emails", "redact_unix_paths", "redact_windows_paths", "redact_tokens_and_addrs"):
            self.assertIn(tok, cr, f"missing {tok} in compat_report.rs")

    def test_04_zero_unsafe_zero_shell_interp_and_embedded_tests(self) -> None:
        for path in (SETTINGS_RS, PERSONALIZE_RS, PINNED_RS, COMPAT_REPORT_RS):
            src = path.read_text(encoding="utf-8")
            self.assertNotIn("unsafe {", src, f"unsafe block in {path.name}")
            self.assertNotIn("unsafe fn", src, f"unsafe fn in {path.name}")
            self.assertNotIn("sh -c", src, f"shell interpolation in {path.name}")
            self.assertIn("#[cfg(test)]", src, f"missing #[cfg(test)] in {path.name}")
            self.assertGreaterEqual(src.count("#[test]"), 4, f"expected >=4 tests in {path.name}")

    def test_05_spdx_and_zero_network_invariants(self) -> None:
        for path in (SETTINGS_RS, PERSONALIZE_RS, PINNED_RS, COMPAT_REPORT_RS, Path(__file__)):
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
