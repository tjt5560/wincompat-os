#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary & parity contract test for:
- shell/native/src/address.rs
- shell/native/src/apps.rs
- shell/native/src/compat.rs
- shell/native/src/theme.rs

Verifies:
1. Bounded input, depth, payload, and catalog caps (`MAX_ADDRESS_INPUT_BYTES`,
   `MAX_ADDRESS_DEPTH`, `MAX_SEARCH_QUERY_BYTES`, `MAX_APP_ID_LEN`,
   `MAX_DATA_BYTES`, `MAX_APP_RECORD_ID_LEN`, `MAX_MIME_TYPES_PER_APP`,
   `MAX_THEME_PACK_BYTES`).
2. Fail-closed path/symlink/ancestor/`..`/`/dev|/proc|/sys`/bounded `.take(...)`
   guards in `theme.rs` and NUL/control-char refusal across `address.rs`, `apps.rs`,
   and `compat.rs`.
3. Clean-text sanitization (`clean(`) in `address.rs` and `compat.rs`.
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
ADDRESS_RS = SRC / "address.rs"
APPS_RS = SRC / "apps.rs"
COMPAT_RS = SRC / "compat.rs"
THEME_RS = SRC / "theme.rs"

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


class AddressAppsCompatThemeBoundaryContractTest(unittest.TestCase):
    def test_01_bounded_caps_and_input_limits(self) -> None:
        ad = ADDRESS_RS.read_text(encoding="utf-8")
        self.assertIn("MAX_ADDRESS_INPUT_BYTES", ad)
        self.assertIn("MAX_ADDRESS_DEPTH", ad)

        ap = APPS_RS.read_text(encoding="utf-8")
        self.assertIn("MAX_SEARCH_QUERY_BYTES", ap)
        self.assertIn("MAX_APP_ID_LEN", ap)

        co = COMPAT_RS.read_text(encoding="utf-8")
        for tok in ("MAX_DATA_BYTES", "MAX_APP_RECORD_ID_LEN", "MAX_MIME_TYPES_PER_APP"):
            self.assertIn(tok, co, f"missing {tok} in compat.rs")

        self.assertIn("MAX_THEME_PACK_BYTES", THEME_RS.read_text(encoding="utf-8"))

    def test_02_fail_closed_theme_pack_and_nul_guards(self) -> None:
        th = THEME_RS.read_text(encoding="utf-8")
        for tok in ("is_safe_theme_pack_path", "Component::ParentDir", "ancestors()", "symlink_metadata", ".take("):
            self.assertIn(tok, th, f"missing {tok} in theme.rs")
        for sys_prefix in ('"/dev/"', '"/proc/"', '"/sys/"'):
            self.assertIn(sys_prefix, th, f"missing {sys_prefix} in theme.rs")

        for path in (ADDRESS_RS, APPS_RS, COMPAT_RS, THEME_RS):
            src = path.read_text(encoding="utf-8")
            self.assertIn("contains('\\0')", src, f"missing NUL guard in {path.name}")

    def test_03_sanitization_and_network_path_refusal(self) -> None:
        ad = ADDRESS_RS.read_text(encoding="utf-8")
        self.assertIn("clean(", ad)
        self.assertIn("AddressError::NetworkPath", ad)
        self.assertIn("clean(", COMPAT_RS.read_text(encoding="utf-8"))

    def test_04_zero_unsafe_zero_shell_interp_and_embedded_tests(self) -> None:
        for path in (ADDRESS_RS, APPS_RS, COMPAT_RS, THEME_RS):
            src = path.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"\bunsafe\b", src), f"unsafe keyword in {path.name}")
            self.assertNotIn("sh -c", src, f"shell interpolation in {path.name}")
            self.assertIn("#[cfg(test)]", src, f"missing #[cfg(test)] in {path.name}")
            self.assertGreaterEqual(src.count("#[test]"), 4, f"expected >=4 tests in {path.name}")

    def test_05_spdx_and_zero_network_invariants(self) -> None:
        for path in (ADDRESS_RS, APPS_RS, COMPAT_RS, THEME_RS, Path(__file__)):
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
