#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary contract test for:
- shell/native/src/hwcheck.rs
- shell/native/src/registry.rs
- shell/native/src/security_status.rs
- shell/native/src/toplevels.rs

Verifies:
1. Hwcheck fail-closed path & read bounds (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`,
   `MAX_HWCHECK_BYTES`, `is_safe_hwcheck_path`, `Component::ParentDir`, `/dev|/proc|/sys`, NUL).
2. Registry bounds (`MAX_DESKTOP_BYTES`, `MAX_MIMEAPPS_BYTES`, `MAX_REGISTERED_APPS`,
   `MAX_MIMEAPPS_ENTRIES`), `is_safe_registry_path`, symlink refusal, and NUL refusal.
3. Security status bounds (`MAX_ENTRIES`, `MAX_NAMES`, `MAX_DISPLAY_UNIX_SECS`,
   `CALL_TIMEOUT_MS`), timestamp clamping, and bounded format list iteration.
4. Toplevels handle cap (`MAX_TOPLEVEL_HANDLES`), overflow `toplevel.destroy()`, and
   embedded Rust unit test.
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
HW_RS = SRC / "hwcheck.rs"
REG_RS = SRC / "registry.rs"
SEC_RS = SRC / "security_status.rs"
TOP_RS = SRC / "toplevels.rs"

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


class HwcheckRegistrySecurityToplevelsBoundaryContractTest(unittest.TestCase):
    def test_01_hwcheck_fail_closed_path_and_read_bounds(self) -> None:
        hw = HW_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_HWCHECK_BYTES",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC",
            "is_safe_hwcheck_path",
            "Component::ParentDir",
            '"/dev/"',
            '"/proc/"',
            '"/sys/"',
            "contains('\\0')",
        ):
            self.assertIn(tok, hw, f"missing {tok} in hwcheck.rs")

    def test_02_registry_path_symlink_and_size_caps(self) -> None:
        reg = REG_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_DESKTOP_BYTES",
            "MAX_MIMEAPPS_BYTES",
            "MAX_REGISTERED_APPS",
            "MAX_MIMEAPPS_ENTRIES",
            "is_safe_registry_path",
            "symlink_metadata",
            "Component::ParentDir",
            "contains('\\0')",
        ):
            self.assertIn(tok, reg, f"missing {tok} in registry.rs")

    def test_03_security_status_bounds_and_timestamp_clamp(self) -> None:
        sec = SEC_RS.read_text(encoding="utf-8")
        for tok in (
            "CALL_TIMEOUT_MS",
            "MAX_ENTRIES",
            "MAX_NAMES",
            "MAX_DISPLAY_UNIX_SECS",
            "formats.iter().take(MAX_NAMES)",
            "unix_secs.min(MAX_DISPLAY_UNIX_SECS)",
        ):
            self.assertIn(tok, sec, f"missing {tok} in security_status.rs")

    def test_04_toplevels_handle_cap_and_overflow_destroy(self) -> None:
        top = TOP_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_TOPLEVEL_HANDLES",
            "state.ids.len() >= MAX_TOPLEVEL_HANDLES",
            "toplevel.destroy()",
        ):
            self.assertIn(tok, top, f"missing {tok} in toplevels.rs")

    def test_05_zero_unsafe_embedded_tests_spdx_and_zero_network(self) -> None:
        for path in (HW_RS, REG_RS, SEC_RS, TOP_RS, Path(__file__)):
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
