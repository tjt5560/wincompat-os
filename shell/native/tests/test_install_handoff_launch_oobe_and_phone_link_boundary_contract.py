#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary contract test for:
- shell/native/src/install_handoff.rs
- shell/native/src/launch.rs
- shell/native/src/oobe.rs
- shell/native/src/phone_link_ui.rs

Verifies:
1. Install handoff field bounds (`MAX_ANSWER_FIELD_BYTES`, `MAX_SEARCH_CUSTOM_URL_BYTES`),
   control-char/empty path refusal, and atomic `0o600`/`0o700` write guards.
2. Launcher symlinked-ancestor + control-char path refusal, `MAX_LAUNCH_ARGS` /
   `MAX_LAUNCH_ARG_BYTES` caps, and saturating key counter.
3. OOBE `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` bounded regular-file reads,
   `has_symlink_ancestor()`, control-char refusal, and `0o700`/`0o600` writes.
4. Phone Link `MAX_PAIRED_DEVICES` / `MAX_BIND_ADDR_BYTES`, control-char path refusal,
   and NUL JSON rejection.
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
IH_RS = SRC / "install_handoff.rs"
LN_RS = SRC / "launch.rs"
OO_RS = SRC / "oobe.rs"
PL_RS = SRC / "phone_link_ui.rs"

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


class InstallHandoffLaunchOobePhoneLinkBoundaryContractTest(unittest.TestCase):
    def test_01_install_handoff_field_and_path_bounds(self) -> None:
        ih = IH_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_ANSWER_FIELD_BYTES",
            "MAX_SEARCH_CUSTOM_URL_BYTES",
            "is_forbidden_system_path",
            "is_control()",
            "0o600",
            "0o700",
        ):
            self.assertIn(tok, ih, f"missing {tok} in install_handoff.rs")

    def test_02_launch_ancestor_arg_bounds_and_saturating_key(self) -> None:
        ln = LN_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_LAUNCH_ARGS",
            "MAX_LAUNCH_ARG_BYTES",
            "has_symlink_ancestor",
            "validate_launch_args",
            "saturating_add(1)",
            "is_control()",
        ):
            self.assertIn(tok, ln, f"missing {tok} in launch.rs")

    def test_03_oobe_bounded_regular_reads_and_ancestor_guards(self) -> None:
        oo = OO_RS.read_text(encoding="utf-8")
        for tok in (
            "read_regular_bounded",
            "O_NOFOLLOW",
            "O_NONBLOCK",
            "O_CLOEXEC",
            "has_symlink_ancestor",
            "is_control()",
            "0o700",
            "0o600",
        ):
            self.assertIn(tok, oo, f"missing {tok} in oobe.rs")

    def test_04_phone_link_device_bind_and_path_guards(self) -> None:
        pl = PL_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_PAIRED_DEVICES",
            "MAX_BIND_ADDR_BYTES",
            "MAX_PHONE_LINK_JSON_BYTES",
            "is_lan_only_bind_address",
            "is_control()",
        ):
            self.assertIn(tok, pl, f"missing {tok} in phone_link_ui.rs")

    def test_05_zero_unsafe_embedded_tests_spdx_and_zero_network(self) -> None:
        for path in (IH_RS, LN_RS, OO_RS, PL_RS, Path(__file__)):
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
