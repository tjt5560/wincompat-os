#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary & parity contract test for Shell launch and
discovery entrypoints:
- shell/native/src/launch.rs
- shell/native/src/install_handoff.rs
- shell/native/src/controller_launcher.rs
- shell/native/src/search_provider.rs

Verifies:
1. Fail-closed refusal of symlinks, symlinked ancestors, `..` (Component::ParentDir),
   and `/dev|/proc|/sys` paths across app launch, installer handoff, and controller launch.
2. Strict argv & URL safety (no `sh -c`, bounded catalog/item/URL sizes, NUL/control-byte
   rejection, malformed JSON/desktop-entry fail-closed handling) and zero `unsafe` Rust.
3. Keyboard/controller-only navigation, plain-text accessible labels (`text::clean`),
   HiDPI `100..=300` + `Theme::Aurora` fallback, and neutral default-off web search.
4. Embedded Rust unit tests across pure-Rust and binary modules (`#[cfg(test)]`).
5. Strict MPL-2.0 SPDX headers and zero-network-on-boot invariants.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"
LAUNCH_RS = SRC / "launch.rs"
INSTALL_HANDOFF_RS = SRC / "install_handoff.rs"
CONTROLLER_RS = SRC / "controller_launcher.rs"
SEARCH_RS = SRC / "search_provider.rs"

FORBIDDEN_NET_PATTERNS = (
    r"\bstd::net\b",
    r"\breqwest\b",
    r"\bhyper\b",
    r"\bureq\b",
    r"\bcurl\b",
    r"\bwget\b",
)
FORBIDDEN_PY_IMPORTS = {"socket", "urllib", "http", "requests", "httpx", "aiohttp"}


class LaunchInstallHandoffControllerAndSearchBoundaryContractTest(unittest.TestCase):
    def test_01_fail_closed_path_and_symlink_guards_across_launch_handoff_and_controller(self) -> None:
        for path in (LAUNCH_RS, INSTALL_HANDOFF_RS, CONTROLLER_RS):
            src = path.read_text(encoding="utf-8")
            self.assertIn("Component::ParentDir", src, f"missing ParentDir guard in {path.name}")
            self.assertIn("symlink_metadata", src, f"missing symlink_metadata guard in {path.name}")
            for sys_prefix in ('"/dev/"', '"/proc/"', '"/sys/"'):
                self.assertIn(sys_prefix, src, f"missing {sys_prefix} guard in {path.name}")

        launch_src = LAUNCH_RS.read_text(encoding="utf-8")
        self.assertIn("fn validate_launch_binary(", launch_src)
        self.assertIn("fn validate_windows_exe(", launch_src)
        self.assertIn('validate_launch_binary(exec, "fallback_exec")', launch_src)
        self.assertIn("validate_windows_exe(&exe)?", launch_src)

        ih_src = INSTALL_HANDOFF_RS.read_text(encoding="utf-8")
        self.assertIn("path.ancestors().skip(1)", ih_src)
        self.assertIn("0o600", ih_src)
        self.assertIn("0o700", ih_src)

    def test_02_argv_url_bounds_and_zero_unsafe_rust(self) -> None:
        for path in (LAUNCH_RS, INSTALL_HANDOFF_RS, CONTROLLER_RS, SEARCH_RS):
            src = path.read_text(encoding="utf-8")
            self.assertNotIn("unsafe {", src, f"unsafe block in {path.name}")
            self.assertNotIn("unsafe fn", src, f"unsafe fn in {path.name}")
            self.assertNotIn("sh -c", src, f"shell interpolation in {path.name}")

        cl_src = CONTROLLER_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_CATALOG_JSON_BYTES",
            "MAX_CATALOG_ITEMS",
            'REQUIRED_LAUNCH_VIA: &str = "/usr/bin/wcos-open"',
            "scanner_enforced",
            "offline_only",
            "telemetry_enabled",
        ):
            self.assertIn(tok, cl_src, f"missing controller launcher invariant {tok}")

        sp_src = SEARCH_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_WEB_URL_BYTES",
            "pub fn validate_web_url(",
            "SearchProvider::None",
            "MAX_QUERY_DISPLAY_CHARS",
        ):
            self.assertIn(tok, sp_src, f"missing search provider bound {tok}")

    def test_03_keyboard_controller_navigation_clean_text_hidpi_and_aurora_fallback(self) -> None:
        cl_src = CONTROLLER_RS.read_text(encoding="utf-8")
        for tok in (
            "ControllerNavInput",
            "FullScreenLauncherState",
            "handle_input",
            "text::clean",
            "Theme::Aurora",
            "clamp(100, 300)",
        ):
            self.assertIn(tok, cl_src, f"missing controller UX/a11y token {tok}")

        sp_src = SEARCH_RS.read_text(encoding="utf-8")
        self.assertIn("clean(", sp_src)
        self.assertIn("SearchProvider::default()", sp_src)

    def test_04_embedded_rust_unit_tests_present(self) -> None:
        for path in (INSTALL_HANDOFF_RS, CONTROLLER_RS, SEARCH_RS):
            src = path.read_text(encoding="utf-8")
            self.assertIn("#[cfg(test)]", src, f"missing #[cfg(test)] in {path.name}")
            self.assertGreaterEqual(src.count("#[test]"), 3, f"expected >=3 tests in {path.name}")

    def test_05_spdx_and_zero_network_invariants(self) -> None:
        for path in (LAUNCH_RS, INSTALL_HANDOFF_RS, CONTROLLER_RS, SEARCH_RS, Path(__file__)):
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
