#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test for the one-click WCOS System Check desktop launcher
and plain-English Pass/Warn/Fail UI module (shell/native/src/system_check.rs).

Verifies:
1. Valid freedesktop launcher shell/session/applications/org.wcos.SystemCheck.desktop
   wired for Live Desktop and Start menu, with strict MPL-2.0 SPDX and shell-free Exec.
2. Fail-closed path guards (symlink_metadata, Component::ParentDir, /dev|/proc|/sys),
   zero `sh -c`, zero `unsafe` Rust, and strict PII-scrubbed JSON parsing.
3. Plain-English Pass/Warn/Fail summary UI, explicit USB partition vs. Desktop report
   location banners, keyboard-only navigation, `text::clean`, HiDPI `100..=300`, and
   `Theme::Aurora` fallback.
4. Start menu wiring (`system_check_app()` fallback in `start.rs`) and `lib.rs` export.
5. Embedded Rust unit tests, strict MPL-2.0 SPDX headers, and zero-network invariants.
"""

from __future__ import annotations

import ast
import configparser
from pathlib import Path
import re
import unittest

REPO = Path(__file__).resolve().parents[3]
DESKTOP_FILE = REPO / "shell" / "session" / "applications" / "org.wcos.SystemCheck.desktop"
SYSTEM_CHECK_RS = REPO / "shell" / "native" / "src" / "system_check.rs"
LIB_RS = REPO / "shell" / "native" / "src" / "lib.rs"
START_RS = REPO / "shell" / "native" / "src" / "start.rs"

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


class SystemCheckUiAndLauncherContractTest(unittest.TestCase):
    def test_01_desktop_launcher_is_valid_shell_free_and_wired_for_live_desktop(self) -> None:
        self.assertTrue(DESKTOP_FILE.is_file(), f"missing {DESKTOP_FILE}")
        raw = DESKTOP_FILE.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", raw.splitlines()[0])

        cp = configparser.ConfigParser(interpolation=None)
        cp.read_string(raw)
        self.assertIn("Desktop Entry", cp)
        de = cp["Desktop Entry"]
        self.assertEqual(de.get("Type"), "Application")
        self.assertEqual(de.get("Name"), "WCOS System Check")
        self.assertEqual(de.get("Exec"), "/usr/libexec/wcos/wcos-shell --show-system-check")
        self.assertEqual(de.get("Terminal"), "false")
        self.assertEqual(de.get("X-WCOS-Live-Desktop"), "true")
        self.assertIn("System", de.get("Categories", ""))
        for forbidden in ("sh -c", "bash -c", "|", ";", "&&", "http://", "https://"):
            self.assertNotIn(forbidden, de.get("Exec", ""))

    def test_02_system_check_module_fail_closed_guards_and_zero_unsafe(self) -> None:
        src = SYSTEM_CHECK_RS.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src.splitlines()[0])
        self.assertNotIn("unsafe {", src)
        self.assertNotIn("unsafe fn", src)
        self.assertNotIn("sh -c", src)
        for tok in (
            "pub fn system_check_run_argv(",
            "pub fn parse_system_check_report_json(",
            "pub fn load_report_from_path(",
            "Component::ParentDir",
            "symlink_metadata",
            '"/dev/"',
            '"/proc/"',
            '"/sys/"',
            "MAX_REPORT_JSON_BYTES",
            "MAX_CHECK_ITEMS",
            "pii_scrubbed",
            "telemetry_enabled",
        ):
            self.assertIn(tok, src, f"missing fail-closed guard {tok}")

    def test_03_plain_english_pass_warn_fail_usb_vs_desktop_keyboard_and_hidpi(self) -> None:
        src = SYSTEM_CHECK_RS.read_text(encoding="utf-8")
        for tok in (
            "pub enum CheckVerdict",
            "pub enum SystemCheckConsentStage",
            "AwaitingConfirmation",
            "pub fn privacy_confirmation_prompt(",
            "pub fn authorized_system_check_argv(",
            "Run System Check",
            "100% offline",
            "USB partition or Desktop",
            "IPs, MAC addresses, serial numbers, hostnames, and usernames",
            '"PASS"',
            '"WARN"',
            '"FAIL"',
            "pub enum ReportDestination",
            "UsbPartition",
            "Desktop",
            "TempFallback",
            "Saved to USB partition (survives reboot)",
            "Saved to Desktop",
            "/run/wcos/usb-reports",
            "/mnt/wcos-persist",
            "pub enum SystemCheckNavKey",
            "pub struct SystemCheckUiState",
            "pub fn handle_key(",
            "pub fn status_banner(",
            "pub fn report_location_banner(",
            "text::clean",
            "SystemCheckLayoutMetrics",
            "clamp(100, 300)",
            "theme.unwrap_or_default()",
            "Theme::Aurora",
        ):
            self.assertIn(tok, src, f"missing UI/a11y token {tok}")

    def test_04_lib_export_start_menu_wiring_and_embedded_rust_tests(self) -> None:
        lib_src = LIB_RS.read_text(encoding="utf-8")
        self.assertIn("pub mod system_check;", lib_src)
        self.assertIn("#![forbid(unsafe_code)]", lib_src)

        start_src = START_RS.read_text(encoding="utf-8")
        self.assertIn("fn system_check_app()", start_src)
        self.assertIn('"org.wcos.SystemCheck.desktop"', start_src)
        self.assertIn('"WCOS System Check"', start_src)

        src = SYSTEM_CHECK_RS.read_text(encoding="utf-8")
        self.assertIn("#[cfg(test)]", src)
        self.assertGreaterEqual(src.count("#[test]"), 6)

    def test_05_spdx_and_zero_network_invariants(self) -> None:
        for path in (DESKTOP_FILE, SYSTEM_CHECK_RS, Path(__file__)):
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(text.splitlines()[:5]))
            if path.suffix in (".rs", ".desktop"):
                for pat in FORBIDDEN_NET_PATTERNS:
                    self.assertIsNone(re.search(pat, text), f"forbidden net pattern {pat} in {path}")

        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_PY_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_PY_IMPORTS)


if __name__ == "__main__":
    unittest.main()
