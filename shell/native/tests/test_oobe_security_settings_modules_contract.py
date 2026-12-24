#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for shell/native OOBE, install handoff, security, settings, and personalize modules.

Complements ``test_desktop_security_status_and_themes_doc_parity.py`` by verifying:
  - ``oobe.rs`` & ``install_handoff.rs`` privacy-first / local-account / bounded-clicks /
    atomic-save invariants and embedded unit-test counts
  - ``security_status.rs`` & ``security_panel.rs`` DN-0001 ``a{sv}`` schema keys,
    ``DBusCallFlags::NO_AUTO_START`` non-polling/non-restarting rule, fixed ``App name:``
    sanitized label, and read-only scope (zero scan/quarantine/firewall mutations)
  - ``settings.rs`` & ``personalize.rs`` bounded-file caps, atomic writes, history-clear,
    and A/B boot-entries / recovery-guidance contracts
  - Cross-module memory safety (zero ``unsafe``), zero network APIs/URLs, and quiet-shell
    anti-ad wording across all 6 Rust modules
  - ``MPL-2.0`` SPDX headers and AST zero-network guarantees

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"
DN0001_DOC = REPO_ROOT / "docs" / "design-notes" / "DN-0001-desktop-security-status.md"

MODULES = (
    "oobe.rs",
    "install_handoff.rs",
    "security_panel.rs",
    "security_status.rs",
    "settings.rs",
    "personalize.rs",
)

FORBIDDEN_PY_NET_IMPORTS = frozenset(
    {
        "urllib",
        "urllib3",
        "requests",
        "http",
        "httpx",
        "aiohttp",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "xmlrpc",
        "websocket",
    }
)


def _prod_code(path: Path) -> str:
    return path.read_text(encoding="utf-8").split("#[cfg(test)]", 1)[0]


def _test_count(path: Path) -> int:
    return len(re.findall(r"#\[test\]", path.read_text(encoding="utf-8")))


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".", 1)[0])
    return roots


class TestOobeSecuritySettingsModulesContract(unittest.TestCase):
    def test_oobe_and_install_handoff_privacy_and_bounds_contract(self) -> None:
        """oobe.rs and install_handoff.rs enforce bounded screens/clicks, local accounts, and atomic saves."""
        oobe_path = SRC_DIR / "oobe.rs"
        oobe = _prod_code(oobe_path)
        for needle in (
            'pub const TITLE: &str = "Welcome to WCOS";',
            "pub const MAX_PRIVACY_BYTES: usize = 16 * 1024;",
            "pub const MAX_OOBE_SCREENS: usize = 5;",
            "pub const MAX_OOBE_CLICKS: u32 = 6;",
            "pub const MAX_DEFAULT_PATH_CLICKS: u32 = 4;",
            "pub const MAX_FIRSTBOOT_FLAG_BYTES: usize = 32 * 1024;",
            'pub const SYSTEM_FIRSTBOOT_FLAG_PATH: &str = "/etc/wcos/firstboot_oobe.json";',
            'pub const FIRSTBOOT_ENV_VAR: &str = "WCOS_FIRSTBOOT_OOBE_PATH";',
            "pub enum SearchSelection",
            "pub struct PrivacyChoices",
            "pub fn validate_local_username",
            "pub fn save_privacy_atomic",
        ):
            self.assertIn(needle, oobe, f"oobe.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(oobe_path), 10)

        handoff_path = SRC_DIR / "install_handoff.rs"
        handoff = _prod_code(handoff_path)
        for needle in (
            'pub const INSTALL_ANSWER_ENV_VAR: &str = "WCOS_INSTALL_ANSWER_PATH";',
            "pub const INSTALL_TOTAL_SCREENS: u8 = 4;",
            "pub const INSTALL_DEFAULT_CLICKS: u8 = 4;",
            "pub const ANSWER_SEARCH_CHOICES:",
            "pub struct InstallAnswer",
            "pub fn save_answer_atomic",
        ):
            self.assertIn(needle, handoff, f"install_handoff.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(handoff_path), 4)

    def test_security_status_and_panel_dn0001_schema_and_readonly_invariants(self) -> None:
        """security_status.rs & security_panel.rs enforce DN-0001 a{sv} keys, NO_AUTO_START, and read-only scope."""
        dn = DN0001_DOC.read_text(encoding="utf-8")
        status_path = SRC_DIR / "security_status.rs"
        status = _prod_code(status_path)

        # All 9 DN-0001 GetStatus() a{sv} keys must appear in both DN-0001 and security_status.rs
        for key in (
            "engine",
            "defs_version",
            "defs_source",
            "defs_created",
            "defs_expires",
            "detection_record",
            "detections",
            "detections_total",
            "detections_dropped",
        ):
            self.assertIn(f"`{key}`", dn, f"DN-0001 missing key {key!r}")
            self.assertIn(f'"{key}"', status, f"security_status.rs missing key {key!r}")

        # Non-polling / NO_AUTO_START on follow-up calls & fixed "App name:" sanitized label
        self.assertIn("DBusCallFlags::NO_AUTO_START", status)
        self.assertIn('format!("App name: \\"{}\\"", clean(app_id, 128))', status)

        # Read-only: never invokes broker scan/quarantine/delete mutation methods
        for forbidden_method in ("ScanFile", "ScanArchive", "Quarantine", "DeleteFile"):
            self.assertNotIn(forbidden_method, status, f"security_status.rs must stay read-only ({forbidden_method})")

        self.assertGreaterEqual(_test_count(status_path), 17)

        panel_path = SRC_DIR / "security_panel.rs"
        panel = _prod_code(panel_path)
        self.assertIn('pub const TITLE: &str = "Security Status";', panel)
        self.assertIn("pub struct SecurityPanel", panel)
        for forbidden_method in ("ScanFile", "Quarantine", "nftables"):
            self.assertNotIn(forbidden_method, panel)
        self.assertGreaterEqual(_test_count(panel_path), 2)

    def test_settings_and_personalize_bounded_atomic_contracts(self) -> None:
        """settings.rs and personalize.rs enforce bounded reads, atomic saves, and recovery guidance."""
        settings_path = SRC_DIR / "settings.rs"
        settings = _prod_code(settings_path)
        for needle in (
            "pub const MAX_SETTINGS_BYTES: usize = 64 * 1024;",
            "pub enum SettingsLoadStatus",
            "pub fn parse_checked",
            "pub fn save_atomic",
            "pub fn clear_recent_history",
        ):
            self.assertIn(needle, settings, f"settings.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(settings_path), 11)

        pers_path = SRC_DIR / "personalize.rs"
        pers = _prod_code(pers_path)
        for needle in (
            'pub const TITLE: &str = "Personalization";',
            'pub const BOOT_ENTRIES_ENV_VAR: &str = "WCOS_BOOT_ENTRIES_PATH";',
            'pub const SYSTEM_BOOT_ENTRIES_PATH: &str = "/etc/wcos/boot_entries.json";',
            "pub const MAX_BOOT_ENTRIES_BYTES: usize = 32 * 1024;",
            "pub struct AboutInfo",
            "pub fn recovery_guidance_text",
        ):
            self.assertIn(needle, pers, f"personalize.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(pers_path), 7)

    def test_six_modules_zero_unsafe_zero_network_and_quiet_shell(self) -> None:
        """All 6 Rust modules have zero unsafe code, zero network APIs/URLs, and zero ad wording."""
        for name in MODULES:
            path = SRC_DIR / name
            full = path.read_text(encoding="utf-8")
            lower = full.lower()
            for forbidden in (
                "unsafe {",
                "unsafe fn",
                "std::net",
                "tcpstream",
                "udpsocket",
                "reqwest",
                "http://",
                "https://",
                "ws://",
                "wss://",
                "sponsored",
                "suggested",
            ):
                self.assertNotIn(forbidden, lower, f"{name} contains forbidden token {forbidden!r}")

    def test_spdx_headers_and_ast_zero_network_invariants(self) -> None:
        """All 6 Rust modules and this test carry MPL-2.0 SPDX headers and zero network imports."""
        for path in [*(SRC_DIR / n for n in MODULES), Path(__file__)]:
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                head,
                f"Missing MPL-2.0 SPDX header in {path.relative_to(REPO_ROOT)}",
            )

        bad_imports = _imported_roots(Path(__file__)) & FORBIDDEN_PY_NET_IMPORTS
        self.assertEqual(bad_imports, set(), f"Forbidden network imports: {bad_imports}")


if __name__ == "__main__":
    unittest.main()
