#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test for LAN drop, optional phone link & backup/snapshot UI consent parity.

Verifies default-OFF / explicit opt-in consent, local-only (zero cloud relay) bounds,
pairing/transfer/restore fail-closed rejection, keyboard-only navigation & plain-text
accessible labels, HiDPI + Theme::Aurora fallback, embedded Rust unit tests, zero
``unsafe`` Rust, strict ``MPL-2.0`` SPDX, and zero-network-on-boot invariants across:
  - ``shell/native/src/phone_link_ui.rs`` (P7-41 Optional LAN-only Phone Link UI)
  - ``shell/native/src/setup_migration.rs`` (P7-38 Offline Setup Export & Restore UI)
  - ``shell/native/src/start.rs`` & ``shell/native/src/palette.rs`` (rollback/backup routes)
  - ``security/scanner-proto/nearby_drop.py`` (P7-32 LAN Nearby Drop cross-layer parity)

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"

PHONE_LINK_UI_RS = SRC_DIR / "phone_link_ui.rs"
SETUP_MIGRATION_RS = SRC_DIR / "setup_migration.rs"
START_RS = SRC_DIR / "start.rs"
PALETTE_RS = SRC_DIR / "palette.rs"
NEARBY_DROP_PY = REPO_ROOT / "security" / "scanner-proto" / "nearby_drop.py"

SHELL_RUST_MODULES = (PHONE_LINK_UI_RS, SETUP_MIGRATION_RS)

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


class TestLanDropPhoneLinkAndBackupConsentParityContract(unittest.TestCase):
    def test_default_off_opt_in_consent_and_local_only_bounds(self) -> None:
        """Phone link, setup export/restore, and nearby drop default OFF/local-only with zero cloud relay."""
        phone = _prod_code(PHONE_LINK_UI_RS)
        setup = _prod_code(SETUP_MIGRATION_RS)
        nearby = NEARBY_DROP_PY.read_text(encoding="utf-8")

        for token in (
            'pub const PHONE_LINK_SCHEMA: &str = "wcos-phone-link-v1";',
            'pub const REQUIRED_TLS_MIN_VERSION: &str = "TLSv1.3";',
            "enabled: false,",
            'if obj_get(&val, "telemetry_enabled").and_then(val_bool) != Some(false)',
            'if obj_get(&val, "cloud_relay_enabled").and_then(val_bool) != Some(false)',
            'if obj_get(&val, "tls_min_version").and_then(val_str) != Some(REQUIRED_TLS_MIN_VERSION)',
            ".unwrap_or(false)",
        ):
            self.assertIn(token, phone, f"phone_link_ui.rs missing default-off/local-only token {token!r}")

        for token in (
            'pub const SETUP_MANIFEST_SCHEMA: &str = "wcos-compat-setup-manifest-v1";',
            "step: SetupMigrationStep::Idle,",
            'if obj_get(&val, "offline_only").and_then(val_bool) != Some(true)',
            'if obj_get(&val, "telemetry_enabled").and_then(val_bool) != Some(false)',
            'if obj_get(&val, "contains_binaries").and_then(val_bool) != Some(false)',
        ):
            self.assertIn(token, setup, f"setup_migration.rs missing offline/consent token {token!r}")

        for token in (
            'SCHEMA_ID = "wcos-nearby-drop-v1"',
            '"enabled": False,',
            '"telemetry_enabled": False,',
            '"tls_min_version": "TLSv1.3",',
            "DEFAULT_TIMEOUT_SECS = 600",
            "DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024 * 1024",
            "user_accepted: bool",
            'raise PermissionError("receive window expired before acceptance")',
        ):
            self.assertIn(token, nearby, f"nearby_drop.py missing default-off/consent token {token!r}")

    def test_lan_only_bind_and_fail_closed_pairing_transfer_and_restore_rejection(self) -> None:
        """Non-LAN binds, symlinks, system paths, traversal, and binary payloads fail closed."""
        phone = _prod_code(PHONE_LINK_UI_RS)
        setup = _prod_code(SETUP_MIGRATION_RS)
        nearby = NEARBY_DROP_PY.read_text(encoding="utf-8")

        for token in (
            "pub fn is_lan_only_bind_address(addr: &str) -> bool",
            "let [o0, o1, _, _] = o;",
            "o == [0, 0, 0, 0] || o == [255, 255, 255, 255] || o0 == 127 || (224..=239).contains(&o0) { return false;",
            'if s == "::" || s == "::1" || s.starts_with(\':\')',
            "let is_ula = (seg0 & 0xfe00) == 0xfc00;",
            "let is_link_local = (seg0 & 0xffc0) == 0xfe80;",
            "std::fs::symlink_metadata(state_path)",
            '"refusing symlinked phone link state file"',
            '"refusing non-LAN bind address:',
            "fn validate_device_id(device_id: &str) -> Result<String, String>",
        ):
            self.assertIn(token, " ".join(phone.split()), f"phone_link_ui.rs missing fail-closed guard {token!r}")

        for token in (
            'for sys_prefix in ["/dev/", "/proc/", "/sys/"]',
            "std::fs::symlink_metadata(path)",
            '"refusing symlink path:',
            '"binary"',
            '"exe_bytes"',
            '"payload_b64"',
            '"prefix_archive"',
            '"raw_pe"',
            "fn is_hex_sha256(s: &str) -> bool",
            "fn validate_source_filename(name: &str) -> Result<String, String>",
            '"--dry-run"',
            '"--overwrite"',
        ):
            self.assertIn(token, setup, f"setup_migration.rs missing fail-closed guard {token!r}")

        for token in (
            "path traversal rejected in filename:",
            "_assert_safe_path(staging_root, label=\"staging_root\")",
            "_assert_safe_path(dest_dir, label=\"dest_dir\")",
            "refusing symlinked destination file:",
        ):
            self.assertIn(token, nearby, f"nearby_drop.py missing fail-closed guard {token!r}")

    def test_keyboard_only_navigation_plain_text_accessible_labels_and_hidpi_aurora_fallback(self) -> None:
        """Consent views support Escape/keyboard nav, plain-text status banners, and HiDPI/Aurora fallback."""
        phone = _prod_code(PHONE_LINK_UI_RS)
        setup = _prod_code(SETUP_MIGRATION_RS)
        start = START_RS.read_text(encoding="utf-8")
        palette = PALETTE_RS.read_text(encoding="utf-8")

        for token in (
            "pub enum PhoneLinkNavKey",
            "Escape,",
            "NextCapability,",
            "PrevCapability,",
            "pub struct PhoneLinkFocusState",
            "pub fn status_banner(",
            "Phone Link is off.",
            "Phone Link error:",
            "No phones paired yet.",
            "text::clean(",
            "scale_percent.clamp(100, 300)",
        ):
            self.assertIn(token, phone, f"phone_link_ui.rs missing keyboard/a11y/HiDPI token {token!r}")

        for token in (
            "pub enum SetupMigrationKey",
            "Escape,",
            "Back,",
            "pub struct SetupMigrationUiState",
            "if self.last_error.is_some()",
            "pub fn status_message(&self) -> String",
            "Setup manifest rejected:",
            "Choose Export Setup or Load Manifest to begin (offline, no binaries).",
            "Dry-run ready for",
            "Ready to restore",
            "text::clean(",
            "scale_percent.clamp(100, 300)",
        ):
            self.assertIn(token, setup, f"setup_migration.rs missing keyboard/a11y/HiDPI token {token!r}")

        self.assertIn("Theme::Aurora", PHONE_LINK_UI_RS.read_text(encoding="utf-8"))
        self.assertIn("Theme::Aurora", SETUP_MIGRATION_RS.read_text(encoding="utf-8"))
        self.assertIn("/settings-section/about-live", start)
        self.assertIn("Settings — Updates & Rollback", palette)

    def test_embedded_unit_tests_cover_phone_link_and_setup_migration(self) -> None:
        """Both pure-Rust consent/migration modules ship live unit tests."""
        self.assertGreaterEqual(_test_count(PHONE_LINK_UI_RS), 3)
        self.assertGreaterEqual(_test_count(SETUP_MIGRATION_RS), 3)

    def test_spdx_safe_rust_and_zero_network_on_boot_invariants(self) -> None:
        """All covered files enforce MPL-2.0 SPDX, safe Rust, and zero-network-on-boot."""
        this_file = Path(__file__).resolve()
        for py_path in (this_file, NEARBY_DROP_PY):
            head = "\n".join(py_path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"{py_path.name} missing MPL-2.0 SPDX")
            self.assertEqual(
                _imported_roots(py_path) & FORBIDDEN_PY_NET_IMPORTS,
                set(),
                f"{py_path.name} must not import network modules",
            )

        for rs_path in SHELL_RUST_MODULES:
            full = rs_path.read_text(encoding="utf-8")
            rs_head = "\n".join(full.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", rs_head, f"{rs_path.name} missing MPL-2.0 SPDX")
            self.assertIsNone(
                re.search(r"\bunsafe\s*(?:\{|fn\b|impl\b|trait\b|extern\b)", full),
                f"{rs_path.name} must not contain unsafe Rust",
            )
            lower = full.lower()
            for forbidden in ("std::net", "tcpstream", "udpsocket", "reqwest", "http://", "https://", "ws://", "wss://"):
                self.assertNotIn(forbidden, lower, f"{rs_path.name} contains forbidden network token {forbidden!r}")


if __name__ == "__main__":
    unittest.main()
