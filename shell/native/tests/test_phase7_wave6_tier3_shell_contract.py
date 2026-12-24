#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract tests for Phase 7 Tier 3 Wave 6 (P7-33, P7-34, P7-36, P7-38, P7-41).

Host-only, zero-network verification covering:
- P7-33 Text snippets & searchable shortcuts cheatsheet (`snippets_cheatsheet.rs`, `W-slash`)
- P7-34 In-folder search & file tags (`folder_search_tags.rs`)
- P7-36 Controller full-screen launcher UI (`controller_launcher.rs`, `W-S-g`, `wcos-controller-launch-v1`)
- P7-38 Setup export/restore UI (`setup_migration.rs`, `wcos-compat-setup-manifest-v1`)
- P7-41 Optional LAN-only Phone Link UI (`phone_link_ui.rs`, `wcos-phone-link-v1`)
- Strict MPL-2.0 SPDX, zero unsafe, zero network invariants, and producer/consumer schema parity.
"""

from __future__ import annotations

import ast
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"
RC_XML = REPO_ROOT / "shell" / "session" / "labwc" / "rc.xml"
COMPAT_CONTROLLER = REPO_ROOT / "compat" / "apps" / "controller_launch.py"
COMPAT_MANIFEST = REPO_ROOT / "compat" / "apps" / "setup_manifest.py"
SECURITY_PHONE_LINK = REPO_ROOT / "security" / "scanner-proto" / "phone_link.py"


class TestPhase7Wave6Tier3ShellContract(unittest.TestCase):
    def test_p7_33_snippets_and_cheatsheet_contract(self) -> None:
        src = (SRC_DIR / "snippets_cheatsheet.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        for token in (
            "pub struct TextSnippet",
            "pub struct SnippetStore",
            "pub fn expand_trigger",
            "pub struct ShortcutEntry",
            "pub fn default_shortcuts_cheatsheet",
            "pub fn search_shortcuts",
        ):
            self.assertIn(token, src, f"snippets_cheatsheet.rs missing {token}")

        rc_xml = RC_XML.read_text(encoding="utf-8")
        self.assertIn('key="W-slash"', rc_xml)
        self.assertIn("env -u DISPLAY /usr/libexec/wcos/wcos-shell --shortcuts-cheatsheet", rc_xml)

    def test_p7_34_in_folder_search_and_file_tags_contract(self) -> None:
        src = (SRC_DIR / "folder_search_tags.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        for token in (
            "pub enum FileTagColor",
            "pub struct FileTag",
            "pub struct TagStore",
            "pub struct FolderSearchQuery",
            "pub struct FolderSearchHit",
            "pub fn search_folder",
            "symlink_metadata",
        ):
            self.assertIn(token, src, f"folder_search_tags.rs missing {token}")

    def test_p7_36_and_p7_38_compat_backend_parity(self) -> None:
        ctrl_src = (SRC_DIR / "controller_launcher.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", ctrl_src)
        for token in (
            "wcos-controller-launch-v1",
            "/usr/bin/wcos-open",
            "scanner_enforced",
            "pub struct FullScreenLauncherState",
            "pub fn parse_controller_catalog_json",
            "pub fn controller_catalog_argv",
            "device_name",
            "driver_hint",
        ):
            self.assertIn(token, ctrl_src, f"controller_launcher.rs missing {token}")

        mig_src = (SRC_DIR / "setup_migration.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", mig_src)
        for token in (
            "wcos-compat-setup-manifest-v1",
            "contains_binaries",
            "pub fn parse_setup_manifest_json",
            "pub fn manifest_export_argv",
            "pub fn manifest_restore_argv",
        ):
            self.assertIn(token, mig_src, f"setup_migration.rs missing {token}")

        self.assertTrue(COMPAT_CONTROLLER.is_file())
        self.assertTrue(COMPAT_MANIFEST.is_file())
        self.assertIn("wcos-controller-launch-v1", COMPAT_CONTROLLER.read_text(encoding="utf-8"))
        self.assertIn("wcos-compat-setup-manifest-v1", COMPAT_MANIFEST.read_text(encoding="utf-8"))

        rc_xml = RC_XML.read_text(encoding="utf-8")
        self.assertIn('key="W-S-g"', rc_xml)
        self.assertIn("env -u DISPLAY /usr/libexec/wcos/wcos-shell --big-screen", rc_xml)

    def test_p7_41_phone_link_ui_security_parity(self) -> None:
        src = (SRC_DIR / "phone_link_ui.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        for token in (
            "wcos-phone-link-v1",
            "TLSv1.3",
            "cloud_relay_enabled",
            "telemetry_enabled",
            "pub enum PhoneLinkCapability",
            "pub struct PhoneLinkUiState",
            "pub fn is_lan_only_bind_address",
            "pub fn parse_phone_link_state_json",
            "pub fn phone_link_enable_argv",
            "pub fn phone_link_set_cap_argv",
            "pub fn phone_link_unpair_argv",
        ):
            self.assertIn(token, src, f"phone_link_ui.rs missing {token}")

        self.assertTrue(SECURITY_PHONE_LINK.is_file())
        sec_src = SECURITY_PHONE_LINK.read_text(encoding="utf-8")
        self.assertIn('SCHEMA_ID = "wcos-phone-link-v1"', sec_src)

        lib_rs = (SRC_DIR / "lib.rs").read_text(encoding="utf-8")
        main_rs = (SRC_DIR / "main.rs").read_text(encoding="utf-8")
        for mod in (
            "controller_launcher",
            "folder_search_tags",
            "phone_link_ui",
            "setup_migration",
            "snippets_cheatsheet",
        ):
            self.assertIn(f"pub mod {mod};", lib_rs)
            self.assertIn(f"mod {mod};", main_rs)

    def test_no_unsafe_no_network_and_spdx_on_wave6_files(self) -> None:
        for name in (
            "snippets_cheatsheet.rs",
            "folder_search_tags.rs",
            "controller_launcher.rs",
            "setup_migration.rs",
            "phone_link_ui.rs",
        ):
            src = (SRC_DIR / name).read_text(encoding="utf-8")
            self.assertNotIn("unsafe ", src, f"{name} must not use unsafe")
            for forbidden in ("std::net", "TcpStream", "UdpSocket", "reqwest", "http://", "https://"):
                self.assertNotIn(forbidden, src, f"{name} must stay offline ({forbidden})")

        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        forbidden_imports = {"socket", "urllib", "http", "requests", "ftplib"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden_imports)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden_imports)


if __name__ == "__main__":
    unittest.main()
