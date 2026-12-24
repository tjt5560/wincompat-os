#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract tests for Phase 7 Tier 2 Window Management Wave 4 (P7-12..P7-15).

Host-only, zero-network verification covering:
- P7-12 Window overview (`window_overview.rs`, `W-Tab` -> `--window-overview`, reduce-motion)
- P7-13 Custom snap zones (`custom_zones.rs`, `W-S-z` -> `--zone-editor`, modifier drag & reopen)
- P7-14 One-click auto-tiling with window stacks (`auto_tiling.rs`, `W-y` -> `--toggle-auto-tile`, Floating default)
- P7-15 Virtual desktops & snap groups (`virtual_desktops.rs`, `W-C-Left`/`W-C-Right`/`W-C-d`)
- Strict MPL-2.0 SPDX, zero unsafe, zero network invariants.
"""

from __future__ import annotations

import ast
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"
RC_XML = REPO_ROOT / "shell" / "session" / "labwc" / "rc.xml"


class TestPhase7Wave4WindowManagementContract(unittest.TestCase):
    def test_p7_12_window_overview_contracts_and_keybind(self) -> None:
        src = (SRC_DIR / "window_overview.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        for token in (
            "pub enum OverviewTrigger",
            "pub enum ThumbnailSource",
            "pub struct DesktopOverviewGroup",
            "pub struct OverviewLayout",
            "pub struct OverviewState",
            "pub fn overview_animation_ms",
            "pub fn layout_thumbnail_grid",
            "pub fn build_overview_layout",
            "pub fn compositor_thumbnail_argv",
        ):
            self.assertIn(token, src, f"window_overview.rs missing {token}")

        rc_xml = RC_XML.read_text(encoding="utf-8")
        self.assertIn('key="W-Tab"', rc_xml)
        self.assertIn("env -u DISPLAY /usr/libexec/wcos/wcos-shell --window-overview", rc_xml)

    def test_p7_13_custom_snap_zones_editor_modifier_and_reopen_contracts(self) -> None:
        src = (SRC_DIR / "custom_zones.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        for token in (
            "pub enum ZoneModifier",
            "pub struct ZoneCell",
            "pub struct CustomZoneTemplate",
            "pub fn ultrawide_three_column",
            "pub fn split_zone",
            "pub fn merge_zones",
            "pub struct ZoneEditorState",
            "pub struct CustomZoneManager",
            "pub fn drop_window",
            "pub fn reopen_rect_for_app",
        ):
            self.assertIn(token, src, f"custom_zones.rs missing {token}")

        rc_xml = RC_XML.read_text(encoding="utf-8")
        self.assertIn('key="W-S-z"', rc_xml)
        self.assertIn("env -u DISPLAY /usr/libexec/wcos/wcos-shell --zone-editor", rc_xml)

    def test_p7_14_auto_tiling_floating_default_and_window_stacks(self) -> None:
        src = (SRC_DIR / "auto_tiling.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        for token in (
            "pub enum DesktopLayoutMode",
            "#[default]\n    Floating",
            "pub struct WindowStack",
            "pub struct TilePlacement",
            "pub struct DesktopTilingState",
            "pub fn toggle_mode",
            "pub fn stack_window_onto",
            "pub fn unstack_window",
            "pub struct AutoTilingManager",
        ):
            self.assertIn(token, src, f"auto_tiling.rs missing {token}")

        rc_xml = RC_XML.read_text(encoding="utf-8")
        self.assertIn('key="W-y"', rc_xml)
        self.assertIn("env -u DISPLAY /usr/libexec/wcos/wcos-shell --toggle-auto-tile", rc_xml)

    def test_p7_15_virtual_desktops_and_snap_groups_contracts(self) -> None:
        src = (SRC_DIR / "virtual_desktops.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        for token in (
            "pub struct VirtualDesktop",
            "pub struct SnapGroupMember",
            "pub struct SnapGroup",
            "pub struct TaskbarHoverPreview",
            "pub struct VirtualDesktopManager",
            "pub fn move_window_to_desktop",
            "pub fn desktop_menu_targets",
            "pub fn record_snap_group",
            "pub fn hover_preview_for_window",
            "pub fn restore_snap_group",
        ):
            self.assertIn(token, src, f"virtual_desktops.rs missing {token}")

        rc_xml = RC_XML.read_text(encoding="utf-8")
        self.assertIn('key="W-C-Left"', rc_xml)
        self.assertIn('key="W-C-Right"', rc_xml)
        self.assertIn('key="W-C-d"', rc_xml)
        self.assertIn("env -u DISPLAY /usr/libexec/wcos/wcos-shell --new-desktop", rc_xml)

        lib_rs = (SRC_DIR / "lib.rs").read_text(encoding="utf-8")
        main_rs = (SRC_DIR / "main.rs").read_text(encoding="utf-8")
        for mod in ("auto_tiling", "custom_zones", "virtual_desktops", "window_overview"):
            self.assertIn(f"pub mod {mod};", lib_rs)
            self.assertIn(f"mod {mod};", main_rs)
        for flag in ("--window-overview", "--zone-editor", "--toggle-auto-tile", "--new-desktop"):
            self.assertIn(flag, main_rs)

    def test_no_unsafe_no_network_and_spdx_on_wave4_files(self) -> None:
        for name in (
            "window_overview.rs",
            "custom_zones.rs",
            "auto_tiling.rs",
            "virtual_desktops.rs",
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
