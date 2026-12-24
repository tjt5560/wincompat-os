#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract tests for Phase 7 Tier 2 Wave 5 (P7-16..P7-19).

Host-only, zero-network verification covering:
- P7-16 Hot corners (all Off by default) & libinput three-finger swipe gestures (`hot_corners.rs`)
- P7-17 Screen color picker (`color_picker.rs`, `W-S-c` -> `--color-picker`, loupe, hex/RGB, history)
- P7-18 Files tabs, side-by-side split view, and archive browsing wired to Security's
  `archive_scan_hook.py` (`wcos-archive-hook-v1`) pre-extract scan gate (`files_tabs_archive.rs`)
- P7-19 Files batch rename with preview, conflict detection, and safe undo (`batch_rename.rs`)
- Strict MPL-2.0 SPDX, zero unsafe, zero network invariants.
"""

from __future__ import annotations

import ast
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"
RC_XML = REPO_ROOT / "shell" / "session" / "labwc" / "rc.xml"
SECURITY_HOOK = REPO_ROOT / "security" / "scanner-proto" / "archive_scan_hook.py"


class TestPhase7Wave5GesturesColorFilesAndRenameContract(unittest.TestCase):
    def test_p7_16_hot_corners_off_by_default_and_libinput_gestures(self) -> None:
        src = (SRC_DIR / "hot_corners.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        for token in (
            "pub enum Corner",
            "pub enum CornerAction",
            "#[default]\n    Off",
            "pub struct HotCornerConfig",
            "pub struct HotCornerTracker",
            "pub enum SwipeDirection",
            "pub enum GestureAction",
            "pub struct LibinputGestureConfig",
            "pub fn evaluate_swipe",
        ):
            self.assertIn(token, src, f"hot_corners.rs missing {token}")

    def test_p7_17_color_picker_loupe_formats_history_and_keybind(self) -> None:
        src = (SRC_DIR / "color_picker.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        for token in (
            "pub enum ColorFormat",
            "pub struct RgbColor",
            "pub struct LoupeSample",
            "pub struct ColorPickerState",
            "pub fn pick_current",
            "pub fn pixel_capture_argv",
            "MAX_COLOR_HISTORY",
        ):
            self.assertIn(token, src, f"color_picker.rs missing {token}")

        rc_xml = RC_XML.read_text(encoding="utf-8")
        self.assertIn('key="W-S-c"', rc_xml)
        self.assertIn("env -u DISPLAY /usr/libexec/wcos/wcos-shell --color-picker", rc_xml)

    def test_p7_18_files_tabs_split_and_security_archive_hook_parity(self) -> None:
        src = (SRC_DIR / "files_tabs_archive.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        for token in (
            "wcos-archive-hook-v1",
            "archive_scan_hook.py",
            "pub struct FilesTab",
            "pub struct PaneState",
            "pub struct SplitViewState",
            "pub fn toggle_split",
            "pub fn is_supported_archive",
            "pub fn validate_archive_member",
            "pub fn archive_inspect_argv",
            "pub fn parse_archive_hook_json",
            "pub enum ArchiveExtractGate",
            "pub fn evaluate_pre_extract_verdict",
        ):
            self.assertIn(token, src, f"files_tabs_archive.rs missing {token}")

        # Verify producer/consumer schema parity with Security's archive_scan_hook.py.
        self.assertTrue(SECURITY_HOOK.is_file(), "Security archive_scan_hook.py must exist")
        sec_src = SECURITY_HOOK.read_text(encoding="utf-8")
        self.assertIn('SCHEMA_ID = "wcos-archive-hook-v1"', sec_src)

    def test_p7_19_batch_rename_preview_apply_and_safe_undo(self) -> None:
        src = (SRC_DIR / "batch_rename.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        for token in (
            "pub struct NumberingSpec",
            "pub struct BatchRenameRule",
            "pub struct RenamePreviewRow",
            "pub struct BatchRenamePlan",
            "pub struct BatchRenameUndoRecord",
            "pub fn build_rename_preview",
            "pub fn apply_batch_rename",
            "pub fn undo_batch_rename",
        ):
            self.assertIn(token, src, f"batch_rename.rs missing {token}")

        lib_rs = (SRC_DIR / "lib.rs").read_text(encoding="utf-8")
        main_rs = (SRC_DIR / "main.rs").read_text(encoding="utf-8")
        for mod in ("batch_rename", "color_picker", "files_tabs_archive", "hot_corners"):
            self.assertIn(f"pub mod {mod};", lib_rs)
            self.assertIn(f"mod {mod};", main_rs)
        self.assertIn("--color-picker", main_rs)

    def test_no_unsafe_no_network_and_spdx_on_wave5_files(self) -> None:
        for name in (
            "hot_corners.rs",
            "color_picker.rs",
            "files_tabs_archive.rs",
            "batch_rename.rs",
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
