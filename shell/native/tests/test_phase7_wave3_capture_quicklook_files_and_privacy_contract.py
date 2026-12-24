#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract tests for Phase 7 Tier 1 Shell Polish Wave 3 (P7-05, P7-07, P7-08, P7-09).

Host-only, zero-network verification covering:
- P7-05 Screenshot/recording/offline OCR (`capture.rs`, `W-S-s` -> `--screenshot`)
- P7-07 Space-bar instant preview (`quick_look.rs`, sandboxed `bwrap --unshare-net`, never executes)
- P7-08 Files thumbnails, column sorting & system clipboard (`files_polish.rs`)
- P7-09 Taskbar/tray privacy indicators wired to Security's `wcos-privacy-indicators-v1` (`privacy_tray.rs`, `tray.rs`, `tray_flyout.rs`, `main.rs`)
- Strict MPL-2.0 SPDX, zero unsafe, zero network invariants.
"""

from __future__ import annotations

import ast
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"
RC_XML = REPO_ROOT / "shell" / "session" / "labwc" / "rc.xml"


class TestPhase7Wave3CaptureQuickLookFilesAndPrivacyContract(unittest.TestCase):
    def test_capture_screenshot_recording_and_offline_ocr_contracts(self) -> None:
        src = (SRC_DIR / "capture.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        for token in (
            "pub enum CaptureMode",
            "pub enum Annotation",
            "BlurRedact",
            "pub struct RecordingConfig",
            "pub fn grim_screenshot_argv",
            "pub fn wf_recorder_argv",
            "pub fn tesseract_ocr_argv",
            "pub fn clean_ocr_text",
        ):
            self.assertIn(token, src, f"capture.rs missing {token}")

        rc_xml = RC_XML.read_text(encoding="utf-8")
        self.assertIn('key="W-S-s"', rc_xml)
        self.assertIn("env -u DISPLAY /usr/libexec/wcos/wcos-shell --screenshot", rc_xml)

    def test_quick_look_sandboxed_preview_and_executable_denial(self) -> None:
        src = (SRC_DIR / "quick_look.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        for token in (
            "pub enum PreviewKind",
            "pub fn classify_preview_kind",
            "pub fn read_text_preview",
            "pub fn sandboxed_previewer_argv",
            "pub struct QuickLookState",
            "pub fn toggle_space",
            "--unshare-all",
            "--unshare-net",
            "--ro-bind",
        ):
            self.assertIn(token, src, f"quick_look.rs missing {token}")

    def test_files_polish_thumbnails_sorting_and_system_clipboard(self) -> None:
        src = (SRC_DIR / "files_polish.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        for token in (
            "pub enum ThumbnailSize",
            "pub fn is_thumbnailable",
            "pub fn sandboxed_thumbnailer_argv",
            "pub enum SortColumn",
            "pub fn sort_file_rows",
            "pub enum FileClipboardOp",
            "pub fn encode_gnome_copied_files",
            "pub fn decode_gnome_copied_files",
            "pub fn encode_uri_list",
            "pub fn decode_uri_list",
        ):
            self.assertIn(token, src, f"files_polish.rs missing {token}")

    def test_privacy_tray_wired_to_security_schema_and_tray_flyout(self) -> None:
        priv = (SRC_DIR / "privacy_tray.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", priv)
        for token in (
            "wcos-privacy-indicators-v1",
            "/run/wcos/privacy-indicators.json",
            "WCOS_PRIVACY_INDICATORS_FILE",
            "pub enum PrivacyBadge",
            "pub fn parse_snapshot",
            "pub fn load_from_path",
            "pub fn load_default",
            "pub fn tray_lines",
        ):
            self.assertIn(token, priv, f"privacy_tray.rs missing {token}")

        tray_rs = (SRC_DIR / "tray.rs").read_text(encoding="utf-8")
        self.assertIn("pub privacy_line: Option<String>", tray_rs)
        self.assertIn("pub privacy_detail: Option<String>", tray_rs)

        flyout_rs = (SRC_DIR / "tray_flyout.rs").read_text(encoding="utf-8")
        self.assertIn("st.privacy_line", flyout_rs)
        self.assertIn("st.privacy_detail", flyout_rs)

        main_rs = (SRC_DIR / "main.rs").read_text(encoding="utf-8")
        self.assertIn("privacy_tray::load_default()", main_rs)
        self.assertIn("--screenshot", main_rs)

        lib_rs = (SRC_DIR / "lib.rs").read_text(encoding="utf-8")
        for mod in (
            "pub mod capture;",
            "pub mod files_polish;",
            "pub mod privacy_tray;",
            "pub mod quick_look;",
        ):
            self.assertIn(mod, lib_rs)

    def test_no_unsafe_no_network_and_spdx_on_wave3_files(self) -> None:
        for name in ("capture.rs", "quick_look.rs", "files_polish.rs", "privacy_tray.rs"):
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
