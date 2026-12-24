#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 7 Wave 6 UX, accessibility, HiDPI/theme fallback, and shell_quiet audit contract.

Audits all five Wave 6 Shell UI modules (`P7-33`, `P7-34`, `P7-36`, `P7-38`, `P7-41`)
for:
  1. Keyboard-only navigation & Escape dismissal states.
  2. Explicit empty and error status banners (fail-closed, zero panics).
  3. HiDPI scale clamping (`100..=300`) and `Theme::Aurora` fallback on `None`.
  4. `shell_quiet` compliance (zero URLs, zero ad/promo wording, zero `std::net`).
  5. Strict `MPL-2.0` SPDX headers and zero `unsafe` tokens.
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"

WAVE6_MODULES = {
    "P7-33": SRC_DIR / "snippets_cheatsheet.rs",
    "P7-34": SRC_DIR / "folder_search_tags.rs",
    "P7-36": SRC_DIR / "controller_launcher.rs",
    "P7-38": SRC_DIR / "setup_migration.rs",
    "P7-41": SRC_DIR / "phone_link_ui.rs",
}


class Phase7Wave6UxA11yAuditContractTests(unittest.TestCase):
    def test_keyboard_only_navigation_and_escape_dismissal_present(self) -> None:
        required_tokens = {
            "P7-33": ["enum CheatsheetNavKey", "struct CheatsheetNavState", "CheatsheetNavKey::Escape", "CheatsheetNavKey::Home", "CheatsheetNavKey::End"],
            "P7-34": ["enum FolderSearchNavKey", "struct FolderSearchNavState", "FolderSearchNavKey::Escape", "FolderSearchNavKey::OpenSelected"],
            "P7-36": ["enum ControllerNavInput", "ControllerNavInput::Home", "ControllerNavInput::End", "ControllerNavInput::ExitFullscreen"],
            "P7-38": ["enum SetupMigrationKey", "struct SetupMigrationUiState", "SetupMigrationKey::Escape", "SetupMigrationKey::Back"],
            "P7-41": ["enum PhoneLinkNavKey", "struct PhoneLinkFocusState", "PhoneLinkNavKey::Escape", "PhoneLinkNavKey::NextCapability"],
        }
        for feature_id, tokens in required_tokens.items():
            text = WAVE6_MODULES[feature_id].read_text(encoding="utf-8")
            for tok in tokens:
                self.assertIn(tok, text, f"{feature_id} missing keyboard-nav token {tok!r}")

    def test_empty_and_error_states_are_explicitly_handled(self) -> None:
        required_banners = {
            "P7-33": ["pub fn empty_state_message(", "No saved snippets yet", "Snippet error:"],
            "P7-34": ["pub fn folder_search_status_banner(", "This folder is empty.", "Search unavailable:"],
            "P7-36": ["pub fn status_banner(", "No apps pinned for Controller Mode yet", "Controller catalog error:"],
            "P7-38": ["pub fn status_message(", "Setup manifest rejected:", "Manifest contains 0 apps"],
            "P7-41": ["pub fn status_banner(", "Phone Link is off.", "Phone Link error:", "No phones paired yet."],
        }
        for feature_id, tokens in required_banners.items():
            text = WAVE6_MODULES[feature_id].read_text(encoding="utf-8")
            for tok in tokens:
                self.assertIn(tok, text, f"{feature_id} missing empty/error state token {tok!r}")

    def test_hidpi_scale_clamping_and_theme_aurora_fallback_present(self) -> None:
        required_layout = {
            "P7-33": ["struct CheatsheetLayoutMetrics", "theme: Option<Theme>", ".clamp(100, 300)", "unwrap_or_default()"],
            "P7-34": ["pub fn hex_for_theme(", "struct TagChipMetrics", "theme: Option<Theme>", ".clamp(100, 300)"],
            "P7-36": ["struct ControllerGridLayout", "pub fn for_viewport(", "theme: Option<Theme>", ".clamp(100, 300)"],
            "P7-38": ["struct SetupMigrationLayout", "theme: Option<Theme>", ".clamp(100, 300)", "unwrap_or_default()"],
            "P7-41": ["struct PhoneLinkLayout", "qr_box_px", "theme: Option<Theme>", ".clamp(100, 300)"],
        }
        for feature_id, tokens in required_layout.items():
            text = WAVE6_MODULES[feature_id].read_text(encoding="utf-8")
            for tok in tokens:
                self.assertIn(tok, text, f"{feature_id} missing HiDPI/theme fallback token {tok!r}")

    def test_spdx_safe_rust_and_zero_network_invariants(self) -> None:
        for feature_id, path in WAVE6_MODULES.items():
            text = path.read_text(encoding="utf-8")
            self.assertTrue(
                text.startswith("// SPDX-License-Identifier: MPL-2.0"),
                f"{feature_id} missing MPL-2.0 SPDX header",
            )
            self.assertNotIn("std::net", text, f"{feature_id} must not import std::net")
            self.assertIsNone(
                re.search(r"\bunsafe\b", text),
                f"{feature_id} must contain zero unsafe tokens",
            )

    def test_shell_quiet_scan_only_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "testing" / "smoke" / "shell_quiet.py"), "--scan-only"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"shell_quiet.py --scan-only failed:\n{proc.stdout}\n{proc.stderr}",
        )
        self.assertIn("PASS", proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
