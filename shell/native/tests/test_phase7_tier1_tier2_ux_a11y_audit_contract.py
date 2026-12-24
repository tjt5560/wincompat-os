#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 7 Tier 1/2 interactive panels UX, a11y, HiDPI/theme fallback, and shell_quiet audit.

Audits all five interactive Tier 1/2 Shell panels:
  - Command Palette (`palette.rs`, `P7-03`/`P7-06`)
  - Clipboard History (`clipboard.rs`, `P7-04`)
  - Per-App Volume Mixer (`audio_mixer.rs`, `P7-10`)
  - Privacy Indicators Tray (`privacy_tray.rs`, `P7-09`)
  - Quick Look (`quick_look.rs`, `P7-07`)
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"

PANEL_MODULES = {
    "P7-03": SRC_DIR / "palette.rs",
    "P7-04": SRC_DIR / "clipboard.rs",
    "P7-07": SRC_DIR / "quick_look.rs",
    "P7-09": SRC_DIR / "privacy_tray.rs",
    "P7-10": SRC_DIR / "audio_mixer.rs",
}


class Phase7Tier1Tier2UxA11yAuditContractTests(unittest.TestCase):
    def test_keyboard_only_navigation_and_escape_dismissal_present(self) -> None:
        required_tokens = {
            "P7-03": ["enum PaletteNavKey", "struct PaletteNavState", "PaletteNavKey::Escape", "PaletteNavKey::Home", "PaletteNavKey::End"],
            "P7-04": ["enum ClipboardNavKey", "struct ClipboardNavState", "ClipboardNavKey::Escape", "ClipboardNavKey::PastePlainText"],
            "P7-07": ["enum QuickLookNavKey", "pub fn handle_key(", "QuickLookNavKey::Space", "QuickLookNavKey::Escape", "QuickLookNavKey::Home", "QuickLookNavKey::End"],
            "P7-09": ["enum PrivacyTrayNavKey", "struct PrivacyTrayFocusState", "PrivacyTrayNavKey::Escape", "PrivacyTrayNavKey::OpenSecurityCenter"],
            "P7-10": ["enum AudioMixerNavKey", "struct AudioMixerFocusState", "AudioMixerNavKey::Escape", "AudioMixerNavKey::VolumeUp", "AudioMixerNavKey::ToggleMute"],
        }
        for feature_id, tokens in required_tokens.items():
            text = PANEL_MODULES[feature_id].read_text(encoding="utf-8")
            for tok in tokens:
                self.assertIn(tok, text, f"{feature_id} missing keyboard-nav token {tok!r}")

    def test_empty_and_error_states_are_explicitly_handled(self) -> None:
        required_banners = {
            "P7-03": ["pub fn palette_empty_state_message(", "Search query is too long", "No commands or settings match"],
            "P7-04": ["pub fn clipboard_status_banner(", "Clipboard history is empty.", "Sensitive clipboard item was not saved"],
            "P7-07": ["pub fn status_banner(", "Preview unavailable:", "Select a file and press Space to preview.", "executables are never run"],
            "P7-09": ["pub fn accessible_status_banner(", "No apps are using your microphone, camera, or screen right now.", "Privacy indicator degraded:"],
            "P7-10": ["pub fn status_banner(", "Audio service unavailable:", "No apps are playing audio right now."],
        }
        for feature_id, tokens in required_banners.items():
            text = PANEL_MODULES[feature_id].read_text(encoding="utf-8")
            for tok in tokens:
                self.assertIn(tok, text, f"{feature_id} missing empty/error state token {tok!r}")

    def test_hidpi_scale_clamping_and_theme_aurora_fallback_present(self) -> None:
        required_layout = {
            "P7-03": ["struct PaletteLayoutMetrics", "theme: Option<Theme>", ".clamp(100, 300)", "unwrap_or_default()"],
            "P7-04": ["struct ClipboardLayoutMetrics", "theme: Option<Theme>", ".clamp(100, 300)", "unwrap_or_default()"],
            "P7-07": ["struct QuickLookLayoutMetrics", "pub fn for_viewport(", "theme: Option<Theme>", ".clamp(100, 300)"],
            "P7-09": ["struct PrivacyTrayLayoutMetrics", "active_badge_hex", "theme: Option<Theme>", ".clamp(100, 300)"],
            "P7-10": ["struct AudioMixerLayoutMetrics", "slider_height_px", "theme: Option<Theme>", ".clamp(100, 300)"],
        }
        for feature_id, tokens in required_layout.items():
            text = PANEL_MODULES[feature_id].read_text(encoding="utf-8")
            for tok in tokens:
                self.assertIn(tok, text, f"{feature_id} missing HiDPI/theme fallback token {tok!r}")

    def test_spdx_safe_rust_and_zero_network_invariants(self) -> None:
        for feature_id, path in PANEL_MODULES.items():
            text = path.read_text(encoding="utf-8")
            self.assertTrue(
                text.startswith("// SPDX-License-Identifier: MPL-2.0"),
                f"{feature_id} missing MPL-2.0 SPDX header",
            )
            self.assertNotIn("std::net", text, f"{feature_id} must not import std::net")
            code_only = "\n".join(
                line for line in text.splitlines() if not line.lstrip().startswith("//")
            )
            self.assertIsNone(
                re.search(r"\bunsafe\b", code_only),
                f"{feature_id} must contain zero unsafe Rust code",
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
