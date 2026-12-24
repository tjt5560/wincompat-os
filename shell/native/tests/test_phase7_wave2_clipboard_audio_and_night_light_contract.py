#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract tests for Phase 7 Tier 1 Shell Polish Wave 2 (P7-04, P7-10, P7-11).

Host-only, zero-network verification covering:
- P7-04 Clipboard history (pins, plain-text paste, retention, secret-skipping, W-v keybind)
- P7-10 Per-app volume mixer & quick settings (PipeWire JSON parsing, Windows-app tagging, wpctl argv)
- P7-11 Night light & automatic dark mode schedule (Kelvin clamp, sunset/custom schedule, theme choice)
- Settings persistence round-trip wiring and strict MPL-2.0 / zero-unsafe / zero-network invariants.
"""

from __future__ import annotations

import ast
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"
RC_XML = REPO_ROOT / "shell" / "session" / "labwc" / "rc.xml"


class TestPhase7Wave2ClipboardAudioAndNightLightContract(unittest.TestCase):
    def test_clipboard_module_contracts_and_secret_skipping(self) -> None:
        clip = (SRC_DIR / "clipboard.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", clip)
        for token in (
            "pub const MAX_CLIPBOARD_ENTRIES",
            "pub const MAX_PINS",
            "pub enum RetentionPolicy",
            "pub fn strip_markup_to_plain_text",
            "pub fn has_secret_mime_hint",
            "pub fn looks_like_private_key_block",
            "pub struct ClipboardHistory",
            "pub fn toggle_pin",
            "pub fn plain_text_for_paste",
            "pub fn prune_expired",
            "pub fn clear_all",
            "passwordmanagerhint",
        ):
            self.assertIn(token, clip, f"clipboard.rs missing {token}")

    def test_audio_mixer_and_quick_settings_contracts(self) -> None:
        audio = (SRC_DIR / "audio_mixer.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", audio)
        for token in (
            "pub const MAX_AUDIO_STREAMS",
            "pub fn is_windows_audio_client",
            "pub struct AppAudioStream",
            "pub struct AudioMixer",
            "pub fn parse_streams_json",
            "pub fn effective_app_volume",
            "pub fn wpctl_set_volume_argv",
            "pub fn wpctl_set_mute_argv",
            "pub struct QuickSettingsState",
            "toggle_do_not_disturb",
            "Stream/Output/Audio",
        ):
            self.assertIn(token, audio, f"audio_mixer.rs missing {token}")

    def test_night_light_schedule_and_theme_respect_contracts(self) -> None:
        nl = (SRC_DIR / "night_light.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", nl)
        for token in (
            "pub const MIN_KELVIN: u16 = 2700",
            "pub const MAX_KELVIN: u16 = 6500",
            "pub enum ScheduleMode",
            "SunsetToSunrise",
            "pub struct NightLightConfig",
            "pub fn is_minute_in_window",
            "pub fn kelvin_to_gamma_rgb",
            "pub fn evaluate",
            "Theme::DuskRidges",
            "Theme::GlassSilk",
        ):
            self.assertIn(token, nl, f"night_light.rs missing {token}")

    def test_settings_lib_main_and_labwc_wiring(self) -> None:
        lib_rs = (SRC_DIR / "lib.rs").read_text(encoding="utf-8")
        for mod in ("pub mod audio_mixer;", "pub mod clipboard;", "pub mod night_light;"):
            self.assertIn(mod, lib_rs)

        settings_rs = (SRC_DIR / "settings.rs").read_text(encoding="utf-8")
        for key in (
            "clipboard_retention",
            "night_light",
            "night_light_kelvin",
            "night_light_schedule",
            "auto_dark_theme",
            "do_not_disturb",
        ):
            self.assertIn(key, settings_rs, f"settings.rs missing {key}")

        main_rs = (SRC_DIR / "main.rs").read_text(encoding="utf-8")
        self.assertIn("--clipboard-history", main_rs)

        rc_xml = RC_XML.read_text(encoding="utf-8")
        self.assertIn('key="W-v"', rc_xml)
        self.assertIn("env -u DISPLAY /usr/libexec/wcos/wcos-shell --clipboard-history", rc_xml)

    def test_no_unsafe_no_network_and_spdx_on_wave2_files(self) -> None:
        for name in ("clipboard.rs", "audio_mixer.rs", "night_light.rs"):
            src = (SRC_DIR / name).read_text(encoding="utf-8")
            self.assertNotIn("unsafe ", src, f"{name} must not use unsafe")
            for forbidden in ("std::net", "TcpStream", "UdpSocket", "reqwest", "http://", "https://"):
                self.assertNotIn(forbidden, src, f"{name} must stay offline ({forbidden})")

        # Ensure this test file itself imports no network modules.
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
