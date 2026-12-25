#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test for audio mixer, night light, privacy tray & quick-settings parity.

Verifies safe offline/local-only defaults, bounded slider/color-temperature/HiDPI
clamping, Theme::Aurora fallback, keyboard-only navigation & accessible plain-text
labels, embedded Rust unit tests, and strict MPL-2.0 / safe-Rust / zero-network
invariants across:
  - ``shell/native/src/audio_mixer.rs`` (P7-10 per-app mixer & quick settings)
  - ``shell/native/src/night_light.rs`` (P7-11 night light & auto dark schedule)
  - ``shell/native/src/privacy_tray.rs`` (P7-09 privacy indicators reader)
  - ``shell/native/src/tray.rs`` (calendar & notification history model)
  - ``shell/native/src/tray_flyout.rs`` (GTK4 calendar/notification flyout)

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"

AUDIO_MIXER_RS = SRC_DIR / "audio_mixer.rs"
NIGHT_LIGHT_RS = SRC_DIR / "night_light.rs"
PRIVACY_TRAY_RS = SRC_DIR / "privacy_tray.rs"
TRAY_RS = SRC_DIR / "tray.rs"
TRAY_FLYOUT_RS = SRC_DIR / "tray_flyout.rs"

RUST_MODULES = (
    AUDIO_MIXER_RS,
    NIGHT_LIGHT_RS,
    PRIVACY_TRAY_RS,
    TRAY_RS,
    TRAY_FLYOUT_RS,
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


class TestAudioMixerNightLightPrivacyTrayAndQuickSettingsParityContract(unittest.TestCase):
    def test_safe_offline_local_only_defaults_and_quick_settings_model(self) -> None:
        """Audio mixer, night light, privacy tray, and tray history default to safe offline behavior."""
        audio = _prod_code(AUDIO_MIXER_RS)
        night = _prod_code(NIGHT_LIGHT_RS)
        privacy = _prod_code(PRIVACY_TRAY_RS)
        tray = _prod_code(TRAY_RS)

        for token in (
            "pub const MAX_AUDIO_STREAMS: usize = 32;",
            "pub const MAX_AUDIO_JSON_BYTES: usize = 256 * 1024;",
            "master_volume_pct: 75,",
            "master_muted: false,",
            "pub struct QuickSettingsState",
            "pub fn toggle_wifi(&mut self) -> bool",
            "pub fn toggle_bluetooth(&mut self) -> bool",
            "pub fn toggle_night_light(&mut self) -> bool",
            "pub fn toggle_do_not_disturb(&mut self) -> bool",
            "pub fn tiles(&self) -> [QuickTile; 4]",
            "pub fn wpctl_set_volume_argv(",
            "pub fn wpctl_set_mute_argv(",
        ):
            self.assertIn(token, audio, f"audio_mixer.rs missing default/quick-settings token {token!r}")

        for token in (
            "pub const DEFAULT_SUNSET_MINUTE: u16 = 20 * 60;",
            "pub const DEFAULT_SUNRISE_MINUTE: u16 = 6 * 60 + 30;",
            "Self::Off",
            "enabled: false,",
        ):
            self.assertIn(token, night, f"night_light.rs missing offline default {token!r}")

        for token in (
            'pub const SCHEMA_ID: &str = "wcos-privacy-indicators-v1";',
            "pub const MAX_PRIVACY_JSON_BYTES: u64 = 256 * 1024;",
            'if obj_get(&root, "telemetry_enabled").and_then(val_bool) != Some(false)',
            '("microphone", "Mic")',
            '("camera", "Camera")',
            '("location", "Location")',
            '("screen_capture", "Screen")',
            "PrivacyBadge::Degraded",
            "Quiet,",
        ):
            self.assertIn(token, privacy, f"privacy_tray.rs missing fail-closed/channel token {token!r}")

        self.assertIn("pub const MAX_TRAY_ITEMS: usize = 16;", tray)

    def test_bounded_slider_color_temp_and_hidpi_clamping_with_aurora_fallback(self) -> None:
        """Volume sliders, color temperatures, and HiDPI scales clamp cleanly with Theme::Aurora fallback."""
        audio = _prod_code(AUDIO_MIXER_RS)
        night = _prod_code(NIGHT_LIGHT_RS)
        privacy = _prod_code(PRIVACY_TRAY_RS)

        for token in (
            "pub const MAX_VOLUME_PCT: u8 = 100;",
            "pub fn clamp_volume(pct: u8) -> u8",
            "pct.min(MAX_VOLUME_PCT)",
            "scale_percent.clamp(100, 300)",
        ):
            self.assertIn(token, audio, f"audio_mixer.rs missing clamp token {token!r}")

        for token in (
            "pub const MIN_KELVIN: u16 = 2700;",
            "pub const MAX_KELVIN: u16 = 6500;",
            "pub const DEFAULT_NIGHT_KELVIN: u16 = 4000;",
            "k.clamp(MIN_KELVIN, MAX_KELVIN)",
            ".clamp(0.0, 1.0)",
            "night_theme: Theme::Aurora,",
        ):
            self.assertIn(token, night, f"night_light.rs missing color-temp/theme token {token!r}")

        self.assertIn("scale_percent.clamp(100, 300)", privacy)
        self.assertIn("Theme::Aurora", AUDIO_MIXER_RS.read_text(encoding="utf-8"))
        self.assertIn("Theme::Aurora", PRIVACY_TRAY_RS.read_text(encoding="utf-8"))

    def test_keyboard_only_navigation_accessible_labels_and_plain_text_rendering(self) -> None:
        """Audio mixer, privacy tray, and calendar flyout support Escape/keyboard nav and plain-text a11y."""
        audio = _prod_code(AUDIO_MIXER_RS)
        privacy = _prod_code(PRIVACY_TRAY_RS)
        flyout = _prod_code(TRAY_FLYOUT_RS)

        for token in (
            "pub enum AudioMixerNavKey",
            "Escape,",
            "pub struct AudioMixerFocusState",
            "pub fn handle_key(&mut self, key: AudioMixerNavKey, mixer: &mut AudioMixer)",
            "pub fn status_banner(&self, snapshot_error: Option<&str>) -> String",
        ):
            self.assertIn(token, audio, f"audio_mixer.rs missing keyboard/a11y token {token!r}")

        for token in (
            "pub enum PrivacyTrayNavKey",
            "Escape,",
            "pub struct PrivacyTrayFocusState",
            "pub fn handle_key(&mut self, key: PrivacyTrayNavKey, badge: &PrivacyBadge) -> bool",
            "pub fn accessible_status_banner(&self) -> String",
        ):
            self.assertIn(token, privacy, f"privacy_tray.rs missing keyboard/a11y token {token!r}")

        for token in (
            "KeyboardMode::Exclusive",
            "if key == gdk::Key::Escape",
            '"Close calendar and notifications"',
            'Property::Label("Previous month")',
            'Property::Label("Next month")',
            "l.set_use_markup(false);",
        ):
            self.assertIn(token, flyout, f"tray_flyout.rs missing keyboard/a11y/plain-text token {token!r}")
        self.assertNotIn("set_markup(", flyout)

    def test_embedded_unit_tests_cover_audio_night_light_privacy_and_tray(self) -> None:
        """Core pure-Rust tray/quick-settings modules ship live unit tests."""
        self.assertGreaterEqual(_test_count(AUDIO_MIXER_RS), 6)
        self.assertGreaterEqual(_test_count(NIGHT_LIGHT_RS), 4)
        self.assertGreaterEqual(_test_count(PRIVACY_TRAY_RS), 5)
        self.assertGreaterEqual(_test_count(TRAY_RS), 4)

    def test_spdx_safe_rust_and_zero_network_invariants(self) -> None:
        """Test file and all five Rust modules enforce MPL-2.0 SPDX, safe Rust, and zero network."""
        this_file = Path(__file__).resolve()
        head = "\n".join(this_file.read_text(encoding="utf-8").splitlines()[:5])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", head)
        self.assertEqual(_imported_roots(this_file) & FORBIDDEN_PY_NET_IMPORTS, set())

        for rs_path in RUST_MODULES:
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
