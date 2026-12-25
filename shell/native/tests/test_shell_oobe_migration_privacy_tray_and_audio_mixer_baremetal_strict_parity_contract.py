#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract for bare-metal Live USB edge cases across
oobe.rs, setup_migration.rs, privacy_tray.rs, and audio_mixer.rs:
- read-only / FAT32 / tmpfs state dirs fail closed without panics or partial files,
- missing PipeWire/ALSA or hardware privacy nodes degrade cleanly,
- clean offline copy with zero vendor branding or online URLs.
"""

from __future__ import annotations

from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]


def _read(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


class ShellOobeMigrationPrivacyTrayAudioMixerBaremetalStrictParityTests(unittest.TestCase):
    def test_oobe_tolerates_fat32_chmod_and_fails_closed_on_readonly_state(self) -> None:
        src = _read("shell/native/src/oobe.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("fn has_symlink_ancestor(", src)
        self.assertIn("let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));", src)
        self.assertIn("fn oobe_readonly_state_dir_fails_closed_without_partial_files(", src)

    def test_setup_migration_checks_readonly_export_and_forbids_binary_payloads(self) -> None:
        src = _read("shell/native/src/setup_migration.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn check_export_output_writable(output_path: &Path) -> Result<(), &'static str>", src)
        self.assertIn("That drive is read-only. Choose a writable folder", src)
        self.assertIn("contains_binaries must be false", src)
        self.assertIn("fn setup_migration_readonly_export_and_empty_manifest_fail_closed(", src)

    def test_privacy_tray_stays_quiet_when_nodes_absent_and_degrades_on_corrupt_json(self) -> None:
        src = _read("shell/native/src/privacy_tray.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub const MAX_PRIVACY_JSON_BYTES: u64 = 256 * 1024;", src)
        self.assertIn("PrivacyBadge::Quiet", src)
        self.assertIn("PrivacyBadge::Degraded", src)
        self.assertIn("fn baremetal_missing_parent_dir_stays_quiet_and_truncated_json_degrades(", src)

    def test_audio_mixer_degrades_cleanly_when_alsa_pipewire_hardware_missing(self) -> None:
        src = _read("shell/native/src/audio_mixer.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn baremetal_unavailable() -> Self", src)
        self.assertIn("No audio output detected", src)
        self.assertIn("pub fn detect_output_available_in(sound_sysfs: &std::path::Path) -> bool", src)
        self.assertIn("fn baremetal_missing_audio_hardware_degrades_cleanly(", src)

    def test_four_modules_have_no_vendor_branding_or_online_urls_in_runtime_copy(self) -> None:
        banned = re.compile(
            r"\b(Microsoft|Windows Defender|Bitdefender|Cortana|OneDrive|EdgeHTML|Bing)\b"
            r"|https?://",
            re.IGNORECASE,
        )
        for rel in (
            "shell/native/src/oobe.rs",
            "shell/native/src/setup_migration.rs",
            "shell/native/src/privacy_tray.rs",
            "shell/native/src/audio_mixer.rs",
        ):
            runtime = _read(rel).split("#[cfg(test)]", 1)[0]
            for lit in re.findall(r'"([^"\\]*(?:\\.[^"\\]*)*)"', runtime):
                # Allow the neutral placeholder example in OOBE custom search URL input.
                if "https://example.com/search?q=%s" in lit:
                    continue
                self.assertNotRegex(lit, banned, f"forbidden vendor copy or URL in {rel}: {lit!r}")


if __name__ == "__main__":
    unittest.main()
