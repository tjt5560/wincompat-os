#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract for bare-metal Live USB TOCTOU, oversized/NUL
path rejection, and read-only fallback across system_check.rs, theme.rs,
wallpaper.rs, and pinned.rs.
"""

from __future__ import annotations

from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]


def _read(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


class ShellSystemCheckThemeWallpaperPinnedBaremetalStrictParityTests(unittest.TestCase):
    def test_system_check_has_toctou_flags_and_readonly_usb_dir_fallback(self) -> None:
        src = _read("shell/native/src/system_check.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn(".custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)", src)
        self.assertIn("pub fn check_report_dir_writable(dir: &Path) -> Result<(), &'static str>", src)
        self.assertIn("fn baremetal_readonly_usb_report_dir_and_oversized_nul_paths_fail_closed(", src)

    def test_theme_pack_loader_has_toctou_flags_fmeta_and_readonly_fallback(self) -> None:
        src = _read("shell/native/src/theme.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn(".custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)", src)
        self.assertIn("if !fmeta.is_file() || fmeta.len() > MAX_THEME_PACK_BYTES", src)
        self.assertIn("fn baremetal_theme_pack_oversized_nul_and_readonly_usb_fallback(", src)

    def test_wallpaper_validator_has_toctou_flags_fmeta_and_readonly_usb_support(self) -> None:
        src = _read("shell/native/src/wallpaper.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn(".custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)", src)
        self.assertIn("if !fmeta.file_type().is_file()", src)
        self.assertIn("fn baremetal_wallpaper_readonly_usb_oversized_and_nul_path_handling(", src)

    def test_pinned_loader_has_toctou_flags_fmeta_and_default_fallback(self) -> None:
        src = _read("shell/native/src/pinned.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn load_pinned_from_file(path: &std::path::Path) -> Vec<String>", src)
        self.assertIn(".custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)", src)
        self.assertIn("if !fmeta.is_file() || fmeta.len() as usize > MAX_PINNED_INPUT_BYTES", src)
        self.assertIn("fn baremetal_load_pinned_from_file_toctou_readonly_and_fallback(", src)

    def test_four_modules_have_no_vendor_branding_or_online_urls_in_runtime_copy(self) -> None:
        banned = re.compile(
            r"\b(Microsoft|Windows Defender|Bitdefender|Cortana|OneDrive|EdgeHTML|Bing)\b"
            r"|https?://",
            re.IGNORECASE,
        )
        for rel in (
            "shell/native/src/system_check.rs",
            "shell/native/src/theme.rs",
            "shell/native/src/wallpaper.rs",
            "shell/native/src/pinned.rs",
        ):
            runtime = _read(rel).split("#[cfg(test)]", 1)[0]
            for lit in re.findall(r'"([^"\\]*(?:\\.[^"\\]*)*)"', runtime):
                self.assertNotRegex(lit, banned, f"forbidden vendor copy or URL in {rel}: {lit!r}")


if __name__ == "__main__":
    unittest.main()
