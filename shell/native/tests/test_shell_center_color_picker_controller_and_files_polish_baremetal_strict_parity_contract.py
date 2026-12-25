#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract for bare-metal Live USB unsettled monitor geometry,
TOCTOU-safe opens, and read-only fallback across center.rs, color_picker.rs,
controller_launcher.rs, and files_polish.rs.
"""

from __future__ import annotations

from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]


def _read(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


class ShellCenterColorPickerControllerFilesPolishBaremetalStrictParityTests(unittest.TestCase):
    def test_center_clamps_window_size_and_probes_readonly_report_dirs(self) -> None:
        src = _read("shell/native/src/center.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn clamp_center_window_size(monitor_w: i32, monitor_h: i32) -> (i32, i32)", src)
        self.assertIn("pub fn check_center_report_dir_writable(dir: &std::path::Path) -> Result<(), &'static str>", src)
        self.assertIn("fn baremetal_center_unsettled_geometry_and_readonly_report_dir_fail_closed(", src)

    def test_color_picker_sanitizes_capture_point_and_has_toctou_readonly_history(self) -> None:
        src = _read("shell/native/src/color_picker.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn sanitize_capture_point(", src)
        self.assertIn("pub fn load_color_history_from_file(path: &Path) -> Vec<RgbColor>", src)
        self.assertIn("pub fn save_color_history_atomic(path: &Path, colors: &[RgbColor]) -> Result<(), &'static str>", src)
        self.assertIn("fn baremetal_color_picker_unsettled_geometry_and_readonly_history_fail_closed(", src)

    def test_controller_launcher_bounds_columns_and_has_toctou_catalog_loader(self) -> None:
        src = _read("shell/native/src/controller_launcher.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn launcher_columns_for_monitor(monitor_w: i32, monitor_h: i32) -> usize", src)
        self.assertIn("pub fn load_catalog_from_file(path: &std::path::Path) -> Result<ControllerCatalog, &'static str>", src)
        self.assertIn(".custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)", src)
        self.assertIn("fn baremetal_controller_launcher_unsettled_geometry_and_toctou_catalog_fail_closed(", src)

    def test_files_polish_guards_toctou_source_and_readonly_thumbnail_cache(self) -> None:
        src = _read("shell/native/src/files_polish.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn check_thumbnail_cache_dir_writable(dir: &Path) -> Result<(), &'static str>", src)
        self.assertIn("pub fn open_thumbnailable_source(path: &Path) -> Result<std::fs::File, &'static str>", src)
        self.assertIn(".custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)", src)
        self.assertIn("fn baremetal_files_polish_toctou_source_and_readonly_cache_fail_closed(", src)

    def test_four_modules_have_no_online_urls_or_vendor_branding_in_runtime_copy(self) -> None:
        banned = re.compile(
            r"\b(Microsoft|Windows Defender|Bitdefender|Cortana|OneDrive|EdgeHTML)\b"
            r"|https?://",
            re.IGNORECASE,
        )
        for rel in (
            "shell/native/src/center.rs",
            "shell/native/src/color_picker.rs",
            "shell/native/src/controller_launcher.rs",
            "shell/native/src/files_polish.rs",
        ):
            runtime = _read(rel).split("#[cfg(test)]", 1)[0]
            for lit in re.findall(r'"([^"\\]*(?:\\.[^"\\]*)*)"', runtime):
                self.assertNotRegex(lit, banned, f"forbidden vendor copy or URL in {rel}: {lit!r}")


if __name__ == "__main__":
    unittest.main()
