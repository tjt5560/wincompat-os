#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract for bare-metal Live USB unsettled monitor geometry,
TOCTOU-safe opens, and read-only fallback across virtual_desktops.rs, window_overview.rs,
windows.rs, and night_light.rs.
"""

from __future__ import annotations

from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]


def _read(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


class ShellVirtualDesktopsOverviewWindowsNightLightBaremetalStrictParityTests(unittest.TestCase):
    def test_virtual_desktops_clamps_unsettled_geometry_and_fails_closed_on_readonly(self) -> None:
        src = _read("shell/native/src/virtual_desktops.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn clamp_snap_rect_to_work_area(rect: WorkArea, area: WorkArea) -> Option<WorkArea>", src)
        self.assertIn("pub fn save_desktop_names_atomic(", src)
        self.assertIn("fn baremetal_unsettled_geometry_and_readonly_desktop_state_fail_closed(", src)

    def test_window_overview_guards_unsettled_geometry_and_readonly_thumbnail_dirs(self) -> None:
        src = _read("shell/native/src/window_overview.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn check_thumbnail_dir_writable(dir: &Path) -> Result<(), &'static str>", src)
        self.assertIn("fn baremetal_overview_unsettled_geometry_and_readonly_thumbnail_dir_fail_closed(", src)

    def test_windows_sanitizes_monitor_geometry_and_has_toctou_state_loader(self) -> None:
        src = _read("shell/native/src/windows.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn sanitize_monitor_geometry(width: i32, height: i32) -> Option<(i32, i32)>", src)
        self.assertIn("pub fn load_pinned_top_ids_from_file(path: &std::path::Path) -> Vec<u64>", src)
        self.assertIn(".custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)", src)
        self.assertIn("fn baremetal_windows_unsettled_geometry_and_readonly_state_fallback(", src)

    def test_night_light_has_toctou_load_and_readonly_atomic_save(self) -> None:
        src = _read("shell/native/src/night_light.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn load_schedule_from_file(path: &std::path::Path) -> ScheduleMode", src)
        self.assertIn("pub fn save_schedule_atomic(", src)
        self.assertIn(".custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)", src)
        self.assertIn("fn baremetal_night_light_toctou_load_and_readonly_save_fail_closed(", src)

    def test_four_modules_have_no_online_urls_or_vendor_branding_in_runtime_copy(self) -> None:
        banned = re.compile(
            r"\b(Microsoft|Windows Defender|Bitdefender|Cortana|OneDrive|EdgeHTML)\b"
            r"|https?://",
            re.IGNORECASE,
        )
        for rel in (
            "shell/native/src/virtual_desktops.rs",
            "shell/native/src/window_overview.rs",
            "shell/native/src/windows.rs",
            "shell/native/src/night_light.rs",
        ):
            runtime = _read(rel).split("#[cfg(test)]", 1)[0]
            for lit in re.findall(r'"([^"\\]*(?:\\.[^"\\]*)*)"', runtime):
                self.assertNotRegex(lit, banned, f"forbidden vendor copy or URL in {rel}: {lit!r}")


if __name__ == "__main__":
    unittest.main()
