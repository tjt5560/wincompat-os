#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract for bare-metal Live USB unsettled monitor geometry,
TOCTOU-safe opens, and read-only fallback across auto_tiling.rs, custom_zones.rs,
hot_corners.rs, and shortcuts.rs.
"""

from __future__ import annotations

from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]


def _read(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


class ShellAutoTilingCustomZonesHotCornersShortcutsBaremetalStrictParityTests(unittest.TestCase):
    def test_auto_tiling_sanitizes_geometry_and_has_toctou_readonly_persistence(self) -> None:
        src = _read("shell/native/src/auto_tiling.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn sanitize_tiling_work_area(area: WorkArea) -> Option<WorkArea>", src)
        self.assertIn("pub fn load_tiling_mode_from_file(path: &std::path::Path) -> DesktopLayoutMode", src)
        self.assertIn("pub fn save_tiling_mode_atomic(", src)
        self.assertIn("fn baremetal_auto_tiling_unsettled_geometry_and_readonly_state_fail_closed(", src)

    def test_custom_zones_preserves_geometry_bounds_and_has_toctou_readonly_persistence(self) -> None:
        src = _read("shell/native/src/custom_zones.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("area.width <= 0 || area.height <= 0", src)
        self.assertIn(".clamp(area.x, area.x + area.width - 1)", src)
        self.assertIn("pub fn load_zone_modifier_from_file(path: &std::path::Path) -> ZoneModifier", src)
        self.assertIn("pub fn save_zone_modifier_atomic(", src)
        self.assertIn("fn baremetal_custom_zones_unsettled_geometry_and_readonly_state_fail_closed(", src)

    def test_hot_corners_preserves_geometry_bounds_and_has_toctou_readonly_persistence(self) -> None:
        src = _read("shell/native/src/hot_corners.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("if area.width <= 0 || area.height <= 0", src)
        self.assertIn("pub fn load_corner_action_from_file(path: &std::path::Path) -> CornerAction", src)
        self.assertIn("pub fn save_corner_action_atomic(", src)
        self.assertIn("fn baremetal_hot_corners_unsettled_geometry_and_readonly_state_fail_closed(", src)

    def test_shortcuts_clamps_overlay_size_and_has_toctou_context_loader(self) -> None:
        src = _read("shell/native/src/shortcuts.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn clamp_shortcuts_overlay_size(monitor_w: i32, monitor_h: i32) -> (i32, i32)", src)
        self.assertIn("pub fn load_last_shortcut_context_from_file(path: &std::path::Path) -> ShortcutContext", src)
        self.assertIn("fn baremetal_shortcuts_unsettled_geometry_and_readonly_context_fallback(", src)

    def test_four_modules_have_no_online_urls_or_vendor_branding_in_runtime_copy(self) -> None:
        banned = re.compile(
            r"\b(Microsoft|Windows Defender|Bitdefender|Cortana|OneDrive|EdgeHTML)\b"
            r"|https?://",
            re.IGNORECASE,
        )
        for rel in (
            "shell/native/src/auto_tiling.rs",
            "shell/native/src/custom_zones.rs",
            "shell/native/src/hot_corners.rs",
            "shell/native/src/shortcuts.rs",
        ):
            runtime = _read(rel).split("#[cfg(test)]", 1)[0]
            for lit in re.findall(r'"([^"\\]*(?:\\.[^"\\]*)*)"', runtime):
                self.assertNotRegex(lit, banned, f"forbidden vendor copy or URL in {rel}: {lit!r}")


if __name__ == "__main__":
    unittest.main()
