#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract for bare-metal Live USB first-boot/OOBE,
display-geometry clamping, fractional HiDPI scaling, and multi-monitor resilience
across unfamiliar screens (1024x600, 1280x720, 1366x768, 1080p/1440p/4K).
"""

from __future__ import annotations

import math
from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"


def _read(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


def _window_size_for_screen(pref_w: int, pref_h: int, screen_w: int, screen_h: int) -> tuple[int, int]:
    max_w = screen_w - 24 if screen_w >= 324 else max(screen_w, 1)
    max_h = screen_h - 68 if screen_h >= 240 else max(screen_h, 1)
    return (max(1, min(pref_w, max_w)), max(1, min(pref_h, max_h)))


def _start_or_tray_placement(edge: str, screen_w: int, screen_h: int, pref_w: int, pref_h: int, min_dim: int) -> tuple[int, int, int, int]:
    gap = 6
    side = 6
    thick = 64 if edge in ("left", "right") else 52
    if edge in ("left", "right"):
        avail_w = screen_w - thick - gap - side
        avail_h = screen_h - 2 * side
    else:
        avail_w = screen_w - 2 * side
        avail_h = screen_h - thick - gap - side
    w = max(min(min_dim, max(avail_w, 1)), min(pref_w, avail_w))
    h = max(min(min_dim, max(avail_h, 1)), min(pref_h, avail_h))
    return (w, h, gap, side)


class ShellBaremetalDisplayGeometryOobeAndScalingStrictParityTests(unittest.TestCase):
    def test_geometry_clamping_reserves_taskbar_and_covers_baremetal_screens(self) -> None:
        geom = _read("shell/native/src/geometry.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", geom)
        self.assertIn("pub const MAX_SCALE_FACTOR: f64 = 8.0;", geom)
        self.assertIn("if screen_h >= 240 {", geom)
        self.assertIn("pub fn start_placement(", geom)
        self.assertIn("pub fn tray_placement(", geom)
        self.assertIn("pub fn window_size_for_screen(", geom)
        self.assertIn("pub fn work_area(", geom)
        self.assertIn("fn baremetal_screens_fractional_hidpi_and_multimonitor_stay_in_bounds(", geom)

    def test_oobe_is_offline_scrollable_and_multimonitor_aware(self) -> None:
        oobe = _read("shell/native/src/oobe.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", oobe)
        self.assertIn("monitor_at_surface(&s)", oobe)
        self.assertIn("crate::geometry::window_size_for_screen(580, 620, g.width(), g.height())", oobe)
        for scroll_var in ("t_scroll", "a_scroll", "p_scroll", "s_scroll"):
            self.assertIn(f"let {scroll_var} = gtk::ScrolledWindow::builder()", oobe)
        # Local-only account, all data-sharing toggles off by default, zero online-only prompts.
        self.assertIn("Use a local account name only", oobe)
        self.assertIn("diagnostic_reports: false,", oobe)
        self.assertIn("security_cloud_lookups: false,", oobe)
        self.assertIn("location_services: false,", oobe)
        self.assertIn("No online account, email address, or internet connection is required.", oobe)
        self.assertNotRegex(
            oobe,
            re.compile(r"sign in with (microsoft|google|apple)|an internet connection is required|connect to wi-fi to continue", re.IGNORECASE),
        )

    def test_start_tray_and_panels_are_scrollable_and_clamped_to_monitor(self) -> None:
        main_rs = _read("shell/native/src/main.rs")
        self.assertIn("monitor_at_surface(&surface)", main_rs)
        self.assertIn("geometry::start_placement(self.edge.get(), mw, mh)", main_rs)

        start_rs = _read("shell/native/src/start.rs")
        self.assertIn("gtk::ScrolledWindow::new()", start_rs)

        tray_rs = _read("shell/native/src/tray_flyout.rs")
        self.assertIn("gtk::ScrolledWindow::new()", tray_rs)
        self.assertIn("monitor_at_surface(&s)", tray_rs)
        self.assertIn("geometry::tray_placement(edge, mw, mh)", tray_rs)

        for rel in (
            "shell/native/src/security_panel.rs",
            "shell/native/src/personalize.rs",
            "shell/native/src/center.rs",
        ):
            src = _read(rel)
            self.assertIn("gtk::ScrolledWindow::new()", src, msg=rel)
            self.assertIn("window_size_for_screen(", src, msg=rel)

    def test_system_check_dialog_scaling_clamping_and_launcher_contract(self) -> None:
        sc = _read("shell/native/src/system_check.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", sc)
        self.assertIn("scale_percent.clamp(100, 300)", sc)
        self.assertIn("pub fn dialog_size_for_screen(screen_w: i32, screen_h: i32) -> (i32, i32)", sc)
        self.assertIn("crate::geometry::window_size_for_screen(560, 520, screen_w, screen_h)", sc)
        self.assertIn("fn system_check_dialog_clamps_to_baremetal_screens_and_hidpi(", sc)
        self.assertIn("AwaitingConfirmation", sc)

        desktop = _read("shell/session/applications/org.wcos.SystemCheck.desktop")
        self.assertIn("Exec=/usr/libexec/wcos/wcos-shell --show-system-check", desktop)

    def test_baremetal_resolution_scaling_and_multimonitor_bounds_matrix(self) -> None:
        screens = [
            (1024, 600),
            (1280, 720),
            (1366, 768),
            (1920, 1080),
            (2560, 1440),
            (3840, 2160),
        ]
        scales = (1.0, 1.25, 1.5, 1.75, 2.0)
        for phys_w, phys_h in screens:
            for scale in scales:
                lw = math.floor(phys_w / scale)
                lh = math.floor(phys_h / scale)
                work_h = max(lh - 52, 1)
                for pref_w, pref_h in ((580, 620), (560, 520), (540, 560), (640, 640)):
                    w, h = _window_size_for_screen(pref_w, pref_h, lw, lh)
                    self.assertGreaterEqual(w, 1)
                    self.assertLessEqual(w, lw)
                    self.assertGreaterEqual(h, 1)
                    self.assertLessEqual(
                        h,
                        work_h,
                        f"dialog ({pref_w}x{pref_h}) -> ({w}x{h}) clipped behind taskbar on {phys_w}x{phys_h}@{scale}",
                    )
                for edge in ("bottom", "top", "left", "right"):
                    sw, sh, gap, side = _start_or_tray_placement(edge, lw, lh, 420, 560, 120)
                    tw, th, _, _ = _start_or_tray_placement(edge, lw, lh, 360, 540, 220)
                    thick = 64 if edge in ("left", "right") else 52
                    if edge in ("left", "right"):
                        self.assertLessEqual(sw + thick + gap + side, lw)
                        self.assertLessEqual(sh + 2 * side, lh)
                        self.assertLessEqual(tw + thick + gap + side, lw)
                        self.assertLessEqual(th + 2 * side, lh)
                    else:
                        self.assertLessEqual(sw + 2 * side, lw)
                        self.assertLessEqual(sh + thick + gap + side, lh)
                        self.assertLessEqual(tw + 2 * side, lw)
                        self.assertLessEqual(th + thick + gap + side, lh)


if __name__ == "__main__":
    unittest.main()
