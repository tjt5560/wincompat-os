#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract test for the final 5 native shell modules:
- shell/native/src/tray_flyout.rs
- shell/native/src/virtual_desktops.rs
- shell/native/src/wallpaper.rs
- shell/native/src/window_overview.rs
- shell/native/src/windows.rs

Verifies offline boundary caps, NUL/ancestor/regular-file guards, O_NOCTTY in
wallpaper opens, taskbar button bounds, zero unsafe code, and zero network
imports. Zero network, zero QEMU.
"""

from __future__ import annotations

import ast
import os
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"

TARGETS = (
    "tray_flyout.rs",
    "virtual_desktops.rs",
    "wallpaper.rs",
    "window_overview.rs",
    "windows.rs",
)

FORBIDDEN_NET_TOKENS = (
    "std::net::",
    "TcpStream",
    "UdpSocket",
    "reqwest",
    "curl",
    "wget",
)


def _strip_comments_and_strings(src: str) -> str:
    no_block = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    no_line = re.sub(r"//.*", "", no_block)
    return re.sub(r'"(?:\\.|[^"\\])*"', '""', no_line)


class NativeTrayFlyoutVDesktopsWallpaperOverviewWindowsStrictParityTests(unittest.TestCase):
    def test_spdx_zero_unsafe_and_zero_network_in_all_five_modules(self) -> None:
        for name in TARGETS:
            path = SRC / name
            self.assertTrue(path.is_file(), f"missing {path}")
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:200], name)
            code = _strip_comments_and_strings(src)
            self.assertNotRegex(code, r"\bunsafe\b", f"unexpected unsafe in {name}")
            for bad in FORBIDDEN_NET_TOKENS:
                self.assertNotIn(bad, code, f"forbidden network token {bad!r} in {name}")

    def test_tray_flyout_and_virtual_desktops_strict_bounds(self) -> None:
        tf = (SRC / "tray_flyout.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_FLYOUT_INPUT_BYTES: usize = 4096;",
            "s.is_char_boundary(end)",
        ):
            self.assertIn(tok, tf, f"tray_flyout.rs missing {tok!r}")

        vd = (SRC / "virtual_desktops.rs").read_text(encoding="utf-8")
        for tok in (
            r"if raw.is_some_and(|s| s.contains('\0'))",
            "let Some(fallback) = self.desktops.get_mut(fallback_idx) else",
            "if fallback.window_ids.len() >= MAX_WINDOWS_PER_DESKTOP {",
        ):
            self.assertIn(tok, vd, f"virtual_desktops.rs missing {tok!r}")

    def test_wallpaper_and_window_overview_strict_path_and_open_guards(self) -> None:
        wp = (SRC / "wallpaper.rs").read_text(encoding="utf-8")
        for tok in (
            "if raw.len() > MAX_PATH_LEN",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
        ):
            self.assertIn(tok, wp, f"wallpaper.rs missing {tok!r}")

        wo = (SRC / "window_overview.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_THUMBNAIL_PATH_BYTES: usize = 4096;",
            "s.trim().is_empty()",
            "meta.file_type().is_symlink() || !meta.is_dir()",
            "meta.file_type().is_symlink() || !meta.is_file()",
        ):
            self.assertIn(tok, wo, f"window_overview.rs missing {tok!r}")

    def test_windows_taskbar_grouping_strict_cap(self) -> None:
        wi = (SRC / "windows.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_TASKBAR_BUTTONS: usize = MAX_WINDOWS;",
            "&windows[..windows.len().min(MAX_TASKBAR_BUTTONS)]",
        ):
            self.assertIn(tok, wi, f"windows.rs missing {tok!r}")

    def test_contract_module_itself_is_offline_and_executable(self) -> None:
        me = Path(__file__)
        self.assertTrue(os.access(me, os.X_OK), "contract test must be executable")
        tree = ast.parse(me.read_text(encoding="utf-8"), filename=str(me))
        banned = {"socket", "urllib", "http", "ftplib", "smtplib", "requests"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], banned)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], banned)


if __name__ == "__main__":
    unittest.main()
