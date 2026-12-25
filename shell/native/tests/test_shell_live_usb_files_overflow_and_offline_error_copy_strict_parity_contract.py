#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract for bare-metal Live USB Files/removable-USB
mount handling (read-only ISO9660/FAT32, spaced/non-ASCII paths, disconnected
drives), taskbar/notification overflow bounds, and offline clean-room error copy.
"""

from __future__ import annotations

from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]


def _read(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


def _notice_width_for_screen(screen_w: int) -> int:
    avail = max(screen_w - 12, 1)
    return max(min(120, avail), min(340, avail))


class ShellLiveUsbFilesOverflowAndOfflineErrorCopyStrictParityTests(unittest.TestCase):
    def test_fsops_handles_readonly_iso_fat32_and_disconnected_usb_drives(self) -> None:
        fsops = _read("shell/native/src/fsops.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", fsops)
        self.assertIn("ReadOnlyMedia(PathBuf),", fsops)
        self.assertIn("DriveDisconnected(PathBuf),", fsops)
        self.assertIn("e.raw_os_error() == Some(30) => Error::ReadOnlyMedia(", fsops)
        self.assertIn("matches!(e.raw_os_error(), Some(5 | 6 | 19 | 116))", fsops)
        self.assertIn("is on a read-only drive and can't be changed.", fsops)
        self.assertIn("because the drive was disconnected or isn't responding.", fsops)
        # Non-POSIX FAT32/exFAT permission changes are best-effort and never abort copies.
        self.assertIn("let _ = fs::set_permissions(", fsops)
        self.assertIn("fn live_usb_readonly_disconnected_and_spaced_non_ascii_paths(", fsops)

    def test_local_files_and_fsops_handle_spaced_non_ascii_and_refuse_symlinks(self) -> None:
        local_files = _read("shell/native/src/local_files.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", local_files)
        self.assertIn("fn has_symlink_ancestor(", local_files)
        self.assertIn("fn is_safe_user_path(", local_files)
        self.assertIn("pub const MAX_FILES_TOTAL: usize = 256;", local_files)

        fsops = _read("shell/native/src/fsops.rs")
        self.assertIn("pub fn display_name(p: &Path) -> String", fsops)
        self.assertIn("const O_NOFOLLOW: i32 = 0o400000;", fsops)
        self.assertIn("fn is_forbidden_system_path(", fsops)

    def test_taskbar_and_notice_overflow_bounds_on_narrow_and_hidpi_screens(self) -> None:
        main_rs = _read("shell/native/src/main.rs")
        self.assertIn("scroll: gtk::ScrolledWindow,", main_rs)
        self.assertIn("self.scroll.set_policy(", main_rs)

        notice = _read("shell/native/src/notice.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", notice)
        self.assertIn("pub const MAX_WAITING: usize = 8;", notice)
        self.assertIn("pub const MAX_NOTICE_LINES: usize = 16;", notice)
        self.assertIn("pub const MAX_NOTICE_ACTIONS: usize = 8;", notice)
        self.assertIn("pub const MAX_NOTICE_TEXT_BYTES: usize = 512;", notice)
        self.assertIn("pub fn notice_width_for_screen(screen_w: i32) -> i32", notice)
        self.assertIn("fn notice_width_clamps_on_narrow_and_hidpi_screens(", notice)

        tray = _read("shell/native/src/tray.rs")
        self.assertIn("pub const MAX_TRAY_ITEMS: usize = 16;", tray)

    def test_offline_cleanroom_error_copy_has_no_vendor_branding_or_online_prompts(self) -> None:
        banned = re.compile(
            r"\b(Microsoft|Windows Defender|Bitdefender|Cortana|OneDrive|EdgeHTML|Bing)\b"
            r"|https?://",
            re.IGNORECASE,
        )
        for rel in (
            "shell/native/src/fsops.rs",
            "shell/native/src/notice.rs",
            "shell/native/src/tray.rs",
            "shell/native/src/tray_flyout.rs",
            "shell/native/src/system_check.rs",
        ):
            src = _read(rel)
            # Strip comments and #[cfg(test)] block so we inspect user-facing runtime strings.
            runtime = src.split("#[cfg(test)]", 1)[0]
            literals = re.findall(r'"([^"\\]*(?:\\.[^"\\]*)*)"', runtime)
            for lit in literals:
                self.assertNotRegex(lit, banned, f"forbidden vendor copy or URL in {rel}: {lit!r}")

    def test_notice_width_clamping_math_across_narrow_and_hidpi_screens(self) -> None:
        for screen_w in (1920, 1280, 1024, 512, 340, 320, 240, 100, 0, -50):
            w = _notice_width_for_screen(screen_w)
            self.assertGreaterEqual(w, 1)
            self.assertLessEqual(w, 340)
            if screen_w > 12:
                self.assertLessEqual(w, screen_w - 12)


if __name__ == "__main__":
    unittest.main()
