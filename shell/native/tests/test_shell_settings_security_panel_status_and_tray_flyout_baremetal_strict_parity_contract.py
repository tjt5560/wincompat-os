#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract for bare-metal Live USB / offline edge cases
across settings.rs, security_panel.rs, security_status.rs, and tray_flyout.rs:
- 0555/EROFS config dirs fail closed without partial files or raw path leaks,
- missing/corrupt/non-UTF-8 security status snapshots & D-Bus replies fail closed,
- zero/negative/narrow/HiDPI monitor bounds clamp cleanly in tray_flyout,
- clean-room offline copy with zero vendor branding or online URLs.
"""

from __future__ import annotations

from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]


def _read(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


class ShellSettingsSecurityPanelStatusTrayFlyoutBaremetalStrictParityTests(unittest.TestCase):
    def test_settings_fails_closed_on_readonly_dir_with_clean_offline_copy(self) -> None:
        src = _read("shell/native/src/settings.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn friendly_save_error(err: &io::Error) -> &'static str", src)
        self.assertIn("drive is read-only. Your changes stay active for this session.", src)
        self.assertIn("fn save_atomic_readonly_dir_fails_closed_without_partial_files(", src)

    def test_security_panel_fails_closed_on_truncated_or_non_utf8_snapshot(self) -> None:
        src = _read("shell/native/src/security_panel.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("Fail-closed protection defaults remain in place", src)
        self.assertIn("fn baremetal_snapshot_truncated_non_utf8_and_missing_fail_closed(", src)

    def test_security_status_fails_closed_when_broker_unavailable_or_reply_corrupt(self) -> None:
        src = _read("shell/native/src/security_status.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn parse_variant(reply: &glib::Variant) -> Option<SecurityStatus>", src)
        self.assertIn("fn baremetal_live_usb_unavailable_and_corrupt_reply_fail_closed(", src)

    def test_tray_flyout_guards_zero_monitor_geometry_and_clamps_narrow_hidpi(self) -> None:
        src = _read("shell/native/src/tray_flyout.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub(crate) fn safe_monitor_size(w: i32, h: i32) -> (i32, i32)", src)
        self.assertIn("fn tray_flyout_safe_monitor_size_and_narrow_hidpi_clamping(", src)

    def test_four_modules_have_no_vendor_branding_or_online_urls_in_runtime_copy(self) -> None:
        banned = re.compile(
            r"\b(Microsoft|Windows Defender|Bitdefender|Cortana|OneDrive|EdgeHTML|Bing)\b"
            r"|https?://",
            re.IGNORECASE,
        )
        for rel in (
            "shell/native/src/settings.rs",
            "shell/native/src/security_panel.rs",
            "shell/native/src/security_status.rs",
            "shell/native/src/tray_flyout.rs",
        ):
            runtime = _read(rel).split("#[cfg(test)]", 1)[0]
            for lit in re.findall(r'"([^"\\]*(?:\\.[^"\\]*)*)"', runtime):
                self.assertNotRegex(lit, banned, f"forbidden vendor copy or URL in {rel}: {lit!r}")


if __name__ == "__main__":
    unittest.main()
