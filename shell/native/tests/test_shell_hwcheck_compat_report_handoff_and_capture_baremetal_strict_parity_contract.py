#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract for bare-metal Live USB resilience across
hwcheck.rs, compat_report.rs, install_handoff.rs, and capture.rs:
- missing/empty hwcheck JSON & hybrid iGPU+dGPU ordering,
- removable USB (/run/media/, /media/) PII redaction in compat_report.rs,
- read-only USB save targets returning friendly offline copy with zero raw paths,
- oversized device/display/window strings clamping cleanly with zero vendor copy.
"""

from __future__ import annotations

from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]


def _read(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


class ShellHwcheckCompatReportHandoffCaptureBaremetalStrictParityTests(unittest.TestCase):
    def test_hwcheck_handles_empty_json_hybrid_gpu_and_oversized_strings(self) -> None:
        src = _read("shell/native/src/hwcheck.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub const MAX_HWCHECK_BYTES: u64 = 1024 * 1024;", src)
        self.assertIn('string(dev, "driver_active", 64)', src)
        self.assertIn('string(dev, "optional_package", 64)', src)
        self.assertIn("tier == GpuTier::Full && !is_nouveau", src)
        self.assertIn("fn baremetal_hybrid_gpu_empty_json_and_oversized_driver_strings(", src)

    def test_compat_report_redacts_removable_usb_paths_and_preserves_nofollow(self) -> None:
        src = _read("shell/native/src/compat_report.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn('"/run/media/"', src)
        self.assertIn('"/media/"', src)
        self.assertIn("pub const MAX_COMMENT_CHARS: usize = 500;", src)
        self.assertIn(".custom_flags(0x20000)", src)
        self.assertIn("fn redacts_removable_usb_media_paths_and_clamps_comment(", src)

    def test_install_handoff_returns_friendly_offline_copy_on_readonly_media(self) -> None:
        src = _read("shell/native/src/install_handoff.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("fn friendly_io_error(e: &io::Error) -> String", src)
        self.assertIn("e.raw_os_error() == Some(30)", src)
        self.assertIn("Destination drive is read-only", src)
        self.assertIn("fn friendly_io_error_hides_raw_paths_and_handles_readonly_usb(", src)

    def test_capture_checks_readonly_output_and_clamps_window_titles(self) -> None:
        src = _read("shell/native/src/capture.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn check_capture_output_writable(out_path: &Path) -> Result<(), &'static str>", src)
        self.assertIn("That drive is read-only. Choose a writable folder", src)
        self.assertIn("crate::text::clean(raw, 96)", src)
        self.assertIn("pub const MAX_OCR_BYTES: usize = 64 * 1024;", src)
        self.assertIn("fn capture_writable_check_and_oversized_window_title_clamping(", src)

    def test_four_modules_have_no_vendor_branding_or_online_urls_in_runtime_copy(self) -> None:
        banned = re.compile(
            r"\b(Microsoft|Windows Defender|Bitdefender|Cortana|OneDrive|EdgeHTML|Bing)\b"
            r"|https?://",
            re.IGNORECASE,
        )
        for rel in (
            "shell/native/src/hwcheck.rs",
            "shell/native/src/compat_report.rs",
            "shell/native/src/install_handoff.rs",
            "shell/native/src/capture.rs",
        ):
            runtime = _read(rel).split("#[cfg(test)]", 1)[0]
            for lit in re.findall(r'"([^"\\]*(?:\\.[^"\\]*)*)"', runtime):
                self.assertNotRegex(lit, banned, f"forbidden vendor copy or URL in {rel}: {lit!r}")


if __name__ == "__main__":
    unittest.main()
