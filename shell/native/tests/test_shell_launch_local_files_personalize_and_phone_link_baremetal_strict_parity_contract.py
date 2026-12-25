#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract for bare-metal Live USB hardening in
launch.rs, local_files.rs, personalize.rs, and phone_link_ui.rs."""

from pathlib import Path
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"


class TestShellLaunchLocalFilesPersonalizeAndPhoneLinkBaremetalParity(unittest.TestCase):
    def _read(self, name: str) -> str:
        return (SRC / name).read_text(encoding="utf-8")

    def test_launch_toctou_and_pii_scrub_invariants(self) -> None:
        src = self._read("launch.rs")
        for token in (
            "MAX_LAUNCH_BINARY_BYTES",
            "fn verify_launch_target_toctou(",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
            "fmeta.is_file()",
            "fn scrub_launch_error_for_log(",
            "<user-path>",
            "fn baremetal_launch_toctou_and_pii_scrub_fail_closed(",
        ):
            self.assertIn(token, src, f"launch.rs missing {token!r}")

    def test_local_files_toctou_bounded_scan_and_explorer_invariants(self) -> None:
        src = self._read("local_files.rs")
        for token in (
            "MAX_DIR_ENTRIES_SCAN",
            "MAX_LOCAL_FILE_PREVIEW_BYTES",
            ".take(MAX_DIR_ENTRIES_SCAN)",
            'Command::new("wcos-explorer")',
            "fn verify_local_file_toctou(",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
            "fmeta.is_file()",
            "fn baremetal_local_files_toctou_and_bounded_scan_fail_closed(",
        ):
            self.assertIn(token, src, f"local_files.rs missing {token!r}")

    def test_personalize_geometry_and_readonly_probe_invariants(self) -> None:
        src = self._read("personalize.rs")
        for token in (
            "MAX_PERSONALIZE_MONITOR_DIM",
            "fn clamp_personalize_window_size(",
            "clamp_personalize_window_size(g.width(), g.height())",
            "fn check_settings_dir_writable(",
            "O_NOFOLLOW | O_CLOEXEC | O_NOCTTY",
            "Live USB session is read-only; personalization changes apply to this session only.",
            "fn baremetal_personalize_unsettled_geometry_and_readonly_dir_fail_closed(",
        ):
            self.assertIn(token, src, f"personalize.rs missing {token!r}")

    def test_phone_link_toctou_readonly_probe_and_geometry_invariants(self) -> None:
        src = self._read("phone_link_ui.rs")
        for token in (
            "MAX_PHONE_LINK_MONITOR_DIM",
            "fn clamp_phone_link_qr_px(",
            "fn load_phone_link_state_from_file(",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
            "fmeta.is_file()",
            "fn check_phone_link_state_dir_writable(",
            "Live USB session is read-only; Phone Link pairing cannot be saved.",
            "fn baremetal_phone_link_toctou_load_readonly_dir_and_geometry_fail_closed(",
        ):
            self.assertIn(token, src, f"phone_link_ui.rs missing {token!r}")

    def test_spdx_headers_and_zero_network_or_unsafe(self) -> None:
        for name in ("launch.rs", "local_files.rs", "personalize.rs", "phone_link_ui.rs"):
            src = self._read(name)
            self.assertTrue(
                src.startswith("// SPDX-License-Identifier: MPL-2.0"),
                f"{name} missing MPL-2.0 SPDX header",
            )
            for forbidden in ("std::net", "reqwest", "TcpStream", "unsafe {"):
                self.assertNotIn(forbidden, src, f"{name} must stay offline and safe ({forbidden!r})")


if __name__ == "__main__":
    unittest.main()
