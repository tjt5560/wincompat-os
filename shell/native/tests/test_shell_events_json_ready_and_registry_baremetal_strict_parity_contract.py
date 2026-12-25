#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract for bare-metal Live USB hardening in
events.rs, json.rs, ready.rs, and registry.rs."""

from pathlib import Path
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"
SEC_JSON = REPO / "security" / "rust-verifier" / "src" / "json.rs"


class TestShellEventsJsonReadyAndRegistryBaremetalParity(unittest.TestCase):
    def _read(self, name: str) -> str:
        return (SRC / name).read_text(encoding="utf-8")

    def test_events_toctou_loader_pii_scrub_and_blocked_invariant(self) -> None:
        src = self._read("events.rs")
        for token in (
            "MAX_EVENT_FILE_BYTES",
            "fn load_event_lines_from_file(",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
            "fmeta.is_file()",
            "fn scrub_event_user_path(",
            "<user-path>",
            "Event::Blocked { file, no_display }",
            "fn baremetal_events_toctou_file_load_and_pii_scrub_fail_closed(",
        ):
            self.assertIn(token, src, f"events.rs missing {token!r}")

    def test_json_strict_bounds_and_byte_identity_with_security_verifier(self) -> None:
        shell_bytes = (SRC / "json.rs").read_bytes()
        sec_bytes = SEC_JSON.read_bytes()
        self.assertEqual(
            shell_bytes,
            sec_bytes,
            "shell/native/src/json.rs must stay byte-for-byte identical to security/rust-verifier/src/json.rs",
        )
        src = shell_bytes.decode("utf-8")
        for token in (
            "pub const MAX_DEPTH: usize = 32;",
            "unexpected UTF-8 BOM",
            "saturating_add",
        ):
            self.assertIn(token, src, f"json.rs missing {token!r}")

    def test_ready_geometry_clamp_readonly_probe_and_format_invariant(self) -> None:
        src = self._read("ready.rs")
        for token in (
            "MAX_READY_COORD",
            "fn sanitize_ready_rect(",
            "fn check_ready_log_dir_writable(",
            "O_NOFOLLOW | O_CLOEXEC | O_NOCTTY",
            "Live USB session is read-only; ready telemetry stays on stdout only.",
            'format!("{name} {} {} {} {}", r.x, r.y, r.w, r.h)',
            "fn baremetal_ready_geometry_clamp_and_readonly_dir_fail_closed(",
        ):
            self.assertIn(token, src, f"ready.rs missing {token!r}")

    def test_registry_toctou_bounded_scan_and_readonly_probe_invariants(self) -> None:
        src = self._read("registry.rs")
        for token in (
            "MAX_REGISTRY_DIR_ENTRIES",
            ".take(MAX_REGISTRY_DIR_ENTRIES)",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
            "fmeta.is_file()",
            "fn check_registry_dir_writable(",
            "Live USB session is read-only; app associations are read-only.",
            "fn baremetal_registry_bounded_scan_and_readonly_dir_fail_closed(",
        ):
            self.assertIn(token, src, f"registry.rs missing {token!r}")

    def test_spdx_headers_and_zero_network_or_unsafe(self) -> None:
        for name in ("events.rs", "json.rs", "ready.rs", "registry.rs"):
            src = self._read(name)
            self.assertTrue(
                src.startswith("// SPDX-License-Identifier: MPL-2.0"),
                f"{name} missing MPL-2.0 SPDX header",
            )
            for forbidden in ("std::net", "reqwest", "TcpStream", "unsafe {"):
                self.assertNotIn(forbidden, src, f"{name} must stay offline and safe ({forbidden!r})")


if __name__ == "__main__":
    unittest.main()
