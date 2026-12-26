#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline host-only safety/sanitization/panic-free contract test for 6
Rust modules in shell/native/src/:
  - shell/native/src/fsops.rs
  - shell/native/src/oobe.rs
  - shell/native/src/privacy_tray.rs
  - shell/native/src/security_panel.rs
  - shell/native/src/security_status.rs
  - shell/native/src/setup_migration.rs

Runs strictly offline under HOME=/nonexistent with zero PYTHONPATH, zero
cargo build, zero QEMU, zero network, and verifies json.rs byte-identical parity.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
MODULES = (
    "shell/native/src/fsops.rs",
    "shell/native/src/oobe.rs",
    "shell/native/src/privacy_tray.rs",
    "shell/native/src/security_panel.rs",
    "shell/native/src/security_status.rs",
    "shell/native/src/setup_migration.rs",
)

FORBIDDEN_NET_TOKENS = (
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "reqwest",
    "hyper",
    "ureq",
    "curl",
    "wget",
    "telemetry",
    "analytics",
)
FORBIDDEN_HOST_PATH_FRAGMENTS = (
    "/" + "workspace/wincompat-os",
    "/" + "home/box",
    "/" + "root/wcos",
    "C:\\" + "WCOS-VM",
)


def _strip_comments_and_strings(src: str) -> str:
    # Remove line comments and double-quoted string literals so keyword checks
    # inspect actual Rust code rather than docstrings/error text.
    out = re.sub(r"//.*", "", src)
    out = re.sub(r'"(?:\\.|[^"\\])*"', '""', out)
    return out


def _prod_slice(text: str) -> str:
    idx = text.find("#[cfg(test)]")
    return text[:idx] if idx != -1 else text


class FsopsOobePrivacySecurityMigrationSafetyTests(unittest.TestCase):
    def test_spdx_zero_unsafe_zero_panics_and_zero_command_spawn(self) -> None:
        for rel in MODULES:
            p = ROOT / rel
            self.assertTrue(p.is_file(), f"Missing Rust module: {rel}")
            text = p.read_text(encoding="utf-8")
            header = "\n".join(text.splitlines()[:3])
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                header,
                f"Missing MPL-2.0 SPDX in {rel}",
            )

            prod = _prod_slice(text)
            code = _strip_comments_and_strings(prod)

            self.assertIsNone(
                re.search(r"\bunsafe\s*\{", code),
                f"unsafe block forbidden in {rel}",
            )
            self.assertIsNone(
                re.search(r"\bunsafe\s+fn\b", code),
                f"unsafe fn forbidden in {rel}",
            )
            self.assertIsNone(
                re.search(r"\.unwrap\s*\(", code),
                f".unwrap() forbidden in prod {rel}",
            )
            self.assertIsNone(
                re.search(r"\.expect\s*\(", code),
                f".expect() forbidden in prod {rel}",
            )
            self.assertIsNone(
                re.search(
                    r"\b(?:panic!|todo!|unimplemented!|unreachable!)\s*\(",
                    code,
                ),
                f"panic macro forbidden in prod {rel}",
            )

            cmds = re.findall(r"Command::new\s*\([^)]*\)", prod)
            self.assertEqual(cmds, [], f"Unexpected Command::new in {rel}: {cmds}")

    def test_path_input_sanitization_toctou_and_scrubbing_guards(self) -> None:
        expectations = {
            "shell/native/src/fsops.rs": (
                "MAX_FSOPS_PATH_BYTES",
                "O_NOFOLLOW",
                "O_NONBLOCK",
                "O_CLOEXEC",
                "O_NOCTTY",
                "0o600",
                "0o700",
                "is_control",
                "ParentDir",
                '"/proc/"',
                "symlink_metadata",
                "scrub",
            ),
            "shell/native/src/oobe.rs": (
                "MAX_PRIVACY_BYTES",
                "MAX_OOBE_PATH_BYTES",
                "O_NOFOLLOW",
                "O_NONBLOCK",
                "O_CLOEXEC",
                "O_NOCTTY",
                "0o600",
                "0o700",
                "is_control",
                "ParentDir",
                '"/proc/"',
                "symlink_metadata",
                "scrub",
            ),
            "shell/native/src/privacy_tray.rs": (
                "MAX_PRIVACY_JSON_BYTES",
                "MAX_PRIVACY_PATH_BYTES",
                "MAX_SESSIONS_PER_CHANNEL",
                "O_NOFOLLOW",
                "O_NONBLOCK",
                "O_CLOEXEC",
                "O_NOCTTY",
                "is_control",
                "ParentDir",
                '"/proc/"',
                "symlink_metadata",
            ),
            "shell/native/src/security_panel.rs": (
                "MAX_SNAPSHOT_BYTES",
                "MAX_SNAPSHOT_PATH_BYTES",
                "O_NOFOLLOW",
                "O_NONBLOCK",
                "O_CLOEXEC",
                "O_NOCTTY",
                "is_control",
                "ParentDir",
                '"/proc/"',
                "symlink_metadata",
            ),
            "shell/native/src/security_status.rs": (
                "MAX_ENTRIES",
                "MAX_NAMES",
                "MAX_DISPLAY_UNIX_SECS",
                "CALL_TIMEOUT_MS",
                "saturating_add",
                "clean(",
            ),
            "shell/native/src/setup_migration.rs": (
                "MAX_SETUP_MANIFEST_BYTES",
                "MAX_SETUP_MANIFEST_APPS",
                "MAX_SETUP_PATH_BYTES",
                "O_NOFOLLOW",
                "0o600",
                "is_control",
                "ParentDir",
                '"/proc/"',
                "symlink_metadata",
                "scrub",
            ),
        }
        for rel, tokens in expectations.items():
            prod = _prod_slice((ROOT / rel).read_text(encoding="utf-8"))
            for tok in tokens:
                self.assertIn(tok, prod, f"Expected safety guard {tok!r} in {rel}")

    def test_zero_network_telemetry_host_leaks_and_json_rs_parity(self) -> None:
        for rel in MODULES:
            text = (ROOT / rel).read_text(encoding="utf-8")
            prod = _prod_slice(text)
            self.assertEqual(
                re.findall(r"https?://[^\s\"')>]+", prod),
                [],
                f"Unexpected URL in {rel}",
            )
            code = _strip_comments_and_strings(prod)
            self.assertNotIn("std::net", code, f"std::net forbidden in {rel}")
            for tok in FORBIDDEN_NET_TOKENS:
                self.assertIsNone(
                    re.search(rf"\b{re.escape(tok)}\b", code, re.IGNORECASE),
                    f"Forbidden network/telemetry token {tok!r} in {rel}",
                )
            for frag in FORBIDDEN_HOST_PATH_FRAGMENTS:
                self.assertNotIn(frag, text, f"Host path leak {frag!r} in {rel}")

        self.assertEqual(
            (ROOT / "shell/native/src/json.rs").read_bytes(),
            (ROOT / "security/rust-verifier/src/json.rs").read_bytes(),
            "shell/native/src/json.rs must stay byte-identical to security/rust-verifier/src/json.rs",
        )


if __name__ == "__main__":
    unittest.main()
