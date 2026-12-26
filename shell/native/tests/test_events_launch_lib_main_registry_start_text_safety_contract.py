#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline host-only safety/sanitization/panic-free contract test for 7 core
Rust modules in shell/native/src/:
  - shell/native/src/events.rs
  - shell/native/src/launch.rs
  - shell/native/src/lib.rs
  - shell/native/src/main.rs
  - shell/native/src/registry.rs
  - shell/native/src/start.rs
  - shell/native/src/text.rs

Runs strictly offline under HOME=/nonexistent with zero PYTHONPATH, zero
cargo build, zero QEMU, zero network, and verifies json.rs byte-identical parity.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
MODULES = (
    "shell/native/src/events.rs",
    "shell/native/src/launch.rs",
    "shell/native/src/lib.rs",
    "shell/native/src/main.rs",
    "shell/native/src/registry.rs",
    "shell/native/src/start.rs",
    "shell/native/src/text.rs",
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


class CoreEventsLaunchLibMainRegistryStartTextSafetyTests(unittest.TestCase):
    def test_spdx_zero_unsafe_zero_panics_and_bounded_command_spawn(self) -> None:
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
            if rel == "shell/native/src/start.rs":
                self.assertEqual(
                    cmds,
                    [
                        'Command::new("wcos-explorer")',
                        'Command::new("wcos-explorer")',
                    ],
                )
                self.assertIn("Stdio::null()", prod)
            else:
                self.assertEqual(cmds, [], f"Unexpected Command::new in {rel}: {cmds}")

        for crate_root in ("shell/native/src/lib.rs", "shell/native/src/main.rs"):
            src = (ROOT / crate_root).read_text(encoding="utf-8")
            self.assertIn("#![forbid(unsafe_code)]", src, f"Missing forbid(unsafe_code) in {crate_root}")

    def test_path_input_sanitization_toctou_and_scrubbing_guards(self) -> None:
        expectations = {
            "shell/native/src/events.rs": (
                "MAX_LINE_BYTES",
                "MAX_LINES_PER_PUSH",
                "MAX_EVENT_FILE_BYTES",
                "O_NOFOLLOW",
                "O_NONBLOCK",
                "O_CLOEXEC",
                "O_NOCTTY",
                "is_control",
                "ParentDir",
                '"/proc/"',
                "symlink_metadata",
                "scrub_event_user_path",
            ),
            "shell/native/src/launch.rs": (
                "MAX_LAUNCH_ARGS",
                "MAX_LAUNCH_ARG_BYTES",
                "MAX_LAUNCH_PATH_BYTES",
                "MAX_LAUNCH_BINARY_BYTES",
                "ALLOWED_REMEMBER_COMMANDS",
                "O_NOFOLLOW",
                "O_NONBLOCK",
                "O_CLOEXEC",
                "O_NOCTTY",
                "is_control",
                "ParentDir",
                '"/proc/"',
                "symlink_metadata",
                "scrub_launch_error_for_log",
            ),
            "shell/native/src/lib.rs": (
                "#![forbid(unsafe_code)]",
                "pub mod events;",
                "pub mod registry;",
                "pub mod text;",
            ),
            "shell/native/src/main.rs": (
                "#![forbid(unsafe_code)]",
                "MAX_CLI_ARGS",
                "MAX_CLI_ARG_BYTES",
                "KNOWN_CLI_FLAGS",
                "O_NOFOLLOW_LOCAL",
                "O_NONBLOCK_LOCAL",
                "O_CLOEXEC_LOCAL",
                "O_NOCTTY_LOCAL",
                "is_control",
                "ParentDir",
                '"/proc/"',
                "symlink_metadata",
                "scrub_cli_user_path",
            ),
            "shell/native/src/registry.rs": (
                "MAX_DESKTOP_BYTES",
                "MAX_MIMEAPPS_BYTES",
                "MAX_REGISTERED_APPS",
                "MAX_REGISTRY_PATH_BYTES",
                "O_NOFOLLOW",
                "O_NONBLOCK",
                "O_CLOEXEC",
                "O_NOCTTY",
                "is_control",
                "ParentDir",
                '"/proc/"',
                "symlink_metadata",
                "is_safe_registry_path",
            ),
            "shell/native/src/start.rs": (
                "MAX_CATALOG_PATH_BYTES",
                "MAX_DESKTOP_ENTRY_BYTES",
                "MAX_START_LIST_ROWS",
                "O_NOFOLLOW",
                "O_NONBLOCK",
                "O_CLOEXEC",
                "O_NOCTTY",
                "is_control",
                "ParentDir",
                '"/proc/"',
                "symlink_metadata",
                "scrub_start_error_for_ui",
            ),
            "shell/native/src/text.rs": (
                "MAX_TITLE_CHARS",
                "MAX_APP_ID_CHARS",
                "MAX_INPUT_SCAN_BYTES",
                "MAX_CLEAN_CHARS",
                "is_control",
                "\\u{202a}",
                "\\u{2066}",
                "scrub_user_path",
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
