#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline host-only safety/sanitization/panic-free contract test for 6
file-management & productivity Rust modules in shell/native/src/:
  - shell/native/src/batch_rename.rs
  - shell/native/src/files_tabs_archive.rs
  - shell/native/src/folder_search_tags.rs
  - shell/native/src/local_files.rs
  - shell/native/src/snippets_cheatsheet.rs
  - shell/native/src/bin/wcos-explorer.rs

Runs strictly offline under HOME=/nonexistent with zero PYTHONPATH, zero
cargo build, zero QEMU, zero network, and verifies json.rs byte-identical parity.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
MODULES = (
    "shell/native/src/batch_rename.rs",
    "shell/native/src/files_tabs_archive.rs",
    "shell/native/src/folder_search_tags.rs",
    "shell/native/src/local_files.rs",
    "shell/native/src/snippets_cheatsheet.rs",
    "shell/native/src/bin/wcos-explorer.rs",
)

FORBIDDEN_NET_TOKENS = (
    "TcpStream", "TcpListener", "UdpSocket", "reqwest", "hyper", "ureq",
    "curl", "wget", "telemetry", "analytics",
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


class BatchRenameTabsSearchLocalSnippetsExplorerSafetyTests(unittest.TestCase):
    def test_spdx_zero_unsafe_zero_panics_and_bounded_command_spawn(self) -> None:
        for rel in MODULES:
            p = ROOT / rel
            self.assertTrue(p.is_file(), f"Missing Rust module: {rel}")
            text = p.read_text(encoding="utf-8")
            header = "\n".join(text.splitlines()[:3])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", header, f"Missing MPL-2.0 SPDX in {rel}")

            prod = _prod_slice(text)
            code = _strip_comments_and_strings(prod)

            self.assertIsNone(re.search(r"\bunsafe\s*\{", code), f"unsafe block forbidden in {rel}")
            self.assertIsNone(re.search(r"\bunsafe\s+fn\b", code), f"unsafe fn forbidden in {rel}")
            self.assertIsNone(re.search(r"\.unwrap\s*\(", code), f".unwrap() forbidden in prod {rel}")
            self.assertIsNone(re.search(r"\.expect\s*\(", code), f".expect() forbidden in prod {rel}")
            self.assertIsNone(
                re.search(r"\b(?:panic!|todo!|unimplemented!|unreachable!)\s*\(", code),
                f"panic macro forbidden in prod {rel}",
            )

            cmds = re.findall(r"Command::new\s*\([^)]*\)", prod)
            if rel == "shell/native/src/local_files.rs":
                self.assertEqual(cmds, ['Command::new("wcos-explorer")'])
                self.assertIn('.env_remove("DISPLAY")', prod)
                self.assertIn("Stdio::null()", prod)
            else:
                self.assertEqual(cmds, [], f"Unexpected Command::new in {rel}: {cmds}")

        explorer_bin = (ROOT / "shell/native/src/bin/wcos-explorer.rs").read_text(encoding="utf-8")
        self.assertIn("#![forbid(unsafe_code)]", explorer_bin)

    def test_path_input_sanitization_and_nofollow_guards(self) -> None:
        expectations = {
            "shell/native/src/batch_rename.rs": ("MAX_", "is_control", "symlink", "scrub"),
            "shell/native/src/files_tabs_archive.rs": ("MAX_", "is_control", "symlink", "traversal"),
            "shell/native/src/folder_search_tags.rs": ("MAX_", "O_NOFOLLOW", "is_control", "symlink", "scrub"),
            "shell/native/src/local_files.rs": ("MAX_", "O_NOFOLLOW", "is_control", "symlink"),
            "shell/native/src/snippets_cheatsheet.rs": ("MAX_", "O_NOFOLLOW", "0o600", "is_control", "symlink"),
            "shell/native/src/bin/wcos-explorer.rs": ("MAX_PATH_BYTES", "is_forbidden_virtual_fs", "symlink_metadata", "scrub_user_path"),
        }
        for rel, tokens in expectations.items():
            prod = _prod_slice((ROOT / rel).read_text(encoding="utf-8"))
            for tok in tokens:
                self.assertIn(tok, prod, f"Expected safety guard {tok!r} in {rel}")

    def test_zero_network_telemetry_host_leaks_and_json_rs_parity(self) -> None:
        for rel in MODULES:
            text = (ROOT / rel).read_text(encoding="utf-8")
            prod = _prod_slice(text)
            self.assertEqual(re.findall(r"https?://[^\s\"')>]+", prod), [], f"Unexpected URL in {rel}")
            for tok in FORBIDDEN_NET_TOKENS:
                self.assertIsNone(
                    re.search(rf"\b{re.escape(tok)}\b", prod, re.IGNORECASE),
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
