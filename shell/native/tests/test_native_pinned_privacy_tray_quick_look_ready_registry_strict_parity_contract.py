#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract test for 5 native shell modules:
- shell/native/src/pinned.rs
- shell/native/src/privacy_tray.rs
- shell/native/src/quick_look.rs
- shell/native/src/ready.rs
- shell/native/src/registry.rs

Verifies offline boundary guards, bounded path/input/session caps,
O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY opens, non-directory ancestor
refusal, BiDi spoof stripping, zero unsafe code, and zero network imports.
Zero network, zero QEMU.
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
    "pinned.rs",
    "privacy_tray.rs",
    "quick_look.rs",
    "ready.rs",
    "registry.rs",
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


class NativePinnedPrivacyTrayQuickLookReadyRegistryStrictParityTests(unittest.TestCase):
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

    def test_pinned_and_ready_strict_boundary_guards(self) -> None:
        pi = (SRC / "pinned.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_PINNED_APPS: usize = 12;",
            "pub const MAX_PINNED_INPUT_BYTES: usize = 8 * 1024;",
            "value.chars().any(|c| c.is_control())",
            "if out.len() >= MAX_PINNED_APPS",
        ):
            self.assertIn(tok, pi, f"pinned.rs missing {tok!r}")

        rd = (SRC / "ready.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_READY_MODE_BYTES: usize = 128;",
            "fn is_unsafe_ready_char(ch: char) -> bool",
            r"'\u{202A}'..='\u{202E}'",
            r"'\u{2066}'..='\u{2069}'",
        ):
            self.assertIn(tok, rd, f"ready.rs missing {tok!r}")

    def test_privacy_tray_and_quick_look_strict_path_and_open_guards(self) -> None:
        pt = (SRC / "privacy_tray.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_PRIVACY_PATH_BYTES: usize = 4096;",
            "pub const MAX_SESSIONS_PER_CHANNEL: usize = 32;",
            "raw.trim().is_empty()",
            "sessions.iter().take(MAX_SESSIONS_PER_CHANNEL)",
            "meta.file_type().is_symlink() || !meta.is_dir()",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
        ):
            self.assertIn(tok, pt, f"privacy_tray.rs missing {tok!r}")

        ql = (SRC / "quick_look.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_PREVIEW_PATH_BYTES: usize = 4096;",
            "const O_NOCTTY: i32 = 0o000400;",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
            "meta.file_type().is_symlink() || !meta.is_dir()",
            "s.trim().is_empty()",
            "path_str.trim().is_empty()",
        ):
            self.assertIn(tok, ql, f"quick_look.rs missing {tok!r}")

    def test_registry_strict_path_ancestor_and_bounded_open_guards(self) -> None:
        rg = (SRC / "registry.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_REGISTRY_PATH_BYTES: usize = 4096;",
            "s.trim().is_empty()",
            "s.chars().any(|c| c.is_control())",
            "meta.file_type().is_symlink() || !meta.is_dir()",
            "fn read_regular_text_bounded(path: &Path, max_bytes: u64) -> Option<String>",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
            "!fmeta.is_file() || fmeta.len() > max_bytes",
        ):
            self.assertIn(tok, rg, f"registry.rs missing {tok!r}")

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
