#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract test for 5 native shell modules:
- shell/native/src/night_light.rs
- shell/native/src/notice.rs
- shell/native/src/oobe.rs
- shell/native/src/personalize.rs
- shell/native/src/phone_link_ui.rs

Verifies offline boundary guards, bounded path/schedule/notice/JSON caps,
O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY opens, non-directory ancestor
refusal, zero unsafe code, and zero network imports. Zero network, zero QEMU.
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
    "night_light.rs",
    "notice.rs",
    "oobe.rs",
    "personalize.rs",
    "phone_link_ui.rs",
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


class NativeNightLightNoticeOobePersonalizePhoneLinkStrictParityTests(unittest.TestCase):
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

    def test_night_light_and_notice_strict_boundary_guards(self) -> None:
        nl = (SRC / "night_light.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_SCHEDULE_SETTING_BYTES: usize = 32;",
            "pub const MAX_MINUTE_OF_DAY: u16 = 1440;",
            "c.is_control() || c.is_whitespace()",
            "if trimmed.is_empty()",
        ):
            self.assertIn(tok, nl, f"night_light.rs missing {tok!r}")

        no = (SRC / "notice.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_WAITING: usize = 8;",
            "pub const MAX_NOTICE_LINES: usize = 16;",
            "pub const MAX_NOTICE_ACTIONS: usize = 8;",
            "pub const MAX_NOTICE_TEXT_BYTES: usize = 512;",
            "fn is_unsafe_notice_char(ch: char) -> bool",
            r"'\u{202A}'..='\u{202E}'",
            r"'\u{2066}'..='\u{2069}'",
        ):
            self.assertIn(tok, no, f"notice.rs missing {tok!r}")

    def test_oobe_and_personalize_strict_path_and_atomic_io_guards(self) -> None:
        oo = (SRC / "oobe.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_OOBE_PATH_BYTES: usize = 4096;",
            "const O_NOCTTY: i32 = 0x100;",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
            "O_NOFOLLOW | O_CLOEXEC | O_NOCTTY",
            "fn has_symlink_ancestor(path: &Path) -> bool",
            "meta.file_type().is_symlink() || !meta.is_dir()",
            "s.trim().is_empty()",
        ):
            self.assertIn(tok, oo, f"oobe.rs missing {tok!r}")

        pe = (SRC / "personalize.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_BOOT_ENTRIES_PATH_BYTES: usize = 4096;",
            "s.trim().is_empty()",
            "s.chars().any(|c| c.is_control())",
            "meta.file_type().is_symlink() || !meta.is_dir()",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
            "!fmeta.is_file() || (fmeta.len() as usize) > MAX_BOOT_ENTRIES_BYTES",
        ):
            self.assertIn(tok, pe, f"personalize.rs missing {tok!r}")

    def test_phone_link_ui_strict_lan_ipv6_path_and_json_guards(self) -> None:
        pl = (SRC / "phone_link_ui.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_PHONE_LINK_PATH_BYTES: usize = 4096;",
            "addr.len() > MAX_BIND_ADDR_BYTES",
            "addr.chars().any(|c| c.is_control())",
            's.matches("::").count()',
            "(double_colons == 0 && groups.len() != 8) || groups.len() > 8",
            "meta.file_type().is_symlink() || !meta.is_dir()",
            "raw.trim().is_empty() || raw.len() > MAX_PHONE_LINK_JSON_BYTES",
            ".filter(|&p| p > 0)",
        ):
            self.assertIn(tok, pl, f"phone_link_ui.rs missing {tok!r}")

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
