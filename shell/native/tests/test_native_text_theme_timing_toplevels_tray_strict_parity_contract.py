#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract test for 5 native shell modules:
- shell/native/src/text.rs
- shell/native/src/theme.rs
- shell/native/src/timing.rs
- shell/native/src/toplevels.rs
- shell/native/src/tray.rs

Verifies offline boundary caps, Unicode separator/BiDi stripping, TOCTOU-safe
O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC|O_NOCTTY theme-pack opens, Wayland fd ERR/NVAL
and payload-size guards, tray control-char refusal, zero unsafe code, and zero
network imports. Zero network, zero QEMU.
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
    "text.rs",
    "theme.rs",
    "timing.rs",
    "toplevels.rs",
    "tray.rs",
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


class NativeTextThemeTimingToplevelsTrayStrictParityTests(unittest.TestCase):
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

    def test_text_and_timing_strict_scan_and_separator_guards(self) -> None:
        tx = (SRC / "text.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_CLEAN_CHARS: usize = 4096;",
            "let max_chars = max_chars.min(MAX_CLEAN_CHARS);",
            r"'\u{2028}'..='\u{2029}'",
        ):
            self.assertIn(tok, tx, f"text.rs missing {tok!r}")

        ti = (SRC / "timing.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_SURFACE_INPUT_BYTES: usize = 256;",
            "raw.is_char_boundary(end)",
            "out.trim_start_matches('.')",
        ):
            self.assertIn(tok, ti, f"timing.rs missing {tok!r}")

    def test_theme_pack_strict_path_and_toctou_open_guards(self) -> None:
        th = (SRC / "theme.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_THEME_PACK_PATH_BYTES: usize = 4096;",
            r"s.trim().is_empty() || s.contains('\0') || s.chars().any(|c| c.is_control())",
            "meta.file_type().is_symlink() || !meta.is_dir()",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
            "!fmeta.is_file() || fmeta.len() > MAX_THEME_PACK_BYTES",
            r"if raw.contains('\0')",
        ):
            self.assertIn(tok, th, f"theme.rs missing {tok!r}")

    def test_toplevels_and_tray_strict_payload_and_control_guards(self) -> None:
        tl = (SRC / "toplevels.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_TOPLEVEL_TEXT_BYTES: usize = 4096;",
            "pub const MAX_TOPLEVEL_STATE_BYTES: usize = 256;",
            "glib::IOCondition::HUP | glib::IOCondition::ERR | glib::IOCondition::NVAL",
            "bound_utf8_prefix(&title, MAX_TOPLEVEL_TEXT_BYTES)",
        ):
            self.assertIn(tok, tl, f"toplevels.rs missing {tok!r}")

        tr = (SRC / "tray.rs").read_text(encoding="utf-8")
        for tok in (
            "title.trim().is_empty()",
            "time_text.chars().any(|c| c.is_control())",
        ):
            self.assertIn(tok, tr, f"tray.rs missing {tok!r}")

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
