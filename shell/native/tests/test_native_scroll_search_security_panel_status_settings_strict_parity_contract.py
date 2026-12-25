#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract test for 5 native shell modules:
- shell/native/src/scroll.rs
- shell/native/src/search_provider.rs
- shell/native/src/security_panel.rs
- shell/native/src/security_status.rs
- shell/native/src/settings.rs

Verifies offline boundary guards, BiDi/control-char sanitization, bounded
D-Bus string arrays, path length/ancestor/TOCTOU O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC|O_NOCTTY
opens, zero unsafe code, and zero network imports. Zero network, zero QEMU.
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
    "scroll.rs",
    "search_provider.rs",
    "security_panel.rs",
    "security_status.rs",
    "settings.rs",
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


class NativeScrollSearchSecurityPanelStatusSettingsStrictParityTests(unittest.TestCase):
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

    def test_scroll_and_search_provider_strict_boundary_guards(self) -> None:
        sc = (SRC / "scroll.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_SURFACE_LABEL_BYTES: usize = 64;",
            "pub fn sanitize_surface_name(surface: &str) -> String",
            r"'\u{202A}'..='\u{202E}'",
            "summary.format_line(&safe_surface)",
        ):
            self.assertIn(tok, sc, f"scroll.rs missing {tok!r}")

        sp = (SRC / "search_provider.rs").read_text(encoding="utf-8")
        for tok in (
            "raw.len() > MAX_CUSTOM_TEMPLATE_LEN + 16",
            "raw.chars().any(|c| c.is_control())",
            "port_ok && is_valid_host(host)",
        ):
            self.assertIn(tok, sp, f"search_provider.rs missing {tok!r}")

    def test_security_panel_and_security_status_strict_boundary_guards(self) -> None:
        secp = (SRC / "security_panel.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_SNAPSHOT_PATH_BYTES: usize = 4096;",
            "s.trim().is_empty()",
            "meta.file_type().is_symlink() || !meta.is_dir()",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
        ):
            self.assertIn(tok, secp, f"security_panel.rs missing {tok!r}")

        secs = (SRC / "security_status.rs").read_text(encoding="utf-8")
        for tok in (
            'v.type_().as_str() != "as" || v.n_children() > MAX_NAMES',
            "if formats.len() > MAX_NAMES",
            "clean(&f, 64)",
        ):
            self.assertIn(tok, secs, f"security_status.rs missing {tok!r}")

    def test_settings_strict_path_toctou_and_atomic_write_guards(self) -> None:
        st = (SRC / "settings.rs").read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_SETTINGS_PATH_BYTES: usize = 4096;",
            r"text.len() > MAX_SETTINGS_BYTES || text.contains('\0')",
            r"s.trim().is_empty() || s.contains('\0') || s.chars().any(|c| c.is_control())",
            "meta.file_type().is_symlink() || !meta.is_dir()",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
            "O_NOFOLLOW | O_CLOEXEC | O_NOCTTY",
            "!fmeta.is_file() || fmeta.len() as usize > MAX_SETTINGS_BYTES",
        ):
            self.assertIn(tok, st, f"settings.rs missing {tok!r}")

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
