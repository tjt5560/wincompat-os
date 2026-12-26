#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict v2 bare-metal parity contract for the final 8 shell/native/src modules
(batch 10 closure): toplevels.rs, tray.rs, tray_flyout.rs, virtual_desktops.rs,
wallpaper.rs, bin/wcos-explorer.rs, window_overview.rs, and windows.rs.

Verifies host-only, offline, fail-closed invariants:
- Backslash-normalized '..' traversal refusal and repeated leading-slash
  virtual-fs (/dev, /proc, /sys) normalization across all 5 IO modules
  (virtual_desktops.rs, wallpaper.rs, bin/wcos-explorer.rs, window_overview.rs,
  windows.rs).
- Unreadable 0o000 file/dir refusal ((mode & 0o444) == 0) across reader modules
  (wallpaper.rs, bin/wcos-explorer.rs, windows.rs).
- Pre-probe 0o555 read-only parent refusal ((mode & 0o222) == 0 / != 0) across
  writable-dir modules (virtual_desktops.rs, bin/wcos-explorer.rs,
  window_overview.rs).
- Pure zero-IO invariants for toplevels.rs, tray.rs, and tray_flyout.rs.
- Zero unsafe blocks, zero network imports, and shell/native/src/json.rs
  byte-identical to security/rust-verifier/src/json.rs.
"""

from __future__ import annotations

import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC = REPO_ROOT / "shell" / "native" / "src"

TARGET_MODULES = (
    "toplevels.rs",
    "tray.rs",
    "tray_flyout.rs",
    "virtual_desktops.rs",
    "wallpaper.rs",
    "bin/wcos-explorer.rs",
    "window_overview.rs",
    "windows.rs",
)

IO_MODULES = (
    "virtual_desktops.rs",
    "wallpaper.rs",
    "bin/wcos-explorer.rs",
    "window_overview.rs",
    "windows.rs",
)


def _prod(rel: str) -> str:
    text = (SRC / rel).read_text(encoding="utf-8")
    return text.split("#[cfg(test)]", 1)[0]


class TestShellEightV2Batch10BaremetalStrictParity(unittest.TestCase):
    def test_traversal_and_repeated_slash_vfs_guards(self) -> None:
        for mod in IO_MODULES:
            prod = _prod(mod)
            compact = re.sub(r"\s+", "", prod)
            self.assertIn(
                r"""replace('\\',"/")""",
                compact,
                f"{mod} missing backslash-normalized '..' traversal guard",
            )
            self.assertIn(
                "trim_start_matches('/')",
                prod,
                f"{mod} missing repeated leading-slash virtual-fs normalization",
            )

    def test_unreadable_0o000_and_readonly_0o555_guards(self) -> None:
        for mod in ("wallpaper.rs", "bin/wcos-explorer.rs", "windows.rs"):
            self.assertIn(
                "& 0o444) == 0",
                _prod(mod),
                f"{mod} missing 0o000 unreadable refusal",
            )

        for mod in ("virtual_desktops.rs", "window_overview.rs"):
            self.assertIn(
                "& 0o222) == 0",
                _prod(mod),
                f"{mod} missing pre-probe 0o555 read-only dir refusal",
            )
        self.assertIn(
            "& 0o222) != 0",
            _prod("bin/wcos-explorer.rs"),
            "bin/wcos-explorer.rs missing writable 0o222 mode check",
        )

    def test_pure_zero_io_modules(self) -> None:
        for mod in ("toplevels.rs", "tray.rs", "tray_flyout.rs"):
            prod = _prod(mod)
            self.assertNotIn("std::fs", prod, f"{mod} must remain pure zero-IO")
            self.assertNotIn("OpenOptions", prod, f"{mod} must remain pure zero-IO")

    def test_offline_no_unsafe_and_json_rs_byte_identical(self) -> None:
        for mod in TARGET_MODULES:
            prod = _prod(mod)
            code_only = "\n".join(
                ln for ln in prod.splitlines() if not ln.lstrip().startswith("//")
            )
            self.assertNotRegex(
                code_only,
                re.compile(r"\bunsafe\s*(\{|fn\b|impl\b|trait\b)"),
                f"{mod} must not contain unsafe blocks",
            )
            self.assertNotRegex(
                code_only,
                re.compile(r"TcpStream|UdpSocket|reqwest|curl"),
                f"{mod} must remain strictly offline",
            )
        shell_json = (SRC / "json.rs").read_bytes()
        sec_json = (
            REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs"
        ).read_bytes()
        self.assertEqual(
            shell_json,
            sec_json,
            "shell/native/src/json.rs must stay byte-identical to security/rust-verifier/src/json.rs",
        )


if __name__ == "__main__":
    unittest.main()
