#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict v2 bare-metal parity contract for 7 shell/native/src modules (batch 8):
registry.rs, scroll.rs, search_provider.rs, security_panel.rs,
security_status.rs, settings.rs, and setup_migration.rs.

Verifies host-only, offline, fail-closed invariants:
- Backslash-normalized '..' traversal refusal and repeated leading-slash
  virtual-fs (/dev, /proc, /sys) normalization across all 5 IO modules
  (registry.rs, search_provider.rs, security_panel.rs, settings.rs,
  setup_migration.rs).
- Unreadable 0o000 file refusal ((mode & 0o444) == 0) across all 5 IO modules.
- Pre-probe 0o555 read-only parent refusal ((mode & 0o222) == 0) across all 3
  writer/probe modules (registry.rs, settings.rs, setup_migration.rs).
- scroll.rs and security_status.rs remain pure zero-IO, offline, zero-unsafe.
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
    "registry.rs",
    "scroll.rs",
    "search_provider.rs",
    "security_panel.rs",
    "security_status.rs",
    "settings.rs",
    "setup_migration.rs",
)

IO_MODULES = (
    "registry.rs",
    "search_provider.rs",
    "security_panel.rs",
    "settings.rs",
    "setup_migration.rs",
)


def _prod(name: str) -> str:
    text = (SRC / name).read_text(encoding="utf-8")
    return text.split("#[cfg(test)]", 1)[0]


class TestShellSevenV2Batch8BaremetalStrictParity(unittest.TestCase):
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
        for mod in IO_MODULES:
            self.assertIn(
                "& 0o444) == 0",
                _prod(mod),
                f"{mod} missing 0o000 unreadable-file refusal",
            )

        for mod in ("registry.rs", "settings.rs", "setup_migration.rs"):
            self.assertIn(
                "& 0o222) == 0",
                _prod(mod),
                f"{mod} missing pre-probe 0o555 read-only dir refusal",
            )

    def test_pure_zero_io_modules(self) -> None:
        for mod in ("scroll.rs", "security_status.rs"):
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
                re.compile(r"\bunsafe\b"),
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
