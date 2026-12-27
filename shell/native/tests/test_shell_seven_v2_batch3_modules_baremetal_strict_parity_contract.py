#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict v2 bare-metal parity contract for 7 shell/native/src modules (batch 3):
batch_rename.rs, files_tabs_archive.rs, fsops.rs, quick_look.rs, ready.rs,
search_provider.rs, and setup_migration.rs.

Verifies host-only, offline, fail-closed invariants:
- Backslash-normalized '..' traversal refusal and repeated leading-slash
  virtual-fs (/dev, /proc, /sys) normalization across all 7 modules.
- Unreadable 0o000 file refusal ((mode & 0o444) == 0) across
  files_tabs_archive.rs, fsops.rs, quick_look.rs, search_provider.rs, and
  setup_migration.rs.
- Pre-probe 0o555 read-only parent refusal ((mode & 0o222) == 0) across
  batch_rename.rs, fsops.rs, ready.rs, and setup_migration.rs.
- Unified user-profile PII path scrubbing in batch_rename.rs, fsops.rs, and
  setup_migration.rs (including /mnt/ and Windows Users prefixes).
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
    "batch_rename.rs",
    "files_tabs_archive.rs",
    "fsops.rs",
    "quick_look.rs",
    "ready.rs",
    "search_provider.rs",
    "setup_migration.rs",
)


def _prod(name: str) -> str:
    text = (SRC / name).read_text(encoding="utf-8")
    return text.split("#[cfg(test)]", 1)[0]


class TestShellSevenV2Batch3BaremetalStrictParity(unittest.TestCase):
    def test_traversal_and_repeated_slash_vfs_guards(self) -> None:
        for mod in TARGET_MODULES:
            prod = _prod(mod)
            compact = re.sub(r"\s+", "", prod)
            self.assertIn(
                r"""replace('\\',"/").split('/').any(|seg|seg=="..")""",
                compact,
                f"{mod} missing backslash-normalized '..' traversal guard",
            )
            self.assertIn(
                "trim_start_matches('/')",
                prod,
                f"{mod} missing repeated leading-slash virtual-fs normalization",
            )

    def test_unreadable_0o000_and_readonly_0o555_guards(self) -> None:
        for mod in (
            "files_tabs_archive.rs",
            "fsops.rs",
            "quick_look.rs",
            "search_provider.rs",
            "setup_migration.rs",
        ):
            self.assertIn(
                "& 0o444) == 0",
                _prod(mod),
                f"{mod} missing 0o000 unreadable-file refusal",
            )

        for mod in ("batch_rename.rs", "fsops.rs", "ready.rs", "setup_migration.rs"):
            self.assertIn(
                "& 0o222) == 0",
                _prod(mod),
                f"{mod} missing pre-probe 0o555 read-only dir refusal",
            )

    def test_pii_scrubbing_coverage(self) -> None:
        for mod in ("batch_rename.rs", "fsops.rs", "setup_migration.rs"):
            self.assertIn(
                "scrub_user_path(",
                _prod(mod),
                f"{mod} missing scrub_user_path() PII scrubber",
            )
        setup_prod = _prod("setup_migration.rs")
        setup_scrub = setup_prod.split("fn scrub_user_path(", 1)[1].split("\n}", 1)[0]
        self.assertIn("crate::text::scrub_user_path(raw)", setup_scrub)
        self.assertIn('crate::text::scrub_root_path(&out, "/<user-dir>")', setup_scrub)
        shared_scrub = _prod("text.rs").split("pub fn scrub_user_path(", 1)[1].split("\n}", 1)[0]
        for tok in ('"/run/media/"', '"/media/"', '"/mnt/"', '"/Users/"', r'"C:\\Users\\"'):
            self.assertIn(
                tok, shared_scrub, f"text.rs missing {tok} PII scrub coverage"
            )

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
