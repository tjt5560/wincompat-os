#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict v2 bare-metal parity contract for 7 shell/native/src modules (batch 6):
fsops.rs, hwcheck.rs, install_handoff.rs, launch.rs, local_files.rs,
night_light.rs, and oobe.rs.

Verifies host-only, offline, fail-closed invariants:
- Backslash-normalized '..' traversal refusal and repeated leading-slash
  virtual-fs (/dev, /proc, /sys) normalization across all 7 modules.
- Unreadable 0o000 file refusal ((mode & 0o444) == 0) across all 6 file-reading
  modules (fsops.rs, hwcheck.rs, launch.rs, local_files.rs, night_light.rs,
  oobe.rs).
- Pre-probe 0o555 read-only parent refusal ((mode & 0o222) == 0) across all 4
  writer modules (fsops.rs, install_handoff.rs, night_light.rs, oobe.rs).
- Unified user-profile PII path scrubbing via text::scrub_user_path() across
  fsops.rs, hwcheck.rs, install_handoff.rs, launch.rs, and oobe.rs.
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
    "fsops.rs",
    "hwcheck.rs",
    "install_handoff.rs",
    "launch.rs",
    "local_files.rs",
    "night_light.rs",
    "oobe.rs",
)


def _prod(name: str) -> str:
    text = (SRC / name).read_text(encoding="utf-8")
    return text.split("#[cfg(test)]", 1)[0]


class TestShellSevenV2Batch6BaremetalStrictParity(unittest.TestCase):
    def test_traversal_and_repeated_slash_vfs_guards(self) -> None:
        for mod in TARGET_MODULES:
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
        for mod in (
            "fsops.rs",
            "hwcheck.rs",
            "launch.rs",
            "local_files.rs",
            "night_light.rs",
            "oobe.rs",
        ):
            self.assertIn(
                "& 0o444) == 0",
                _prod(mod),
                f"{mod} missing 0o000 unreadable-file refusal",
            )

        for mod in ("fsops.rs", "install_handoff.rs", "night_light.rs", "oobe.rs"):
            self.assertIn(
                "& 0o222) == 0",
                _prod(mod),
                f"{mod} missing pre-probe 0o555 read-only dir refusal",
            )

    def test_pii_scrubbing_guards(self) -> None:
        for mod in (
            "fsops.rs",
            "hwcheck.rs",
            "install_handoff.rs",
            "launch.rs",
            "oobe.rs",
        ):
            self.assertIn(
                "scrub_user_path(",
                _prod(mod),
                f"{mod} missing text::scrub_user_path() PII scrubber",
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
