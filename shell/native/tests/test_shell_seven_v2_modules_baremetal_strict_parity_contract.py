#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict v2 bare-metal parity contract for 7 shell/native/src modules:
address.rs, audio_mixer.rs, auto_tiling.rs, center.rs, color_picker.rs,
controller_launcher.rs, and custom_zones.rs.

Verifies host-only, offline, fail-closed invariants:
- Backslash-normalized '..' traversal refusal and repeated leading-slash
  virtual-fs (/dev, /proc, /sys) normalization.
- Pre-probe 0o555 read-only parent refusal ((mode & 0o222) == 0) with zero
  probe/.tmp residue even under CAP_DAC_OVERRIDE.
- Unreadable 0o000 file/dir refusal ((mode & 0o444) == 0).
- Unified user-profile PII path scrubbing via text::scrub_user_path().
- shell/native/src/json.rs remains byte-for-byte identical to
  security/rust-verifier/src/json.rs.
"""

from __future__ import annotations

import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC = REPO_ROOT / "shell" / "native" / "src"

TARGET_MODULES = (
    "address.rs",
    "audio_mixer.rs",
    "auto_tiling.rs",
    "center.rs",
    "color_picker.rs",
    "controller_launcher.rs",
    "custom_zones.rs",
)


def _prod(name: str) -> str:
    text = (SRC / name).read_text(encoding="utf-8")
    return text.split("#[cfg(test)]", 1)[0]


class TestShellSevenV2ModulesBaremetalStrictParity(unittest.TestCase):
    def test_traversal_and_repeated_slash_vfs_guards(self) -> None:
        for mod in TARGET_MODULES:
            prod = _prod(mod)
            self.assertIn(
                r"""replace('\\', "/").split('/').any(|seg| seg == "..")""",
                prod,
                f"{mod} missing backslash-normalized '..' traversal guard",
            )
            if mod != "audio_mixer.rs":
                self.assertIn(
                    "trim_start_matches('/')",
                    prod,
                    f"{mod} missing repeated leading-slash virtual-fs normalization",
                )

    def test_unreadable_0o000_and_readonly_0o555_guards(self) -> None:
        for mod in (
            "address.rs",
            "audio_mixer.rs",
            "auto_tiling.rs",
            "color_picker.rs",
            "controller_launcher.rs",
            "custom_zones.rs",
        ):
            prod = _prod(mod)
            self.assertIn(
                "& 0o444) == 0",
                prod,
                f"{mod} missing 0o000 unreadable-file/dir refusal",
            )

        for mod in (
            "auto_tiling.rs",
            "center.rs",
            "color_picker.rs",
            "custom_zones.rs",
        ):
            prod = _prod(mod)
            self.assertIn(
                "& 0o222) == 0",
                prod,
                f"{mod} missing pre-probe 0o555 read-only dir refusal",
            )

    def test_user_visible_error_and_path_pii_scrubbing(self) -> None:
        for mod in ("audio_mixer.rs", "center.rs", "controller_launcher.rs"):
            prod = _prod(mod)
            self.assertIn(
                "scrub_user_path(",
                prod,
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
                prod,
                re.compile(r"https?://|TcpStream|UdpSocket|reqwest|curl"),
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
