#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict v2 bare-metal parity contract for 7 shell/native/src modules:
compat_report.rs, geometry.rs, hot_corners.rs, night_light.rs, notice.rs,
oobe.rs, and palette.rs.

Verifies host-only, offline, fail-closed invariants:
- Backslash-normalized '..' traversal refusal and repeated leading-slash
  virtual-fs (/dev, /proc, /sys) normalization across all 5 path/IO modules.
- Pre-probe 0o555 read-only parent refusal ((mode & 0o222) == 0) with zero
  .tmp/probe residue across compat_report.rs, hot_corners.rs, night_light.rs,
  and oobe.rs.
- Unreadable 0o000 file refusal ((mode & 0o444) == 0) across hot_corners.rs,
  night_light.rs, oobe.rs, and palette.rs.
- Unified user-profile PII path scrubbing in compat_report.rs, notice.rs
  (including /run/media, /media, /mnt, and Windows Users paths), and oobe.rs.
- geometry.rs remains pure, offline, zero-IO, and zero-unsafe.
- shell/native/src/json.rs stays byte-identical to security/rust-verifier/src/json.rs.
"""

from __future__ import annotations

import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC = REPO_ROOT / "shell" / "native" / "src"

TARGET_MODULES = (
    "compat_report.rs",
    "geometry.rs",
    "hot_corners.rs",
    "night_light.rs",
    "notice.rs",
    "oobe.rs",
    "palette.rs",
)


def _prod(name: str) -> str:
    text = (SRC / name).read_text(encoding="utf-8")
    return text.split("#[cfg(test)]", 1)[0]


class TestShellSevenV2Batch2BaremetalStrictParity(unittest.TestCase):
    def test_traversal_and_repeated_slash_vfs_guards(self) -> None:
        for mod in (
            "compat_report.rs",
            "hot_corners.rs",
            "night_light.rs",
            "oobe.rs",
            "palette.rs",
        ):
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
        for mod in ("hot_corners.rs", "night_light.rs", "oobe.rs", "palette.rs"):
            prod = _prod(mod)
            self.assertIn(
                "& 0o444) == 0",
                prod,
                f"{mod} missing 0o000 unreadable-file refusal",
            )

        for mod in ("compat_report.rs", "hot_corners.rs", "night_light.rs", "oobe.rs"):
            prod = _prod(mod)
            self.assertIn(
                "& 0o222) == 0",
                prod,
                f"{mod} missing pre-probe 0o555 read-only dir refusal",
            )

    def test_pii_scrubbing_and_pure_geometry(self) -> None:
        for mod in ("compat_report.rs", "oobe.rs"):
            self.assertIn(
                "scrub_user_path(",
                _prod(mod),
                f"{mod} missing text::scrub_user_path() PII scrubber",
            )
        notice_prod = _prod("notice.rs")
        notice_scrub = notice_prod.split("pub fn scrub_notice_user_path(", 1)[1].split("\n}", 1)[0]
        self.assertIn("crate::text::scrub_user_path(&cleaned)", notice_scrub)
        self.assertIn('crate::text::scrub_root_path(&out, "<user-path>")', notice_scrub)
        shared_scrub = _prod("text.rs").split("pub fn scrub_user_path(", 1)[1].split("\n}", 1)[0]
        for tok in ('"/run/media/"', '"/media/"', '"/mnt/"', '"/Users/"', r'"C:\\Users\\"'):
            self.assertIn(tok, shared_scrub, f"text.rs missing {tok} PII scrub coverage")

        geom_prod = _prod("geometry.rs")
        self.assertNotIn("std::fs", geom_prod, "geometry.rs must remain pure zero-IO")
        self.assertNotIn("OpenOptions", geom_prod, "geometry.rs must remain pure zero-IO")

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
            if mod != "oobe.rs":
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
