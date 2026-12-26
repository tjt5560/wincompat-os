#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline host-only safety/sanitization/panic-free contract test for the final
5 Rust modules in shell/native/src/:
  - shell/native/src/palette.rs
  - shell/native/src/personalize.rs
  - shell/native/src/settings.rs
  - shell/native/src/theme.rs
  - shell/native/src/wallpaper.rs

Also locks 100% (60/60) safety-contract coverage across all shell/native/src/**/*.rs
modules (with json.rs byte-identical parity checked against security/rust-verifier).

Runs strictly offline under HOME=/nonexistent with zero PYTHONPATH, zero
cargo build, zero QEMU, and zero network.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
MODULES = (
    "shell/native/src/palette.rs",
    "shell/native/src/personalize.rs",
    "shell/native/src/settings.rs",
    "shell/native/src/theme.rs",
    "shell/native/src/wallpaper.rs",
)

FORBIDDEN_NET_TOKENS = (
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "reqwest",
    "hyper",
    "ureq",
    "curl",
    "wget",
    "telemetry",
    "analytics",
)
FORBIDDEN_HOST_PATH_FRAGMENTS = (
    "/" + "workspace/wincompat-os",
    "/" + "home/box",
    "/" + "root/wcos",
    "C:\\" + "WCOS-VM",
)


def _strip_comments_and_strings(src: str) -> str:
    # Remove line comments and double-quoted string literals so keyword checks
    # inspect actual Rust code rather than docstrings/error text.
    out = re.sub(r"//.*", "", src)
    out = re.sub(r'"(?:\\.|[^"\\])*"', '""', out)
    return out


def _prod_slice(text: str) -> str:
    idx = text.find("#[cfg(test)]")
    return text[:idx] if idx != -1 else text


class PalettePersonalizeSettingsThemeWallpaperSafetyTests(unittest.TestCase):
    def test_spdx_zero_unsafe_zero_panics_and_zero_command_spawn(self) -> None:
        for rel in MODULES:
            p = ROOT / rel
            self.assertTrue(p.is_file(), f"Missing Rust module: {rel}")
            text = p.read_text(encoding="utf-8")
            header = "\n".join(text.splitlines()[:3])
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                header,
                f"Missing MPL-2.0 SPDX in {rel}",
            )

            prod = _prod_slice(text)
            code = _strip_comments_and_strings(prod)

            self.assertIsNone(
                re.search(r"\bunsafe\s*\{", code),
                f"unsafe block forbidden in {rel}",
            )
            self.assertIsNone(
                re.search(r"\bunsafe\s+fn\b", code),
                f"unsafe fn forbidden in {rel}",
            )
            self.assertIsNone(
                re.search(r"\.unwrap\s*\(", code),
                f".unwrap() forbidden in prod {rel}",
            )
            self.assertIsNone(
                re.search(r"\.expect\s*\(", code),
                f".expect() forbidden in prod {rel}",
            )
            self.assertIsNone(
                re.search(r"\b(?:panic!|todo!|unimplemented!)\s*\(", code),
                f"panic/todo/unimplemented macro forbidden in prod {rel}",
            )

            unreachable_hits = re.findall(r"\bunreachable!\s*\(", code)
            if rel == "shell/native/src/palette.rs":
                # Ratchet cap on the 2 guarded math-parser unreachable!() arms
                # (lines 391 and 497); may shrink to 0 once cleaned up.
                self.assertLessEqual(
                    len(unreachable_hits),
                    2,
                    f"New unreachable!() introduced in {rel}: {len(unreachable_hits)}",
                )
            else:
                self.assertEqual(
                    unreachable_hits,
                    [],
                    f"unreachable!() forbidden in prod {rel}",
                )

            cmds = re.findall(r"Command::new\s*\([^)]*\)", prod)
            self.assertEqual(cmds, [], f"Unexpected Command::new in {rel}: {cmds}")

    def test_path_input_sanitization_and_toctou_guards(self) -> None:
        expectations = {
            "shell/native/src/palette.rs": (
                "MAX_PALETTE_QUERY_BYTES",
                "MAX_PALETTE_RESULTS",
                "MAX_MATH_DEPTH",
                "MAX_RECENT_BYTES",
                "O_NOFOLLOW",
                "O_NONBLOCK",
                "O_CLOEXEC",
                "O_NOCTTY",
                "is_control",
                "ParentDir",
                '"/proc/"',
                "symlink_metadata",
                "clean(",
            ),
            "shell/native/src/personalize.rs": (
                "MAX_BOOT_ENTRIES_BYTES",
                "MAX_BOOT_ENTRIES_PATH_BYTES",
                "MAX_PERSONALIZE_MONITOR_DIM",
                "O_NOFOLLOW",
                "O_NONBLOCK",
                "O_CLOEXEC",
                "O_NOCTTY",
                "is_control",
                "ParentDir",
                '"/proc/"',
                "symlink_metadata",
                "clean(",
            ),
            "shell/native/src/settings.rs": (
                "MAX_SETTINGS_BYTES",
                "MAX_SETTINGS_PATH_BYTES",
                "MAX_KELVIN",
                "O_NOFOLLOW",
                "O_NONBLOCK",
                "O_CLOEXEC",
                "O_NOCTTY",
                "0o600",
                "is_control",
                "ParentDir",
                '"/proc/"',
                "symlink_metadata",
            ),
            "shell/native/src/theme.rs": (
                "MAX_THEME_PACK_BYTES",
                "MAX_THEME_PACK_PATH_BYTES",
                "O_NOFOLLOW",
                "O_NONBLOCK",
                "O_CLOEXEC",
                "O_NOCTTY",
                "is_control",
                "ParentDir",
                '"/proc/"',
                "symlink_metadata",
            ),
            "shell/native/src/wallpaper.rs": (
                "MAX_WALLPAPER_BYTES",
                "MAX_PATH_LEN",
                "O_NOFOLLOW",
                "O_NONBLOCK",
                "O_CLOEXEC",
                "O_NOCTTY",
                "is_control",
                "ParentDir",
                '"/proc/"',
                "symlink_metadata",
                "clean(",
            ),
        }
        for rel, tokens in expectations.items():
            prod = _prod_slice((ROOT / rel).read_text(encoding="utf-8"))
            for tok in tokens:
                self.assertIn(tok, prod, f"Expected safety guard {tok!r} in {rel}")

    def test_zero_network_telemetry_host_leaks_and_json_rs_parity(self) -> None:
        for rel in MODULES:
            text = (ROOT / rel).read_text(encoding="utf-8")
            prod = _prod_slice(text)
            self.assertEqual(
                re.findall(r"https?://[^\s\"')>]+", prod),
                [],
                f"Unexpected URL in {rel}",
            )
            code = _strip_comments_and_strings(prod)
            self.assertNotIn("std::net", code, f"std::net forbidden in {rel}")
            for tok in FORBIDDEN_NET_TOKENS:
                self.assertIsNone(
                    re.search(rf"\b{re.escape(tok)}\b", code, re.IGNORECASE),
                    f"Forbidden network/telemetry token {tok!r} in {rel}",
                )
            for frag in FORBIDDEN_HOST_PATH_FRAGMENTS:
                self.assertNotIn(frag, text, f"Host path leak {frag!r} in {rel}")

        self.assertEqual(
            (ROOT / "shell/native/src/json.rs").read_bytes(),
            (ROOT / "security/rust-verifier/src/json.rs").read_bytes(),
            "shell/native/src/json.rs must stay byte-identical to security/rust-verifier/src/json.rs",
        )

    def test_100_percent_shell_native_rs_safety_contract_coverage(self) -> None:
        src_root = ROOT / "shell/native/src"
        all_rs = sorted(
            str(p.relative_to(ROOT)) for p in src_root.rglob("*.rs")
        )
        self.assertGreaterEqual(len(all_rs), 60)

        safety_tests = sorted(
            (ROOT / "shell/native/tests").glob("test_*safety_contract.py")
        )
        combined = "\n".join(t.read_text(encoding="utf-8") for t in safety_tests)
        uncovered = [rel for rel in all_rs if rel not in combined]
        self.assertEqual(
            uncovered,
            [],
            f"Uncovered shell/native/src/**/*.rs modules: {uncovered}",
        )


if __name__ == "__main__":
    unittest.main()
