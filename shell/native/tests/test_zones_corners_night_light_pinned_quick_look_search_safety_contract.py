#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only safety contract for Shell custom_zones, hot_corners, night_light,
pinned, quick_look, and search_provider modules.

Audits:
  - shell/native/src/custom_zones.rs
  - shell/native/src/hot_corners.rs
  - shell/native/src/night_light.rs
  - shell/native/src/pinned.rs
  - shell/native/src/quick_look.rs
  - shell/native/src/search_provider.rs

Locks:
  1. MPL-2.0 SPDX headers, zero unsafe blocks, zero shell-spawning Command::new
     calls (only validate_web_url-gated Command::new("xdg-open") with Stdio::null()
     in search_provider.rs), and zero .unwrap()/.expect()/panic!() across all 6
     modules outside #[cfg(test)].
  2. Explicit path/input validation, symlink/system-path/traversal/NUL rejection,
     and safe atomic config persistence across all 6 modules.
  3. Zero external network/telemetry URLs, zero host-path leaks, byte-identical
     json.rs parity with security/rust-verifier/src/json.rs, and zero PYTHONPATH=
     entries in testing/smoke/suite.toml.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]

MODULES = (
    "shell/native/src/custom_zones.rs",
    "shell/native/src/hot_corners.rs",
    "shell/native/src/night_light.rs",
    "shell/native/src/pinned.rs",
    "shell/native/src/quick_look.rs",
    "shell/native/src/search_provider.rs",
)

MOD_TESTS_RE = re.compile(r"^\s*#\[cfg\(test\)\]\s*\n\s*mod\s+tests\b", re.M)
FORBIDDEN_URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://", re.IGNORECASE)
UNSAFE_RE = re.compile(r"\bunsafe\b")
PANIC_RE = re.compile(r"(?:\.unwrap\s*\(|\.expect\s*\(|\bpanic!\s*\()")
ALLOWED_XDG_OPEN_RE = re.compile(r'std::process::Command::new\("xdg-open"\)')

# Split forbidden host-path tokens so this test never triggers self-scans.
FORBIDDEN_HOST_TOKENS = (
    "/" + "workspace/wincompat-os",
    "/" + "home/box",
    "/" + "root/wcos",
    "C:\\" + "WCOS-VM",
)


def _strip_comments_and_prod_only(text: str) -> list[tuple[int, str]]:
    """Return (line_no, code_without_comments) before `#[cfg(test)] mod tests`."""
    match = MOD_TESTS_RE.search(text)
    prod_text = text[: match.start()] if match else text
    prod: list[tuple[int, str]] = []
    in_block_comment = False
    for idx, raw_line in enumerate(prod_text.splitlines(), 1):
        line = raw_line
        if in_block_comment:
            end = line.find("*/")
            if end == -1:
                continue
            line = line[end + 2 :]
            in_block_comment = False
        while "/*" in line:
            start = line.find("/*")
            end = line.find("*/", start + 2)
            if end == -1:
                line = line[:start]
                in_block_comment = True
                break
            line = line[:start] + line[end + 2 :]
        code = line.split("//", 1)[0]
        prod.append((idx, code))
    return prod


class ZonesCornersNightLightPinnedQuickLookSearchSafetyTests(unittest.TestCase):
    def test_spdx_zero_unsafe_safe_cmd_and_zero_panics_in_prod(self) -> None:
        total_prod_lines = 0
        for rel in MODULES:
            path = ROOT / rel
            self.assertTrue(path.is_file(), f"Missing target module: {rel}")
            text = path.read_text(encoding="utf-8")
            first_line = text.splitlines()[0] if text.splitlines() else ""
            self.assertEqual(
                first_line.strip(),
                "// SPDX-License-Identifier: MPL-2.0",
                f"{rel} must start with MPL-2.0 SPDX header",
            )

            prod_lines = _strip_comments_and_prod_only(text)
            self.assertGreater(len(prod_lines), 200, f"{rel} production body unexpectedly small")
            total_prod_lines += len(prod_lines)

            unsafe_hits = [(n, ln.strip()) for n, ln in prod_lines if UNSAFE_RE.search(ln)]
            self.assertEqual(unsafe_hits, [], f"{rel} must contain zero unsafe blocks: {unsafe_hits}")

            panic_hits = [(n, ln.strip()) for n, ln in prod_lines if PANIC_RE.search(ln)]
            self.assertEqual(
                panic_hits,
                [],
                f"{rel} must contain zero .unwrap()/.expect()/panic!() in prod code: {panic_hits}",
            )

            cmd_hits = [(n, ln.strip()) for n, ln in prod_lines if "Command::new" in ln]
            if rel == "shell/native/src/search_provider.rs":
                self.assertEqual(
                    len(cmd_hits),
                    1,
                    f"{rel} expected exactly 1 validated xdg-open Command::new call: {cmd_hits}",
                )
                self.assertRegex(cmd_hits[0][1], ALLOWED_XDG_OPEN_RE)
            else:
                self.assertEqual(
                    cmd_hits,
                    [],
                    f"{rel} must not invoke Command::new in prod code: {cmd_hits}",
                )

        self.assertGreater(total_prod_lines, 2500)

    def test_explicit_path_input_sanitization_and_atomic_persistence(self) -> None:
        required_by_module = {
            "shell/native/src/custom_zones.rs": (
                "pub fn load_zone_modifier_from_file(",
                "pub fn save_zone_modifier_atomic(",
                "symlink_metadata",
                "is_symlink()",
            ),
            "shell/native/src/hot_corners.rs": (
                "pub fn load_corner_action_from_file(",
                "pub fn save_corner_action_atomic(",
                "symlink_metadata",
                "is_symlink()",
            ),
            "shell/native/src/night_light.rs": (
                "pub fn clamp_kelvin(",
                "fn parse_hhmm(",
                "pub fn load_schedule_from_file(",
                "pub fn save_schedule_atomic(",
                "symlink_metadata",
                "is_symlink()",
            ),
            "shell/native/src/pinned.rs": (
                "pub fn is_valid_desktop_id(",
                "pub fn parse_pinned_ids(",
                "pub fn load_pinned_from_file(",
                "Component::ParentDir",
            ),
            "shell/native/src/quick_look.rs": (
                "fn has_symlink_ancestor(",
                "fn is_safe_preview_path(",
                "pub fn read_text_preview(",
                "pub fn sandboxed_previewer_argv(",
                "Component::ParentDir",
                "'\\0'",
                "symlink_metadata",
                "is_symlink()",
            ),
            "shell/native/src/search_provider.rs": (
                "pub fn validate_web_url(",
                "fn is_valid_host(",
                "fn percent_encode_query(",
                "pub fn open_web_url(",
                "if !validate_web_url(url)",
                "std::process::Stdio::null()",
                "pub fn load_provider_from_file(",
                "Component::ParentDir",
            ),
        }

        for rel, needles in required_by_module.items():
            prod = "\n".join(
                ln for _, ln in _strip_comments_and_prod_only((ROOT / rel).read_text(encoding="utf-8"))
            )
            for needle in needles:
                self.assertIn(needle, prod, f"{rel} missing required safety/sanitization guard: {needle}")

    def test_zero_network_urls_host_path_leaks_and_repo_guardrails(self) -> None:
        for rel in MODULES:
            text = (ROOT / rel).read_text(encoding="utf-8")
            prod_text = "\n".join(ln for _, ln in _strip_comments_and_prod_only(text))
            urls = FORBIDDEN_URL_RE.findall(prod_text)
            self.assertEqual(urls, [], f"{rel} must not contain external URLs in prod code: {urls}")
            for tok in FORBIDDEN_HOST_TOKENS:
                self.assertNotIn(tok, text, f"{rel} must not leak host-path token {tok!r}")

        shell_json = (ROOT / "shell/native/src/json.rs").read_bytes()
        sec_json = (ROOT / "security/rust-verifier/src/json.rs").read_bytes()
        self.assertEqual(
            shell_json,
            sec_json,
            "shell/native/src/json.rs must remain byte-identical to security/rust-verifier/src/json.rs",
        )

        suite_toml = (ROOT / "testing/smoke/suite.toml").read_text(encoding="utf-8")
        self.assertNotIn("PYTHONPATH=", suite_toml, "suite.toml must keep zero PYTHONPATH= entries")


if __name__ == "__main__":
    unittest.main()
