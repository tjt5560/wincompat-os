#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only safety contract for Shell apps, audio_mixer, auto_tiling, capture,
clipboard, and color_picker modules.

Audits:
  - shell/native/src/apps.rs
  - shell/native/src/audio_mixer.rs
  - shell/native/src/auto_tiling.rs
  - shell/native/src/capture.rs
  - shell/native/src/clipboard.rs
  - shell/native/src/color_picker.rs

Locks:
  1. MPL-2.0 SPDX headers, zero unsafe blocks, zero Command::new shell/subprocess
     spawns, zero .unwrap()/panic!() across all 6 modules outside #[cfg(test)],
     zero .expect() in 5/6 modules, and strict ceiling + audited-pattern lock on
     the 2 internal Vec-invariant .expect() sites in auto_tiling.rs.
  2. Explicit path/input sanitization, argv-only command builders, secret/private-key
     clipboard filtering, and symlink/system-path/traversal/NUL rejection.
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
    "shell/native/src/apps.rs",
    "shell/native/src/audio_mixer.rs",
    "shell/native/src/auto_tiling.rs",
    "shell/native/src/capture.rs",
    "shell/native/src/clipboard.rs",
    "shell/native/src/color_picker.rs",
)

STRICT_ZERO_EXPECT_MODULES = (
    "shell/native/src/apps.rs",
    "shell/native/src/audio_mixer.rs",
    "shell/native/src/capture.rs",
    "shell/native/src/clipboard.rs",
    "shell/native/src/color_picker.rs",
)

MOD_TESTS_RE = re.compile(r"^\s*#\[cfg\(test\)\]\s*\n\s*mod\s+tests\b", re.M)
FORBIDDEN_URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://", re.IGNORECASE)
UNSAFE_RE = re.compile(r"\bunsafe\b")
UNWRAP_OR_PANIC_RE = re.compile(r"(?:\.unwrap\s*\(|\bpanic!\s*\()")
EXPECT_RE = re.compile(r"\.expect\s*\(")
AUDITED_AUTO_TILING_EXPECT_RE = re.compile(
    r'self\.desktops\.last_mut\(\)\.expect\("(?:'
    r'non-empty at cap|just pushed'
    r')"\)'
)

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


class AppsAudioTilingCaptureClipboardColorPickerSafetyTests(unittest.TestCase):
    def test_spdx_zero_unsafe_zero_cmd_and_panic_free_invariants(self) -> None:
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
            self.assertGreater(len(prod_lines), 400, f"{rel} production body unexpectedly small")
            total_prod_lines += len(prod_lines)

            unsafe_hits = [(n, ln.strip()) for n, ln in prod_lines if UNSAFE_RE.search(ln)]
            self.assertEqual(unsafe_hits, [], f"{rel} must contain zero unsafe blocks: {unsafe_hits}")

            cmd_hits = [(n, ln.strip()) for n, ln in prod_lines if "Command::new" in ln]
            self.assertEqual(
                cmd_hits,
                [],
                f"{rel} must not invoke Command::new directly in prod code: {cmd_hits}",
            )

            unwrap_panic = [(n, ln.strip()) for n, ln in prod_lines if UNWRAP_OR_PANIC_RE.search(ln)]
            self.assertEqual(
                unwrap_panic,
                [],
                f"{rel} must contain zero .unwrap()/panic!() in prod code: {unwrap_panic}",
            )

            expect_hits = [(n, ln.strip()) for n, ln in prod_lines if EXPECT_RE.search(ln)]
            if rel in STRICT_ZERO_EXPECT_MODULES:
                self.assertEqual(
                    expect_hits,
                    [],
                    f"{rel} must contain zero .expect() in prod code: {expect_hits}",
                )
            else:
                # auto_tiling.rs has 2 audited internal Vec-invariant .expect() sites
                # in desktop_mut(); lock ceiling and exact pattern so zero new ones enter.
                self.assertLessEqual(
                    len(expect_hits),
                    2,
                    f"{rel} .expect() count regressed above audited baseline (2): {expect_hits}",
                )
                for line_no, code in expect_hits:
                    self.assertRegex(
                        code,
                        AUDITED_AUTO_TILING_EXPECT_RE,
                        f"{rel}:{line_no} introduced unaudited .expect(): {code}",
                    )

        self.assertGreater(total_prod_lines, 3100)

    def test_explicit_path_input_sanitization_and_secret_filtering(self) -> None:
        required_by_module = {
            "shell/native/src/apps.rs": (
                "pub fn load_compat_records_for_start(",
                "pub fn windows_command(",
                "pub fn search(",
            ),
            "shell/native/src/audio_mixer.rs": (
                "pub fn clamp_volume(",
                "pub fn parse_streams_json(",
                "pub fn wpctl_set_volume_argv(",
                "pub fn wpctl_set_mute_argv(",
            ),
            "shell/native/src/auto_tiling.rs": (
                "pub fn sanitize_tiling_work_area(",
                "pub fn load_tiling_mode_from_file(",
                "pub fn save_tiling_mode_atomic(",
                "symlink_metadata",
                "is_symlink()",
            ),
            "shell/native/src/capture.rs": (
                "fn has_symlink_ancestor(",
                "fn is_safe_local_path(",
                "pub fn grim_screenshot_argv(",
                "pub fn wf_recorder_argv(",
                "pub fn tesseract_ocr_argv(",
                "pub fn check_capture_output_writable(",
                "Component::ParentDir",
                "'\\0'",
                "symlink_metadata",
                "is_symlink()",
            ),
            "shell/native/src/clipboard.rs": (
                "pub fn strip_markup_to_plain_text(",
                "pub fn has_secret_mime_hint(",
                "pub fn looks_like_private_key_block(",
                "pub fn prune_expired(",
            ),
            "shell/native/src/color_picker.rs": (
                "fn is_forbidden_capture_path(",
                "fn has_symlink_ancestor(",
                "pub fn pixel_capture_argv(",
                "pub fn sanitize_capture_point(",
                "pub fn load_color_history_from_file(",
                "pub fn save_color_history_atomic(",
                "Component::ParentDir",
                "'\\0'",
                "symlink_metadata",
                "is_symlink()",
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
