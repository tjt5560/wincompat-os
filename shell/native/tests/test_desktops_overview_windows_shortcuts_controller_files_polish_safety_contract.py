#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only safety, sanitization, and panic-free negative contract for Shell
virtual_desktops, window_overview, windows, shortcuts, controller_launcher, and
files_polish modules.

Audits:
  - shell/native/src/virtual_desktops.rs
  - shell/native/src/window_overview.rs
  - shell/native/src/windows.rs
  - shell/native/src/shortcuts.rs
  - shell/native/src/controller_launcher.rs
  - shell/native/src/files_polish.rs

Locks:
  1. MPL-2.0 SPDX headers, zero unsafe blocks, zero Command::new calls, and
     zero .unwrap()/.expect()/panic!() across all 6 modules outside #[cfg(test)].
  2. Explicit bounds/overflow clamping, control-char/bidi/NUL/UTF-8 sanitization,
     path-traversal/symlink/O_NOFOLLOW rejection, and safe file-URI handling
     across all 6 modules.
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
    "shell/native/src/virtual_desktops.rs",
    "shell/native/src/window_overview.rs",
    "shell/native/src/windows.rs",
    "shell/native/src/shortcuts.rs",
    "shell/native/src/controller_launcher.rs",
    "shell/native/src/files_polish.rs",
)

MOD_TESTS_RE = re.compile(r"^\s*#\[cfg\(test\)\]\s*\n\s*mod\s+tests\b", re.M)
FORBIDDEN_URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://", re.IGNORECASE)
UNSAFE_RE = re.compile(r"\bunsafe\b")
PANIC_RE = re.compile(r"(?:\.unwrap\s*\(|\.expect\s*\(|\bpanic!\s*\()")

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


class DesktopsOverviewWindowsShortcutsControllerFilesPolishSafetyTests(unittest.TestCase):
    def test_spdx_zero_unsafe_zero_cmd_and_zero_panics_in_prod(self) -> None:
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
            self.assertGreater(len(prod_lines), 350, f"{rel} production body unexpectedly small")
            total_prod_lines += len(prod_lines)

            unsafe_hits = [(n, ln.strip()) for n, ln in prod_lines if UNSAFE_RE.search(ln)]
            self.assertEqual(unsafe_hits, [], f"{rel} must contain zero unsafe blocks: {unsafe_hits}")

            cmd_hits = [(n, ln.strip()) for n, ln in prod_lines if "Command::new" in ln]
            self.assertEqual(cmd_hits, [], f"{rel} must not invoke Command::new in prod code: {cmd_hits}")

            panic_hits = [(n, ln.strip()) for n, ln in prod_lines if PANIC_RE.search(ln)]
            self.assertEqual(
                panic_hits,
                [],
                f"{rel} must contain zero .unwrap()/.expect()/panic!() in prod code: {panic_hits}",
            )

        self.assertGreater(total_prod_lines, 2700)

    def test_bounds_sanitization_traversal_and_nofollow_guards(self) -> None:
        required_by_module = {
            "shell/native/src/virtual_desktops.rs": (
                "fn sanitize_desktop_name(",
                "pub fn clamp_snap_rect_to_work_area(",
                "saturating_",
                "is_control()",
                "ParentDir",
                "symlink_metadata",
                "is_symlink()",
                "O_NOFOLLOW",
                "'\\0'",
            ),
            "shell/native/src/window_overview.rs": (
                "fn is_forbidden_thumbnail_path(",
                "pub fn compositor_thumbnail_argv(",
                "pub fn check_thumbnail_dir_writable(",
                "saturating_",
                "is_control()",
                "ParentDir",
                "symlink_metadata",
                "is_symlink()",
                "O_NOFOLLOW",
                "'\\0'",
            ),
            "shell/native/src/windows.rs": (
                "pub fn sanitize_monitor_geometry(",
                "pub fn load_pinned_top_ids_from_file(",
                "saturating_",
                "is_control()",
                "ParentDir",
                "symlink_metadata",
                "is_symlink()",
                "O_NOFOLLOW",
                "'\\0'",
            ),
            "shell/native/src/shortcuts.rs": (
                "fn has_bidi_control(",
                "pub fn clamp_shortcuts_overlay_size(",
                "pub fn load_last_shortcut_context_from_file(",
                "is_control()",
                "ParentDir",
                "symlink_metadata",
                "is_symlink()",
                "O_NOFOLLOW",
                "'\\0'",
            ),
            "shell/native/src/controller_launcher.rs": (
                "pub fn parse_controller_catalog_json(",
                "pub fn launcher_columns_for_monitor(",
                "pub fn load_catalog_from_file(",
                "text::clean",
                "saturating_",
                "is_control()",
                "ParentDir",
                "symlink_metadata",
                "is_symlink()",
                "O_NOFOLLOW",
                "'\\0'",
            ),
            "shell/native/src/files_polish.rs": (
                "fn has_symlink_ancestor(",
                "fn percent_decode_file_uri(",
                "pub fn decode_uri_list(",
                "pub fn check_thumbnail_cache_dir_writable(",
                "pub fn open_thumbnailable_source(",
                "is_control()",
                "ParentDir",
                "symlink_metadata",
                "is_symlink()",
                "O_NOFOLLOW",
                "'\\0'",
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
