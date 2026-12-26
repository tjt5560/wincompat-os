#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only safety, sanitization, and panic-free negative contract for Shell
scroll, timing, toplevels, tray, and tray_flyout modules.

Audits:
  - shell/native/src/scroll.rs
  - shell/native/src/timing.rs
  - shell/native/src/toplevels.rs
  - shell/native/src/tray.rs
  - shell/native/src/tray_flyout.rs

Locks:
  1. MPL-2.0 SPDX headers, zero unsafe blocks, zero Command::new calls, and
     zero .unwrap()/.expect()/panic!() across all 5 modules outside #[cfg(test)].
  2. Explicit bounds/overflow clamping, UTF-8 prefix bounding, control-char/NUL
     sanitization, and user-path scrubbing across all 5 modules.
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
    "shell/native/src/scroll.rs",
    "shell/native/src/timing.rs",
    "shell/native/src/toplevels.rs",
    "shell/native/src/tray.rs",
    "shell/native/src/tray_flyout.rs",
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


class ScrollTimingToplevelsTrayAndTrayFlyoutSafetyTests(unittest.TestCase):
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
            self.assertGreater(len(prod_lines), 120, f"{rel} production body unexpectedly small")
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

        self.assertGreater(total_prod_lines, 1300)

    def test_bounds_utf8_control_char_and_path_scrubbing_guards(self) -> None:
        required_by_module = {
            "shell/native/src/scroll.rs": (
                "fn scrub_surface_user_path(",
                "fn sanitize_surface_name(",
                "fn elapsed_us_clamped(",
                "fn clamp_scroll_delta(",
                "fn clamp_viewport_offset(",
                "saturating_",
                "clamp(",
                "is_control()",
            ),
            "shell/native/src/timing.rs": (
                "fn sanitize_surface_label(",
                "fn meets_60fps_target(",
                "fn record_us(",
                "saturating_",
            ),
            "shell/native/src/toplevels.rs": (
                "fn bound_utf8_prefix(",
                "text::clean",
            ),
            "shell/native/src/tray.rs": (
                "fn shift_month(",
                "saturating_",
                "clamp(",
                "is_control()",
                "text::clean",
                "'\\0'",
            ),
            "shell/native/src/tray_flyout.rs": (
                "fn plain_label(",
                "fn local_today(",
                "text::clean",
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
