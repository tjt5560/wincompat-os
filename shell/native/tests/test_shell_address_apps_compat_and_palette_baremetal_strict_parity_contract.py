#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract for bare-metal Live USB TOCTOU, symlink/oversized/NUL
path refusal, and read-only fallback across address.rs, apps.rs, compat.rs, and palette.rs.
"""

from __future__ import annotations

from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]


def _read(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


class ShellAddressAppsCompatPaletteBaremetalStrictParityTests(unittest.TestCase):
    def test_address_has_strict_no_symlink_toctou_resolver(self) -> None:
        src = _read("shell/native/src/address.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn resolve_strict_no_symlink(", src)
        self.assertIn(".custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)", src)
        self.assertIn("fn baremetal_resolve_strict_no_symlink_readonly_usb_and_oversized_nul(", src)

    def test_compat_has_toctou_records_loader_and_readonly_usb_fallback(self) -> None:
        src = _read("shell/native/src/compat.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn load_records_from_file(path: &std::path::Path) -> Option<Records>", src)
        self.assertIn(".custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)", src)
        self.assertIn("if !fmeta.is_file() || fmeta.len() > MAX_DATA_BYTES", src)
        self.assertIn("fn baremetal_load_records_from_file_toctou_readonly_and_fallback(", src)

    def test_apps_has_start_compat_loader_and_unavailable_fallback_test(self) -> None:
        src = _read("shell/native/src/apps.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn load_compat_records_for_start(path: &std::path::Path) -> Option<Records>", src)
        self.assertIn("fn baremetal_start_notes_readonly_usb_and_missing_compat_fallback(", src)

    def test_palette_has_toctou_recent_queries_loader_and_oversized_nul_test(self) -> None:
        src = _read("shell/native/src/palette.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn load_recent_queries_from_file(path: &std::path::Path) -> Vec<String>", src)
        self.assertIn(".custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)", src)
        self.assertIn("fn baremetal_palette_readonly_usb_and_oversized_nul_queries_fail_closed(", src)

    def test_four_modules_have_no_online_urls_in_runtime_copy(self) -> None:
        url_re = re.compile(r"https?://", re.IGNORECASE)
        for rel in (
            "shell/native/src/address.rs",
            "shell/native/src/apps.rs",
            "shell/native/src/compat.rs",
            "shell/native/src/palette.rs",
        ):
            runtime = _read(rel).split("#[cfg(test)]", 1)[0]
            for lit in re.findall(r'"([^"\\]*(?:\\.[^"\\]*)*)"', runtime):
                self.assertNotRegex(lit, url_re, f"forbidden URL in {rel}: {lit!r}")


if __name__ == "__main__":
    unittest.main()
