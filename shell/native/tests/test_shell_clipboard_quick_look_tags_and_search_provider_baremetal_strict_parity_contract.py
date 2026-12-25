#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract for bare-metal Live USB TOCTOU, oversized/NUL/non-UTF-8
path rejection, and read-only fallback across clipboard.rs, quick_look.rs,
folder_search_tags.rs, and search_provider.rs.
"""

from __future__ import annotations

from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]


def _read(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


class ShellClipboardQuickLookTagsSearchProviderBaremetalStrictParityTests(unittest.TestCase):
    def test_clipboard_loader_has_toctou_flags_fmeta_and_session_fallback(self) -> None:
        src = _read("shell/native/src/clipboard.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn load_retention_policy_from_file(path: &std::path::Path) -> RetentionPolicy", src)
        self.assertIn(".custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)", src)
        self.assertIn("if !fmeta.is_file() || fmeta.len() as usize > MAX_RETENTION_SETTING_BYTES", src)
        self.assertIn("fn baremetal_load_retention_policy_toctou_readonly_and_fallback(", src)

    def test_quick_look_has_toctou_flags_fmeta_and_readonly_non_utf8_test(self) -> None:
        src = _read("shell/native/src/quick_look.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn(".custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)", src)
        self.assertIn("if !file.metadata().ok()?.is_file()", src)
        self.assertIn("fn baremetal_quick_look_readonly_usb_oversized_nul_and_non_utf8_paths(", src)

    def test_folder_search_tags_has_toctou_store_loader_and_readonly_usb_search_test(self) -> None:
        src = _read("shell/native/src/folder_search_tags.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn load_tag_store_from_file(path: &Path) -> TagStore", src)
        self.assertIn(".custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)", src)
        self.assertIn("fn baremetal_search_readonly_usb_and_tag_store_toctou_fallback(", src)

    def test_search_provider_preserves_authority_guard_and_has_toctou_loader(self) -> None:
        src = _read("shell/native/src/search_provider.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("!authority.contains('@')", src)
        self.assertIn("pub fn load_provider_from_file(path: &std::path::Path) -> SearchProvider", src)
        self.assertIn(".custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)", src)
        self.assertIn("fn baremetal_load_provider_from_file_toctou_readonly_and_fallback(", src)

    def test_clipboard_quick_look_and_tags_have_no_online_urls_or_vendor_copy(self) -> None:
        banned = re.compile(
            r"\b(Microsoft|Windows Defender|Bitdefender|Cortana|OneDrive|EdgeHTML)\b"
            r"|https?://",
            re.IGNORECASE,
        )
        for rel in (
            "shell/native/src/clipboard.rs",
            "shell/native/src/quick_look.rs",
            "shell/native/src/folder_search_tags.rs",
        ):
            runtime = _read(rel).split("#[cfg(test)]", 1)[0]
            for lit in re.findall(r'"([^"\\]*(?:\\.[^"\\]*)*)"', runtime):
                self.assertNotRegex(lit, banned, f"forbidden vendor copy or URL in {rel}: {lit!r}")


if __name__ == "__main__":
    unittest.main()
