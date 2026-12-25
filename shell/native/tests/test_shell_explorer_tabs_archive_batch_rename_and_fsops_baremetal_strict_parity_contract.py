#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract for bare-metal Live USB / offline edge cases
across explorer.rs, files_tabs_archive.rs, batch_rename.rs, and fsops.rs:
- read-only 0555/EROFS Live USB dirs fail closed with zero partial changes,
- non-UTF-8 USB folder names and symlink-traversal paths are handled safely,
- missing/empty/relative $HOME or XDG_DATA_HOME degrade cleanly without panics,
- clean-room offline copy with zero vendor branding or online URLs.
"""

from __future__ import annotations

from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]


def _read(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


class ShellExplorerTabsArchiveBatchRenameFsopsBaremetalStrictParityTests(unittest.TestCase):
    def test_explorer_safe_initial_dir_handles_missing_home(self) -> None:
        src = _read("shell/native/src/explorer.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("fn safe_initial_dir(candidate: Option<&Path>, home: Option<&Path>) -> PathBuf", src)
        self.assertIn("fn explorer_safe_initial_dir_falls_back_when_home_or_candidate_missing(", src)

    def test_files_tabs_archive_handles_non_utf8_folders_and_rejects_symlinks(self) -> None:
        src = _read("shell/native/src/files_tabs_archive.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("std::fs::symlink_metadata(p)", src)
        self.assertIn("to_string_lossy()", src)
        self.assertIn("fn non_utf8_usb_folder_tab_renders_safely_and_archive_rejects_non_utf8_and_symlinks(", src)

    def test_batch_rename_fails_closed_on_readonly_usb_dir_and_refuses_symlinks(self) -> None:
        src = _read("shell/native/src/batch_rename.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn('if name.is_empty() || name == "." || name == ".."', src)
        self.assertIn('"refusing to batch-rename symlink:', src)
        self.assertIn("That folder is read-only. Batch rename needs a writable folder.", src)
        self.assertIn("fn batch_rename_readonly_usb_dir_fails_closed_without_partial_changes(", src)

    def test_fsops_trash_home_requires_absolute_home_and_keeps_readonly_media_error(self) -> None:
        src = _read("shell/native/src/fsops.rs")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("pub fn home_from_env(xdg_data_home: Option<&OsStr>, home: Option<&OsStr>) -> Option<Trash>", src)
        self.assertIn("Error::ReadOnlyMedia", src)
        self.assertIn("fn trash_home_from_env_rejects_missing_empty_or_relative_home(", src)

    def test_four_modules_have_no_vendor_branding_or_online_urls_in_runtime_copy(self) -> None:
        banned = re.compile(
            r"\b(Microsoft|Windows Defender|Bitdefender|Cortana|OneDrive|EdgeHTML|Bing)\b"
            r"|https?://",
            re.IGNORECASE,
        )
        for rel in (
            "shell/native/src/explorer.rs",
            "shell/native/src/files_tabs_archive.rs",
            "shell/native/src/batch_rename.rs",
            "shell/native/src/fsops.rs",
        ):
            runtime = _read(rel).split("#[cfg(test)]", 1)[0]
            for lit in re.findall(r'"([^"\\]*(?:\\.[^"\\]*)*)"', runtime):
                self.assertNotRegex(lit, banned, f"forbidden vendor copy or URL in {rel}: {lit!r}")


if __name__ == "__main__":
    unittest.main()
