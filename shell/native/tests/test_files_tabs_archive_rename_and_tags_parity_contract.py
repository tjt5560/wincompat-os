#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test for file-manager tabs, archive preview, batch-rename & folder-search/tags parity.

Verifies symlink/`..` traversal & zip-slip/oversized-archive refusal, safe rename
collision & undo guards, sandboxed `bwrap` preview/thumbnail isolation, keyboard-only
navigation & plain-text accessible labels, HiDPI + Theme::Aurora fallback, embedded
Rust unit tests, zero ``unsafe`` Rust, strict ``MPL-2.0`` SPDX, and zero-network-on-boot
invariants across:
  - ``shell/native/src/files_tabs_archive.rs``
  - ``shell/native/src/batch_rename.rs``
  - ``shell/native/src/folder_search_tags.rs``
  - ``shell/native/src/files_polish.rs``
  - ``shell/native/src/quick_look.rs``

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"

FILES_TABS_ARCHIVE_RS = SRC_DIR / "files_tabs_archive.rs"
BATCH_RENAME_RS = SRC_DIR / "batch_rename.rs"
FOLDER_SEARCH_TAGS_RS = SRC_DIR / "folder_search_tags.rs"
FILES_POLISH_RS = SRC_DIR / "files_polish.rs"
QUICK_LOOK_RS = SRC_DIR / "quick_look.rs"

RUST_MODULES = (
    FILES_TABS_ARCHIVE_RS,
    BATCH_RENAME_RS,
    FOLDER_SEARCH_TAGS_RS,
    FILES_POLISH_RS,
    QUICK_LOOK_RS,
)

FORBIDDEN_PY_NET_IMPORTS = frozenset(
    {
        "urllib",
        "urllib3",
        "requests",
        "http",
        "httpx",
        "aiohttp",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "xmlrpc",
        "websocket",
    }
)


def _prod_code(path: Path) -> str:
    return path.read_text(encoding="utf-8").split("#[cfg(test)]", 1)[0]


def _test_count(path: Path) -> int:
    return len(re.findall(r"#\[test\]", path.read_text(encoding="utf-8")))


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".", 1)[0])
    return roots


class TestFilesTabsArchiveRenameAndTagsParityContract(unittest.TestCase):
    def test_archive_zip_slip_oversized_and_sandbox_symlink_traversal_refusal(self) -> None:
        """Archive preview, quick-look, and thumbnailer refuse zip-slip, oversized listings, symlinks, and traversal."""
        archive = _prod_code(FILES_TABS_ARCHIVE_RS)
        quick_look = _prod_code(QUICK_LOOK_RS)
        polish = _prod_code(FILES_POLISH_RS)

        for token in (
            "pub const MAX_TABS_PER_PANE: usize = 16;",
            "pub const MAX_ARCHIVE_ENTRIES: usize = 4096;",
            'pub const ARCHIVE_HOOK_SCHEMA: &str = "wcos-archive-hook-v1";',
            "pub fn validate_archive_member(name: &str) -> Result<String, String>",
            '"archive member path traversal rejected"',
            "if raw_entries.len() > MAX_ARCHIVE_ENTRIES",
            "pub fn evaluate_pre_extract_verdict(",
            'for sys_prefix in ["/dev/", "/proc/", "/sys/"]',
            "std::fs::symlink_metadata(p)",
            '"symlink path rejected"',
        ):
            self.assertIn(token, archive, f"files_tabs_archive.rs missing guard {token!r}")

        for token in (
            "pub const MAX_TEXT_PREVIEW_BYTES: usize = 256 * 1024;",
            "pub const MAX_PREVIEW_LINES: usize = 400;",
            "pub const MAX_ARCHIVE_ENTRIES: usize = 200;",
            "fs::symlink_metadata(path)",
            "fs::symlink_metadata(file_path)",
            "std::path::Component::ParentDir",
            'for sys_prefix in ["/dev/", "/proc/", "/sys/"]',
            '"--unshare-all"',
            '"--unshare-net"',
            '"--clearenv"',
            '"--cap-drop"',
        ):
            self.assertIn(token, quick_look, f"quick_look.rs missing sandbox/symlink guard {token!r}")

        for token in (
            "std::path::Component::ParentDir",
            'for sys_prefix in ["/dev/", "/proc/", "/sys/"]',
            "std::fs::symlink_metadata(p)",
            '"--unshare-all"',
            '"--unshare-net"',
            '"--clearenv"',
            '"--cap-drop"',
        ):
            self.assertIn(token, polish, f"files_polish.rs missing sandbox/symlink guard {token!r}")

    def test_batch_rename_collision_symlink_and_undo_guards(self) -> None:
        """Batch rename bounds item counts, detects collisions, refuses symlinks, and supports undo."""
        rename = _prod_code(BATCH_RENAME_RS)
        for token in (
            "pub const MAX_BATCH_RENAME_ITEMS: usize = 1000;",
            'if name.is_empty() || name == "." || name == ".."',
            "pub fn build_rename_preview(",
            "pub fn has_conflicts(&self) -> bool",
            "pub fn apply_batch_rename(",
            "fs::symlink_metadata(&src)",
            '"refusing to batch-rename symlink:',
            "if fs::symlink_metadata(&dst).is_ok()",
            "pub fn undo_batch_rename(record: &BatchRenameUndoRecord) -> Result<usize, String>",
        ):
            self.assertIn(token, rename, f"batch_rename.rs missing guard {token!r}")

    def test_folder_search_tags_symlink_escape_keyboard_nav_and_hidpi_aurora_fallback(self) -> None:
        """Folder search/tags and Quick Look block symlink loops and support keyboard nav, a11y, HiDPI, and Aurora."""
        tags = _prod_code(FOLDER_SEARCH_TAGS_RS)
        quick_look = _prod_code(QUICK_LOOK_RS)

        for token in (
            "pub const MAX_TAGS_PER_FILE: usize = 8;",
            "pub const MAX_SEARCH_RESULTS: usize = 500;",
            "pub const MAX_SEARCH_DEPTH: usize = 8;",
            "fs::symlink_metadata(root)",
            '"search root must be a real non-symlink directory"',
            "if meta.file_type().is_symlink()",
            "pub enum FolderSearchNavKey",
            "pub struct FolderSearchNavState",
            "pub fn folder_search_status_banner(",
            "scale_percent.clamp(100, 300)",
        ):
            self.assertIn(token, tags, f"folder_search_tags.rs missing search/a11y/HiDPI token {token!r}")

        for token in (
            "pub enum QuickLookNavKey",
            "pub fn handle_key(&mut self, key: QuickLookNavKey)",
            "pub fn status_banner(&self, preview_error: Option<&str>) -> String",
            "scale_percent.clamp(100, 300)",
        ):
            self.assertIn(token, quick_look, f"quick_look.rs missing keyboard/a11y/HiDPI token {token!r}")

        self.assertIn("Theme::Aurora", FOLDER_SEARCH_TAGS_RS.read_text(encoding="utf-8"))
        self.assertIn("Theme::Aurora", QUICK_LOOK_RS.read_text(encoding="utf-8"))

    def test_embedded_unit_tests_cover_all_five_file_manager_modules(self) -> None:
        """All five pure-Rust file-manager modules ship live unit tests."""
        self.assertGreaterEqual(_test_count(FILES_TABS_ARCHIVE_RS), 1)
        self.assertGreaterEqual(_test_count(BATCH_RENAME_RS), 2)
        self.assertGreaterEqual(_test_count(FOLDER_SEARCH_TAGS_RS), 3)
        self.assertGreaterEqual(_test_count(FILES_POLISH_RS), 3)
        self.assertGreaterEqual(_test_count(QUICK_LOOK_RS), 5)

    def test_spdx_safe_rust_and_zero_network_on_boot_invariants(self) -> None:
        """Test file and all five Rust modules enforce MPL-2.0 SPDX, safe Rust, and zero-network-on-boot."""
        this_file = Path(__file__).resolve()
        head = "\n".join(this_file.read_text(encoding="utf-8").splitlines()[:5])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", head)
        self.assertEqual(_imported_roots(this_file) & FORBIDDEN_PY_NET_IMPORTS, set())

        for rs_path in RUST_MODULES:
            full = rs_path.read_text(encoding="utf-8")
            rs_head = "\n".join(full.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", rs_head, f"{rs_path.name} missing MPL-2.0 SPDX")
            self.assertIsNone(
                re.search(r"\bunsafe\s*(?:\{|fn\b|impl\b|trait\b|extern\b)", full),
                f"{rs_path.name} must not contain unsafe Rust",
            )
            lower = full.lower()
            for forbidden in ("std::net", "tcpstream", "udpsocket", "reqwest", "http://", "https://", "ws://", "wss://"):
                self.assertNotIn(forbidden, lower, f"{rs_path.name} contains forbidden network token {forbidden!r}")


if __name__ == "__main__":
    unittest.main()
