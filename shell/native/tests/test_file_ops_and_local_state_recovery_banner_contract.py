#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test for file-operations & local state recovery banners.

Verifies safety, recovery, keyboard-focus, and offline invariants across
``shell/native/src/{explorer,fsops,notice,settings,personalize,local_files}.rs``:
  1. Graceful corrupted-state recovery banners and plain-language empty/error states
     (zero raw errno or stack-trace jargon) plus bounded, non-focus-stealing notices.
  2. Safe file-op error handling in ``fsops.rs`` & ``explorer.rs``: ``O_NOFOLLOW``,
     ``symlink_metadata``, atomic temp-file copy, no silent overwrite or permanent delete,
     and safe-default confirmation dialogs (cancel/default button index 0).
  3. Keyboard-only focus order and accessible labels in ``explorer.rs`` and plain-text
     rendering in ``notice.rs``.
  4. Embedded Rust unit-test coverage for symlink refusal, corrupt paths, and recovery.
  5. Strict ``MPL-2.0`` SPDX headers, safe Rust (zero ``unsafe``), and zero-network invariants.

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"

EXPLORER_RS = SRC_DIR / "explorer.rs"
FSOPS_RS = SRC_DIR / "fsops.rs"
NOTICE_RS = SRC_DIR / "notice.rs"
SETTINGS_RS = SRC_DIR / "settings.rs"
PERSONALIZE_RS = SRC_DIR / "personalize.rs"
LOCAL_FILES_RS = SRC_DIR / "local_files.rs"

RUST_MODULES = (
    EXPLORER_RS,
    FSOPS_RS,
    NOTICE_RS,
    SETTINGS_RS,
    LOCAL_FILES_RS,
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


class TestFileOpsAndLocalStateRecoveryBannerContract(unittest.TestCase):
    def test_corrupted_state_recovery_banners_and_plain_language_empty_error_states(self) -> None:
        """Corrupted settings, unreadable folders, and notices degrade with plain-language recovery copy."""
        settings_src = _prod_code(SETTINGS_RS)
        personalize_src = _prod_code(PERSONALIZE_RS)
        explorer_src = _prod_code(EXPLORER_RS)
        notice_src = _prod_code(NOTICE_RS)

        # Settings recovery status enum and plain-language recovery notices.
        for token in (
            "pub enum SettingsLoadStatus",
            "Empty,",
            "Unreadable,",
            "Malformed,",
            "pub fn recovery_notice(&self) -> Option<&'static str>",
            "Your settings file was empty, so defaults",
            "Your settings file could not be read safely, so defaults",
            "Some entries in your settings file were invalid and fell back to defaults",
            "Your personal files were not changed.",
        ):
            self.assertIn(token, settings_src, f"settings.rs missing recovery token {token!r}")

        # Personalize renders and clears the recovery banner cleanly.
        for token in (
            '"Settings recovered to defaults"',
            "recovery_banner.set_visible(initial_recovery_notice.is_some());",
            "self.recovery_banner.set_visible(false);",
        ):
            self.assertIn(token, personalize_src, f"personalize.rs missing recovery banner {token!r}")

        # Explorer empty/error recovery helper gives actionable plain-language recovery buttons.
        for token in (
            "fn empty_or_error_state(",
            '"Recycle Bin isn\'t available"',
            '"Couldn\'t open this folder"',
            'Some("Go Home")',
            'Some("Clear search")',
            "Press Escape or clear the search box to see everything in this folder.",
        ):
            self.assertIn(token, explorer_src, f"explorer.rs missing recovery state token {token!r}")

        # Notices are bounded, deduplicated, withdrawable, and never steal focus for passive cards.
        for token in (
            "const MAX_WAITING: usize = 8;",
            "pub fn show(self: &Rc<Self>, notice: Notice)",
            "pub fn withdraw(self: &Rc<Self>, key: u64)",
            "KeyboardMode::OnDemand",
            "KeyboardMode::None",
        ):
            self.assertIn(token, notice_src, f"notice.rs missing notice guard {token!r}")

    def test_fsops_safe_file_ops_no_silent_overwrite_or_delete_and_symlink_safety(self) -> None:
        """fsops.rs, explorer.rs, and local_files.rs prevent silent overwrites, silent deletes, and symlink escapes."""
        fsops_src = _prod_code(FSOPS_RS)
        explorer_src = _prod_code(EXPLORER_RS)
        local_files_src = _prod_code(LOCAL_FILES_RS)

        # fsops.rs symlink safety, temp-file atomic copy, and explicit non-destructive error variants.
        for token in (
            "const O_NOFOLLOW: i32 = 0o400000;",
            'pub const TEMP_PREFIX: &str = ".wcos-files-tmp-";',
            "fs::symlink_metadata",
            "Error::TrashDiskFull",
            "Error::TrashCrossDevice",
            "Error::TrashUnavailable",
            "Error::IntoItself",
            "Error::AlreadyExists",
            "Error::Changed",
            "so it is still where it was.",
            "can't be copied or moved into itself or into one of its own folders.",
            "pub fn recycle_checked(",
            "pub fn delete_permanently(",
        ):
            self.assertIn(token, fsops_src, f"fsops.rs missing safety invariant {token!r}")

        # explorer.rs confirmation dialogs default to Cancel / Keep it (index 0) — never silent delete.
        for token in (
            "dialog.set_cancel_button(0);",
            "dialog.set_default_button(0);",
            '&["Cancel", "Delete permanently"]',
            '&["Keep it", "Delete permanently"]',
        ):
            self.assertIn(token, explorer_src, f"explorer.rs missing safe dialog guard {token!r}")

        # local_files.rs refuses symlinks fail-closed on roots, entries, and open_local_file.
        self.assertGreaterEqual(local_files_src.count("fs::symlink_metadata"), 3)
        self.assertGreaterEqual(local_files_src.count("is_symlink()"), 3)

    def test_explorer_and_notice_keyboard_only_focus_order_and_a11y(self) -> None:
        """explorer.rs preserves predictable keyboard-only focus order and accessible labels."""
        explorer_src = _prod_code(EXPLORER_RS)
        notice_src = _prod_code(NOTICE_RS)

        for token in (
            "let keys = gtk::EventControllerKey::new();",
            "gtk::PropagationPhase::Capture",
            "search.grab_focus();",
            "me.view.grab_focus();",
            "entry.grab_focus();",
            "Key::Escape",
            "Key::Delete if shift && in_view => me.delete_forever_selection(),",
            "Key::Delete | Key::KP_Delete if in_view => me.recycle_selection(),",
            "Key::F2 if in_view => me.rename_selection(),",
            "Key::z | Key::Z if ctrl => me.undo_last(),",
            "Key::n | Key::N if ctrl && shift => me.new_folder(),",
            'Property::Label("Folder location")',
            'Property::Label("Search this folder")',
            'Property::Label("Places")',
            'Property::Label("Folder contents")',
        ):
            self.assertIn(token, explorer_src, f"explorer.rs missing keyboard/a11y token {token!r}")

        # notice.rs renders plain text only (no Pango markup parsing on untrusted strings).
        self.assertIn("l.set_text(s);", notice_src)
        self.assertNotIn("set_markup(", notice_src)
        self.assertNotIn("set_use_markup(true)", notice_src)

    def test_embedded_unit_tests_cover_fsops_and_explorer_recovery_contracts(self) -> None:
        """Covered Rust modules ship live unit tests for recovery, symlink safety, and error paths."""
        self.assertGreaterEqual(_test_count(FSOPS_RS), 15)
        self.assertGreaterEqual(_test_count(SETTINGS_RS), 10)
        self.assertGreaterEqual(_test_count(EXPLORER_RS), 10)
        self.assertIn(
            "fn files_error_states_and_address_bar_reject_missing_and_corrupt_paths()",
            EXPLORER_RS.read_text(encoding="utf-8"),
        )
        self.assertIn(
            "fn skips_symlinks_hidden_files_and_unreadable_dirs_fail_closed()",
            LOCAL_FILES_RS.read_text(encoding="utf-8"),
        )

    def test_spdx_safe_rust_and_zero_network_invariants(self) -> None:
        """Test file and covered Rust modules keep MPL-2.0 SPDX, safe Rust, and zero network."""
        this_file = Path(__file__).resolve()
        head = "\n".join(this_file.read_text(encoding="utf-8").splitlines()[:5])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", head)
        imported = _imported_roots(this_file)
        self.assertEqual(imported & FORBIDDEN_PY_NET_IMPORTS, set())

        for rs_path in RUST_MODULES:
            full = rs_path.read_text(encoding="utf-8")
            rs_head = "\n".join(full.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", rs_head, f"{rs_path.name} missing MPL-2.0 SPDX")
            self.assertIsNone(
                re.search(r"\bunsafe\s*(?:\{|fn\b|impl\b|trait\b|extern\b)", full),
                f"{rs_path.name} must not contain unsafe Rust",
            )
            lower_full = full.lower()
            for forbidden in ("std::net", "tcpstream", "udpsocket", "reqwest"):
                self.assertNotIn(forbidden, lower_full, f"{rs_path.name} contains forbidden network API {forbidden!r}")
            lower_prod = _prod_code(rs_path).lower()
            for scheme in ("http://", "https://", "ws://", "wss://"):
                self.assertNotIn(scheme, lower_prod, f"{rs_path.name} prod code contains network scheme {scheme!r}")


if __name__ == "__main__":
    unittest.main()
