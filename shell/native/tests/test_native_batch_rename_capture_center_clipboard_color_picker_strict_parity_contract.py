#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract for 5 shell/native/src Rust modules.

Targets:
- shell/native/src/batch_rename.rs
- shell/native/src/capture.rs
- shell/native/src/center.rs
- shell/native/src/clipboard.rs
- shell/native/src/color_picker.rs
"""

from __future__ import annotations

import ast
import pathlib
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"

TARGETS = (
    "batch_rename.rs",
    "capture.rs",
    "center.rs",
    "clipboard.rs",
    "color_picker.rs",
)

FORBIDDEN_NET_TOKENS = (
    "std::net::",
    "TcpStream",
    "UdpSocket",
    "reqwest",
    "hyper::",
    "curl",
)


class NativeBatchRenameCaptureCenterClipboardColorPickerStrictParityContract(
    unittest.TestCase
):
    def test_01_spdx_no_unsafe_and_zero_network_in_all_five_modules(self) -> None:
        """All 5 target modules carry MPL-2.0 SPDX, no unsafe blocks, and zero network tokens."""
        for name in TARGETS:
            path = SRC_DIR / name
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:240], name)
            self.assertNotIn("unsafe {", text, f"unexpected unsafe block in {name}")
            for tok in FORBIDDEN_NET_TOKENS:
                self.assertNotIn(tok, text, f"forbidden network token {tok!r} in {name}")

        # Verify this contract test itself uses zero network modules.
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], {"socket", "urllib", "http", "requests"})
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], {"socket", "urllib", "http", "requests"})

    def test_02_batch_rename_strict_dir_filename_and_two_phase_guards(self) -> None:
        """batch_rename.rs bounds dir/date lengths, refuses whitespace/special files/reserved tmp names, and avoids ENAMETOOLONG staging."""
        text = (SRC_DIR / "batch_rename.rs").read_text(encoding="utf-8")
        for needle in (
            "pub const MAX_BATCH_DIR_BYTES: usize = 4096;",
            "pub const MAX_DATE_STAMP_BYTES: usize = 32;",
            "name.trim().is_empty()",
            "name.starts_with(BATCH_TMP_PREFIX)",
            "s.trim().is_empty()",
            "s.starts_with('-')",
            "!meta.file_type().is_dir()",
            "seen_sources.insert(",
            "seen_targets.insert(",
            "!ft.is_file() && !ft.is_dir()",
            "format!(\"{BATCH_TMP_PREFIX}{pid}-{idx}\")",
            "fs::symlink_metadata(&tmp).is_ok()",
        ):
            self.assertIn(needle, text, f"batch_rename.rs missing {needle!r}")

    def test_03_capture_and_color_picker_strict_path_dim_and_symlink_ancestor_guards(self) -> None:
        """capture.rs and color_picker.rs enforce path caps, non-regular target refusal, symlinked-ancestor checks, and coord/dim bounds."""
        cap = (SRC_DIR / "capture.rs").read_text(encoding="utf-8")
        for needle in (
            "pub const MAX_CAPTURE_PATH_BYTES: usize = 4096;",
            "pub const MAX_CAPTURE_DIM: u32 = 32_768;",
            "pub const MAX_CAPTURE_COORD: i32 = 32_768;",
            "fn is_valid_annotation(",
            "fn is_valid_capture_mode(",
            "s.trim().is_empty()",
            "!meta.file_type().is_file()",
            "has_symlink_ancestor(p)",
        ):
            self.assertIn(needle, cap, f"capture.rs missing {needle!r}")

        cp = (SRC_DIR / "color_picker.rs").read_text(encoding="utf-8")
        for needle in (
            "pub const MAX_CAPTURE_PATH_BYTES: usize = 4096;",
            "fn has_symlink_ancestor(",
            "x.clamp(0, MAX_CAPTURE_COORD)",
            "y.clamp(0, MAX_CAPTURE_COORD)",
            "s.trim().is_empty() || s.len() > MAX_CAPTURE_PATH_BYTES",
            "!meta.file_type().is_file()",
            "has_symlink_ancestor(output_path)",
        ):
            self.assertIn(needle, cp, f"color_picker.rs missing {needle!r}")

    def test_04_center_strict_compat_id_report_id_and_entry_bounds(self) -> None:
        """center.rs validates compat IDs, sanitizes report app IDs/versions, and bounds search & comment entry lengths."""
        text = (SRC_DIR / "center.rs").read_text(encoding="utf-8")
        for needle in (
            "pub const MAX_REPORT_COMMENT_BYTES: i32 = 500;",
            "pub const MAX_COMPAT_ID_BYTES: usize = 64;",
            "pub fn is_valid_compat_id(",
            "pub fn sanitize_report_app_id(",
            "crate::text::clean(raw_v, 64)",
            "crate::text::clean(raw_n, 256)",
            "comment_entry.set_max_length(MAX_REPORT_COMMENT_BYTES);",
            "sanitize_center_query(&search.text())",
            "id.filter(|s| is_valid_compat_id(s))",
        ):
            self.assertIn(needle, text, f"center.rs missing {needle!r}")

    def test_05_clipboard_strict_mime_nul_image_dim_and_nav_guards(self) -> None:
        """clipboard.rs fails closed on oversized/control-char MIME hints, NUL text, non-image/oversized image meta, zero pin IDs, and OOB nav."""
        text = (SRC_DIR / "clipboard.rs").read_text(encoding="utf-8")
        for needle in (
            "pub const MAX_MIME_HINTS: usize = 64;",
            "pub const MAX_IMAGE_DIM: u32 = 32_768;",
            "out.len() + ch.len_utf8() > MAX_ENTRY_BYTES",
            "mime_types.len() > MAX_MIME_HINTS",
            "raw.contains('\\0')",
            "width > MAX_IMAGE_DIM",
            "clean_mime.starts_with(\"image/\")",
            "if id == 0 {",
            "if self.selected_index >= self.entry_count {",
        ):
            self.assertIn(needle, text, f"clipboard.rs missing {needle!r}")


if __name__ == "__main__":
    unittest.main()
