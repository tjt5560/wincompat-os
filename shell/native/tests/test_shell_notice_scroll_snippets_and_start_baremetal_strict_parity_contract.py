#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB strict-parity contract for notice, scroll,
snippets_cheatsheet, and start.
"""

from pathlib import Path
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"

NOTICE_RS = SRC / "notice.rs"
SCROLL_RS = SRC / "scroll.rs"
SNIPPETS_RS = SRC / "snippets_cheatsheet.rs"
START_RS = SRC / "start.rs"


class TestShellNoticeScrollSnippetsStartBaremetalParity(unittest.TestCase):
    def test_notice_pii_scrub_and_queue_budget(self) -> None:
        src = NOTICE_RS.read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_WAITING: usize = 8;",
            "pub fn scrub_notice_user_path(",
            "pub fn sanitize_card_for_offline_display(",
            "pub fn notice_queue_has_room(",
            "<user-path>",
            "fn baremetal_notice_pii_scrub_and_queue_budget_fail_closed()",
        ):
            self.assertIn(tok, src, f"notice.rs missing {tok!r}")

    def test_scroll_delta_and_viewport_bounds(self) -> None:
        src = SCROLL_RS.read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_SCROLL_STEP_DELTA: f64 = 4096.0;",
            "pub fn clamp_scroll_delta(",
            "pub fn clamp_viewport_offset(",
            "!delta.is_finite()",
            "fn baremetal_scroll_delta_and_viewport_bounds_fail_closed()",
        ):
            self.assertIn(tok, src, f"scroll.rs missing {tok!r}")

    def test_snippets_toctou_load_and_readonly_dir_probe(self) -> None:
        src = SNIPPETS_RS.read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_SNIPPET_FILE_BYTES: u64 = 256 * 1024;",
            "pub fn load_snippets_from_file(",
            "pub fn check_snippets_dir_writable(",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
            "fmeta.is_file()",
            "Live USB storage is read-only",
            "fn baremetal_snippets_toctou_load_and_readonly_dir_fail_closed()",
        ):
            self.assertIn(tok, src, f"snippets_cheatsheet.rs missing {tok!r}")

    def test_start_desktop_entry_toctou_list_bounds_and_pii_scrub(self) -> None:
        src = START_RS.read_text(encoding="utf-8")
        for tok in (
            "pub const MAX_DESKTOP_ENTRY_BYTES: u64 = 64 * 1024;",
            "pub const MAX_START_LIST_ROWS: usize = 512;",
            "pub fn open_desktop_entry_checked(",
            "pub fn bound_start_search_results<T>(",
            "pub fn scrub_start_error_for_ui(",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
            "fmeta.is_file()",
            "<user-path>",
            "fn baremetal_start_desktop_entry_toctou_and_list_bounds_fail_closed()",
        ):
            self.assertIn(tok, src, f"start.rs missing {tok!r}")

    def test_spdx_headers_and_zero_unsafe(self) -> None:
        for path in (NOTICE_RS, SCROLL_RS, SNIPPETS_RS, START_RS):
            src = path.read_text(encoding="utf-8")
            self.assertTrue(
                src.startswith("// SPDX-License-Identifier: MPL-2.0"),
                f"{path.name} missing MPL-2.0 SPDX header",
            )
            self.assertNotIn("unsafe {", src, f"{path.name} must not use unsafe blocks")


if __name__ == "__main__":
    unittest.main()
