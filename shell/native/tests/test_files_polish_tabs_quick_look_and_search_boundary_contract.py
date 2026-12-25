#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary contract test for:
- shell/native/src/files_polish.rs
- shell/native/src/files_tabs_archive.rs
- shell/native/src/quick_look.rs
- shell/native/src/search_provider.rs

Verifies:
1. Files polish clipboard caps (`MAX_CLIPBOARD_URI_BYTES`, `MAX_CLIPBOARD_URIS`),
   `has_symlink_ancestor()`, control-char/traversal/`/dev|/proc|/sys` refusal.
2. Files tabs & archive bounds (`MAX_TABS_PER_PANE`, `MAX_ARCHIVE_ENTRIES`,
   `MAX_ARCHIVE_MEMBER_BYTES`, `MAX_ARCHIVE_HOOK_JSON_BYTES`), symlinked-ancestor
   refusal, and saturating `next_tab_id`.
3. Quick Look `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` non-blocking regular-file open,
   `MAX_QUICK_LOOK_ITEMS`, `has_symlink_ancestor()`, and control-char refusal.
4. Search provider port `1..=65535` validation, `MAX_SEARCH_QUERY_BYTES`, control-char
   refusal, `validate_web_url()` check on `build_url()`, and `@` userinfo refusal.
5. Zero `unsafe` Rust, zero `sh -c`, embedded `#[cfg(test)]` Rust unit tests, strict
   MPL-2.0 SPDX headers, and zero-network invariants.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"
FP_RS = SRC / "files_polish.rs"
FTA_RS = SRC / "files_tabs_archive.rs"
QL_RS = SRC / "quick_look.rs"
SP_RS = SRC / "search_provider.rs"

FORBIDDEN_NET_PATTERNS = (
    r"\bstd::net\b",
    r"\breqwest\b",
    r"\bhyper\b",
    r"\bureq\b",
    r"\bcurl\b",
    r"\bwget\b",
    r"https?://",
)
FORBIDDEN_PY_IMPORTS = {"socket", "urllib", "http", "requests", "httpx", "aiohttp"}


class FilesPolishTabsQuickLookSearchBoundaryContractTest(unittest.TestCase):
    def test_01_files_polish_clipboard_and_thumbnailer_guards(self) -> None:
        fp = FP_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_CLIPBOARD_URI_BYTES",
            "MAX_CLIPBOARD_URIS",
            "has_symlink_ancestor",
            "Component::ParentDir",
            "is_control()",
            '"/dev/"',
            '"/proc/"',
            '"/sys/"',
        ):
            self.assertIn(tok, fp, f"missing {tok} in files_polish.rs")

    def test_02_files_tabs_archive_caps_and_ancestor_guards(self) -> None:
        fta = FTA_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_TABS_PER_PANE",
            "MAX_ARCHIVE_ENTRIES",
            "MAX_ARCHIVE_MEMBER_BYTES",
            "MAX_ARCHIVE_HOOK_JSON_BYTES",
            "saturating_add(1)",
            "Component::ParentDir",
            "symlink_metadata",
            "is_control()",
        ):
            self.assertIn(tok, fta, f"missing {tok} in files_tabs_archive.rs")

    def test_03_quick_look_nofollow_nonblock_and_item_cap(self) -> None:
        ql = QL_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_TEXT_PREVIEW_BYTES",
            "MAX_PREVIEW_LINES",
            "MAX_QUICK_LOOK_ITEMS",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC",
            "has_symlink_ancestor",
            "is_control()",
            "Component::ParentDir",
        ):
            self.assertIn(tok, ql, f"missing {tok} in quick_look.rs")

    def test_04_search_provider_port_query_and_userinfo_guards(self) -> None:
        sp = SP_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_CUSTOM_TEMPLATE_LEN",
            "MAX_SEARCH_QUERY_BYTES",
            "MAX_WEB_URL_BYTES",
            "port.parse::<u16>().is_ok_and(|p| p >= 1)",
            "validate_web_url(&built)",
            "!authority.contains('@')",
            "is_control()",
        ):
            self.assertIn(tok, sp, f"missing {tok} in search_provider.rs")

    def test_05_zero_unsafe_embedded_tests_spdx_and_zero_network(self) -> None:
        for path in (FP_RS, FTA_RS, QL_RS, SP_RS, Path(__file__)):
            txt = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(txt.splitlines()[:5]))
            if path.suffix == ".rs":
                self.assertNotIn("unsafe {", txt, f"unsafe block in {path.name}")
                self.assertNotIn("unsafe fn", txt, f"unsafe fn in {path.name}")
                self.assertNotIn("sh -c", txt, f"shell interpolation in {path.name}")
                self.assertIn("#[cfg(test)]", txt, f"missing #[cfg(test)] in {path.name}")
                self.assertGreaterEqual(txt.count("#[test]"), 1, f"expected >=1 test in {path.name}")
                prod = txt.split("#[cfg(test)]", 1)[0]
                for pat in FORBIDDEN_NET_PATTERNS:
                    self.assertIsNone(re.search(pat, prod), f"forbidden net pattern {pat} in {path.name}")

        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_PY_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_PY_IMPORTS)


if __name__ == "__main__":
    unittest.main()
