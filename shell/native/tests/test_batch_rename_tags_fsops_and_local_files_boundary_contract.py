#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary contract test for:
- shell/native/src/batch_rename.rs
- shell/native/src/folder_search_tags.rs
- shell/native/src/fsops.rs
- shell/native/src/local_files.rs

Verifies:
1. Batch rename bounds (`MAX_BATCH_RENAME_ITEMS`, `MAX_FILENAME_BYTES`), `is_safe_batch_dir()`,
   control-char/NUL/traversal/symlinked-ancestor/`/dev|/proc|/sys` refusal on apply and undo.
2. Folder search & tags bounds (`MAX_TAGS_PER_FILE`, `MAX_TAGGED_FILES`, `MAX_SEARCH_RESULTS`,
   `MAX_SEARCH_DEPTH`, `MAX_QUERY_LEN`), `is_safe_folder_path()`, symlinked-ancestor refusal.
3. Fsops `is_forbidden_system_path()` rejecting `Component::ParentDir`, NUL, and control chars
   BEFORE the `/dev/shm` allowlist so `/dev/shm/../../proc/...` cannot bypass it.
4. Local files bounds (`MAX_FILES_TOTAL`, `MAX_DEPTH`, `MAX_FILE_ID_BYTES`), `has_symlink_ancestor()`,
   and control-char refusal in `is_safe_user_path()`.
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
BR_RS = SRC / "batch_rename.rs"
FST_RS = SRC / "folder_search_tags.rs"
FS_RS = SRC / "fsops.rs"
LF_RS = SRC / "local_files.rs"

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


class BatchRenameTagsFsopsLocalFilesBoundaryContractTest(unittest.TestCase):
    def test_01_batch_rename_dir_filename_and_undo_guards(self) -> None:
        br = BR_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_BATCH_RENAME_ITEMS",
            "MAX_FILENAME_BYTES",
            "is_safe_batch_dir",
            "Component::ParentDir",
            "is_control()",
            "symlink_metadata",
            '"/dev/"',
            '"/proc/"',
            '"/sys/"',
        ):
            self.assertIn(tok, br, f"missing {tok} in batch_rename.rs")

    def test_02_folder_search_tags_caps_and_ancestor_guards(self) -> None:
        fst = FST_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_TAGS_PER_FILE",
            "MAX_TAGGED_FILES",
            "MAX_SEARCH_RESULTS",
            "MAX_SEARCH_DEPTH",
            "MAX_QUERY_LEN",
            "is_safe_folder_path",
            "Component::ParentDir",
            "symlink_metadata",
            "is_control()",
        ):
            self.assertIn(tok, fst, f"missing {tok} in folder_search_tags.rs")

    def test_03_fsops_traversal_refused_before_dev_shm_allowlist(self) -> None:
        fs = FS_RS.read_text(encoding="utf-8")
        idx_fn = fs.index("pub fn is_forbidden_system_path")
        body = fs[idx_fn : idx_fn + 600]
        self.assertIn("Component::ParentDir", body)
        self.assertIn("is_control()", body)
        self.assertLess(
            body.index("Component::ParentDir"),
            body.index('"/dev/shm/"'),
            "ParentDir check must precede /dev/shm allowlist",
        )

    def test_04_local_files_id_cap_and_symlink_ancestor_guard(self) -> None:
        lf = LF_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_FILES_TOTAL",
            "MAX_DEPTH",
            "MAX_FILE_ID_BYTES",
            "has_symlink_ancestor",
            "is_control()",
            "Component::ParentDir",
        ):
            self.assertIn(tok, lf, f"missing {tok} in local_files.rs")

    def test_05_zero_unsafe_embedded_tests_spdx_and_zero_network(self) -> None:
        for path in (BR_RS, FST_RS, FS_RS, LF_RS, Path(__file__)):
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
