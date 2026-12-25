#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary & parity contract test for:
- shell/native/src/fsops.rs
- shell/native/src/local_files.rs
- shell/native/src/oobe.rs
- shell/native/src/capture.rs

Verifies:
1. Fail-closed refusal of symlinks (`symlink_metadata`), `..` (`Component::ParentDir`),
   and `/dev|/proc|/sys` pseudo-filesystem paths across all four modules.
2. Bounded reads (`MAX_FILES_TOTAL`, `MAX_DEPTH`, `MAX_FIRSTBOOT_FLAG_BYTES`,
   `MAX_PRIVACY_BYTES`, `MAX_OCR_BYTES`, `MAX_ANNOTATIONS`) and `0o600` atomic writes.
3. Plain-text sanitization (`text::clean` / `clean`) and zero `unsafe` Rust / zero `sh -c`.
4. Embedded Rust unit tests (`#[cfg(test)]`) across all four modules.
5. Strict MPL-2.0 SPDX headers and zero-network invariants.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"
FSOPS_RS = SRC / "fsops.rs"
LOCAL_FILES_RS = SRC / "local_files.rs"
OOBE_RS = SRC / "oobe.rs"
CAPTURE_RS = SRC / "capture.rs"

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


class FsopsLocalFilesOobeAndCaptureBoundaryContractTest(unittest.TestCase):
    def test_01_fail_closed_symlink_traversal_and_system_path_guards(self) -> None:
        for path in (FSOPS_RS, LOCAL_FILES_RS, OOBE_RS, CAPTURE_RS):
            src = path.read_text(encoding="utf-8")
            self.assertIn("symlink_metadata", src, f"missing symlink_metadata in {path.name}")
            self.assertIn("Component::ParentDir", src, f"missing Component::ParentDir in {path.name}")
            for sys_prefix in ('"/dev/"', '"/proc/"', '"/sys/"'):
                self.assertIn(sys_prefix, src, f"missing {sys_prefix} guard in {path.name}")

        fs_src = FSOPS_RS.read_text(encoding="utf-8")
        self.assertIn("pub fn is_forbidden_system_path(", fs_src)
        self.assertIn("reject_system_path(dest_dir)?", fs_src)

        oobe_src = OOBE_RS.read_text(encoding="utf-8")
        self.assertIn("fn is_forbidden_oobe_path(", oobe_src)
        self.assertIn("0o600", oobe_src)
        self.assertIn("save_privacy_atomic(", oobe_src)
        self.assertNotIn("save_privacy(", oobe_src)

    def test_02_bounded_reads_and_caps(self) -> None:
        lf_src = LOCAL_FILES_RS.read_text(encoding="utf-8")
        self.assertIn("MAX_FILES_TOTAL", lf_src)
        self.assertIn("MAX_DEPTH", lf_src)

        oobe_src = OOBE_RS.read_text(encoding="utf-8")
        self.assertIn("MAX_FIRSTBOOT_FLAG_BYTES", oobe_src)
        self.assertIn("MAX_PRIVACY_BYTES", oobe_src)

        cap_src = CAPTURE_RS.read_text(encoding="utf-8")
        for tok in ("MAX_ANNOTATIONS", "MAX_OCR_BYTES", "MAX_RECORDING_SECS", "is_valid_ocr_lang"):
            self.assertIn(tok, cap_src, f"missing capture bound {tok}")

    def test_03_text_clean_sanitization_and_zero_unsafe_or_shell_interp(self) -> None:
        for path in (FSOPS_RS, LOCAL_FILES_RS, OOBE_RS, CAPTURE_RS):
            src = path.read_text(encoding="utf-8")
            self.assertNotIn("unsafe {", src, f"unsafe block in {path.name}")
            self.assertNotIn("unsafe fn", src, f"unsafe fn in {path.name}")
            self.assertNotIn("sh -c", src, f"shell interpolation in {path.name}")

        self.assertIn("crate::text::clean(", FSOPS_RS.read_text(encoding="utf-8"))
        self.assertIn("text::clean(", LOCAL_FILES_RS.read_text(encoding="utf-8"))
        self.assertIn("use crate::text::clean;", OOBE_RS.read_text(encoding="utf-8"))
        self.assertIn("crate::text::clean(", CAPTURE_RS.read_text(encoding="utf-8"))

    def test_04_embedded_rust_unit_tests_present(self) -> None:
        for path in (FSOPS_RS, LOCAL_FILES_RS, OOBE_RS, CAPTURE_RS):
            src = path.read_text(encoding="utf-8")
            self.assertIn("#[cfg(test)]", src, f"missing #[cfg(test)] in {path.name}")
            self.assertGreaterEqual(src.count("#[test]"), 4, f"expected >=4 tests in {path.name}")

    def test_05_spdx_and_zero_network_invariants(self) -> None:
        for path in (FSOPS_RS, LOCAL_FILES_RS, OOBE_RS, CAPTURE_RS, Path(__file__)):
            txt = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(txt.splitlines()[:5]))
            if path.suffix == ".rs":
                for pat in FORBIDDEN_NET_PATTERNS:
                    self.assertIsNone(re.search(pat, txt), f"forbidden net pattern {pat} in {path.name}")

        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_PY_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_PY_IMPORTS)


if __name__ == "__main__":
    unittest.main()
