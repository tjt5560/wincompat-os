#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract for wcos-explorer, compat, compat_report, json, palette."""

from __future__ import annotations

import ast
import pathlib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SHELL_SRC = REPO / "shell" / "native" / "src"


class TestNativeExplorerCompatJsonPaletteStrictParity(unittest.TestCase):
    def test_wcos_explorer_cli_and_unsafe_forbid_parity(self) -> None:
        raw = (SHELL_SRC / "bin" / "wcos-explorer.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", raw)
        self.assertIn("#![forbid(unsafe_code)]", raw)
        for token in (
            "is_forbidden_virtual_fs",
            "has_control_bytes",
            "is_safe_folder_path",
            "validate_cli_args",
            "Component::ParentDir",
            "is_symlink()",
            "ExitCode::from(2)",
        ):
            self.assertIn(token, raw)

    def test_compat_catalog_bounds_and_wm_class_parity(self) -> None:
        raw = (SHELL_SRC / "compat.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", raw)
        for token in (
            "MAX_DATA_BYTES",
            "MAX_APP_RECORD_ID_LEN",
            "MAX_MIME_TYPES_PER_APP",
            "MAX_CATALOG_APPS",
            "MAX_GPU_TIERS",
            'cleaned.contains("..")',
            "strict_parity_bounds_catalog_and_rejects_control_wm_class",
        ):
            self.assertIn(token, raw)

    def test_compat_report_regular_file_opens_and_control_char_parity(self) -> None:
        raw = (SHELL_SRC / "compat_report.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", raw)
        for token in (
            "MAX_REPORT_BYTES",
            "MAX_FAILED_CHECKS",
            "O_NOFOLLOW_NONBLOCK_CLOEXEC",
            "0x20000 | 0x800 | 0x80000",
            "b < 0x20 || b == 0x7F",
            "strict_parity_rejects_control_char_paths_and_bounds_failed_checks",
        ):
            self.assertIn(token, raw)
        self.assertNotIn("fs::File::open(path)", raw)

    def test_json_and_palette_bounds_and_finite_parity(self) -> None:
        json_raw = (SHELL_SRC / "json.rs").read_text(encoding="utf-8")
        sec_json = (REPO / "security" / "rust-verifier" / "src" / "json.rs").read_text(
            encoding="utf-8"
        )
        self.assertEqual(json_raw, sec_json)
        for token in (
            "MAX_DEPTH",
            "unexpected UTF-8 BOM",
            "duplicate key",
            "non-integer number",
            "lone surrogate in a string",
            "invalid control character in a string",
        ):
            self.assertIn(token, json_raw)

        pal_raw = (SHELL_SRC / "palette.rs").read_text(encoding="utf-8")
        for token in (
            "MAX_PALETTE_QUERY_BYTES",
            "MAX_PALETTE_RESULTS",
            "is_valid_palette_query(raw)",
            "is_finite()",
            "strict_parity_direct_helpers_reject_control_chars_and_non_finite",
        ):
            self.assertIn(token, pal_raw)

    def test_contract_suite_is_zero_network_and_clean_ast(self) -> None:
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        forbidden = {"urllib", "http", "socket", "requests", "ftplib"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden)


if __name__ == "__main__":
    unittest.main()
