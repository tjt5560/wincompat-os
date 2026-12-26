#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract verifying user-visible error/log PII path scrubbing and fail-closed
0o000/0o555 I/O parity across `wcos-shell` and `wcos-explorer` (`shell/native/src/`).
"""

from __future__ import annotations

import ast
import pathlib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
NATIVE = REPO / "shell" / "native"
SRC = NATIVE / "src"


def _norm(path: pathlib.Path) -> str:
    raw = path.read_text(encoding="utf-8")
    return (
        " ".join(raw.split())
        .replace("( ", "(")
        .replace(" )", ")")
        .replace(" .", ".")
    )


class TestShellErrorScrubbingAndFailClosedIoParity(unittest.TestCase):
    def test_text_scrub_user_path_covers_posix_removable_mnt_and_windows(self) -> None:
        raw = (SRC / "text.rs").read_text(encoding="utf-8")
        for token in ('"/home/"', '"/Users/"', '"/run/media/"', '"/media/"', '"/mnt/"', '"C:\\\\Users\\\\"'):
            self.assertIn(token, raw, f"text.rs missing prefix {token}")

    def test_wcos_shell_and_wcos_explorer_scrub_error_and_log_paths(self) -> None:
        explorer_bin = _norm(SRC / "bin" / "wcos-explorer.rs")
        self.assertIn("wcos_shell::text::scrub_user_path(raw)", explorer_bin)

        hwcheck = _norm(SRC / "hwcheck.rs")
        self.assertIn("crate::text::scrub_user_path(&path.display().to_string())", hwcheck)
        self.assertIn("crate::text::scrub_user_path(&err.to_string())", hwcheck)

        launch = _norm(SRC / "launch.rs")
        self.assertNotIn("can't open {:?}: {e}", launch)
        self.assertNotIn("can't open pinned {:?}: {e}", launch)
        self.assertNotIn("can't save the answer: {e}", launch)
        self.assertIn("scrub_launch_error_for_log(&e.to_string())", launch)

        main_rs = _norm(SRC / "main.rs")
        self.assertNotIn('eprintln!("wcos-shell: {msg}")', main_rs)
        self.assertIn('eprintln!("wcos-shell: {}", crate::text::scrub_user_path(&msg))', main_rs)

    def test_compat_report_and_oobe_fail_closed_on_0o555_and_0o000(self) -> None:
        cr = _norm(SRC / "compat_report.rs")
        for marker in (
            "(meta.permissions().mode() & 0o222) == 0",
            "crate::text::scrub_user_path(&e.to_string())",
            ".custom_flags(0x20000)",
            "write_report_refuses_0o555_ancestor_with_zero_residue",
        ):
            self.assertIn(marker, cr, f"compat_report.rs missing {marker}")

        oobe = _norm(SRC / "oobe.rs")
        self.assertIn("(meta.permissions().mode() & 0o444) != 0", oobe)

    def test_json_rs_remains_untouched_and_byte_identical(self) -> None:
        self.assertEqual(
            (SRC / "json.rs").read_bytes(),
            (REPO / "security" / "rust-verifier" / "src" / "json.rs").read_bytes(),
        )

    def test_contract_suite_is_strictly_offline(self) -> None:
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        forbidden = {"urllib", "http", "socket", "requests", "ftplib", "smtplib"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden)


if __name__ == "__main__":
    unittest.main()
