#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for
`shell/native/src/{lib.rs,main.rs,geometry.rs,text.rs,timing.rs,toplevels.rs,tray.rs}`.
"""

from __future__ import annotations

import ast
import pathlib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"

TARGETS = {
    "lib.rs": SRC / "lib.rs",
    "main.rs": SRC / "main.rs",
    "geometry.rs": SRC / "geometry.rs",
    "text.rs": SRC / "text.rs",
    "timing.rs": SRC / "timing.rs",
    "toplevels.rs": SRC / "toplevels.rs",
    "tray.rs": SRC / "tray.rs",
}


def _norm(path: pathlib.Path) -> str:
    raw = path.read_text(encoding="utf-8")
    return (
        " ".join(raw.split())
        .replace("( ", "(")
        .replace(" )", ")")
        .replace(" .", ".")
    )


class TestCoreShellModulesBaremetalStrictParity(unittest.TestCase):
    def test_spdx_safe_rust_and_zero_network_in_all_seven_modules(self) -> None:
        for name, path in TARGETS.items():
            raw = path.read_text(encoding="utf-8")
            self.assertTrue(
                raw.startswith("// SPDX-License-Identifier: MPL-2.0\n"),
                f"{name} missing MPL-2.0 SPDX header",
            )
            prod = "\n".join(
                l
                for l in raw.split("#[cfg(test)]")[0].splitlines()
                if not l.lstrip().startswith("//")
            )
            for forbidden in ("unsafe ", "unsafe{", "std::net", "TcpStream", "UdpSocket", "reqwest"):
                self.assertNotIn(forbidden, prod, f"{name} contains forbidden token {forbidden!r}")

    def test_main_rs_bounded_o_nofollow_reader_and_readonly_ancestor_guards(self) -> None:
        text = _norm(TARGETS["main.rs"])
        for marker in (
            "fn read_bounded_regular_file(path: &std::path::Path, max_bytes: usize)",
            "O_NOFOLLOW_LOCAL | O_NONBLOCK_LOCAL | O_CLOEXEC_LOCAL | O_NOCTTY_LOCAL",
            "(meta.permissions().mode() & 0o444) == 0",
            "(meta.permissions().mode() & 0o222) == 0",
            "read_bounded_regular_file(&valid, usize::try_from(wallpaper::MAX_WALLPAPER_BYTES).unwrap_or(usize::MAX),)",
            "baremetal_bounded_regular_reader_and_nested_0o555_config_dir_fail_closed",
        ):
            self.assertIn(marker, text, f"main.rs missing parity marker: {marker}")

    def test_text_timing_and_toplevels_pii_scrubbing_and_sanitization(self) -> None:
        text_src = _norm(TARGETS["text.rs"])
        self.assertIn("pub fn scrub_user_path(raw: &str) -> String", text_src)
        self.assertIn("scrub_user_path_redacts_posix_media_and_windows_user_dirs", text_src)

        tl_src = _norm(TARGETS["toplevels.rs"])
        self.assertIn("crate::text::scrub_user_path(&e.to_string())", tl_src)

        tm_src = _norm(TARGETS["timing.rs"])
        self.assertIn("format_line_strips_paths_and_control_chars_from_surface_label", tm_src)

    def test_pure_core_modules_have_no_direct_fs_or_process_io(self) -> None:
        for name in ("lib.rs", "geometry.rs", "text.rs", "tray.rs"):
            prod = "\n".join(
                l
                for l in TARGETS[name].read_text(encoding="utf-8").split("#[cfg(test)]")[0].splitlines()
                if not l.lstrip().startswith("//")
            )
            for forbidden in ("std::fs", "OpenOptions", "Command::new"):
                self.assertNotIn(forbidden, prod, f"{name} should remain pure without {forbidden!r}")

    def test_contract_suite_is_strictly_offline_and_host_only(self) -> None:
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
