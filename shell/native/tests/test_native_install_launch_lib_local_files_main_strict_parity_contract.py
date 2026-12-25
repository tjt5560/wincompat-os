#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract test for five shell/native/src Rust modules:
install_handoff.rs, launch.rs, lib.rs, local_files.rs, and main.rs.
"""

from __future__ import annotations

import ast
import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"

TARGET_FILES = (
    "install_handoff.rs",
    "launch.rs",
    "lib.rs",
    "local_files.rs",
    "main.rs",
)

FORBIDDEN_NET_TOKENS = (
    "std::net",
    "TcpStream",
    "UdpSocket",
    "reqwest",
    "hyper::",
    "curl::",
    "http://",
    "https://",
)


class NativeInstallLaunchLibLocalFilesMainStrictParityContractTest(unittest.TestCase):
    def _read(self, name: str) -> str:
        path = SRC_DIR / name
        self.assertTrue(path.is_file(), f"missing target module: {path}")
        return path.read_text(encoding="utf-8")

    def test_spdx_safe_rust_and_offline_hygiene(self) -> None:
        for name in TARGET_FILES:
            text = self._read(name)
            first_line = text.splitlines()[0] if text.splitlines() else ""
            self.assertEqual(
                first_line,
                "// SPDX-License-Identifier: MPL-2.0",
                f"{name} missing strict MPL-2.0 SPDX header",
            )
            code_lines = "\n".join(
                line for line in text.splitlines()
                if not line.lstrip().startswith("//")
                and not line.lstrip().startswith("#![forbid(unsafe_code)]")
            )
            self.assertIsNone(
                re.search(r"\bunsafe\b", code_lines),
                f"{name} must stay 100% safe Rust without unsafe blocks",
            )
            for token in FORBIDDEN_NET_TOKENS:
                self.assertNotIn(token, text, f"{name} must remain strictly offline (found {token})")
        self.assertIn("#![forbid(unsafe_code)]", self._read("lib.rs"))
        self.assertIn("#![forbid(unsafe_code)]", self._read("main.rs"))

    def test_install_handoff_strict_boundary_parity(self) -> None:
        text = self._read("install_handoff.rs")
        for marker in (
            "pub const MAX_ANSWER_PATH_BYTES: usize = 4096;",
            "const O_CLOEXEC: i32 = 0o2000000;",
            "const O_NOCTTY: i32 = 0o400;",
            "trimmed.len() <= MAX_ANSWER_PATH_BYTES",
            "raw_s.trim().is_empty()",
            "raw_s.len() > MAX_ANSWER_PATH_BYTES",
            "meta.file_type().is_symlink() || !meta.file_type().is_dir()",
            "O_NOFOLLOW | O_CLOEXEC | O_NOCTTY",
        ):
            self.assertIn(marker, text, f"install_handoff.rs missing parity marker: {marker}")

    def test_launch_and_local_files_strict_boundary_parity(self) -> None:
        la = self._read("launch.rs")
        for marker in (
            "const MAX_LAUNCH_PATH_BYTES: usize = 4096;",
            'const ALLOWED_REMEMBER_COMMANDS: &[&str] = &["later", "mute", "unmute"];',
            "path.len() > MAX_LAUNCH_PATH_BYTES",
            "meta.file_type().is_symlink() || !meta.file_type().is_file()",
            "exe.len() > MAX_LAUNCH_PATH_BYTES",
            "!ALLOWED_REMEMBER_COMMANDS.contains(&command)",
        ):
            self.assertIn(marker, la, f"launch.rs missing parity marker: {marker}")

        lf = self._read("local_files.rs")
        for marker in (
            "pub const MAX_USER_PATH_BYTES: usize = 4096;",
            'Command::new("wcos-explorer")',
            "s.len() > MAX_USER_PATH_BYTES",
            "!meta.file_type().is_file() && !meta.file_type().is_dir()",
            '.env_remove("DISPLAY")',
        ):
            self.assertIn(marker, lf, f"local_files.rs missing parity marker: {marker}")

    def test_lib_and_main_strict_boundary_parity(self) -> None:
        lb = self._read("lib.rs")
        for marker in (
            "#![forbid(unsafe_code)]",
            "fsops::is_forbidden_system_path",
            "hwcheck::is_safe_hwcheck_path",
            "folder_search_tags::is_safe_folder_path",
        ):
            self.assertIn(marker, lb, f"lib.rs missing parity marker: {marker}")

        mn = self._read("main.rs")
        for marker in (
            "#![forbid(unsafe_code)]",
            "const MAX_CLI_ARG_BYTES: usize = 64;",
            "const MAX_SHELL_TIME_BYTES: usize = 32;",
            "a.trim().is_empty()",
            "a.len() > MAX_CLI_ARG_BYTES",
            "fixed.len() <= MAX_SHELL_TIME_BYTES",
        ):
            self.assertIn(marker, mn, f"main.rs missing parity marker: {marker}")

    def test_this_contract_suite_is_strictly_offline_and_host_only(self) -> None:
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        forbidden_imports = {"urllib", "http", "socket", "requests", "ftplib", "smtplib"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden_imports)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden_imports)


if __name__ == "__main__":
    unittest.main()
