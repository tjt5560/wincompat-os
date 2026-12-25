#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for
`shell/native/src/{system_check.rs,setup_migration.rs,install_handoff.rs,oobe.rs}`.
"""

from __future__ import annotations

import ast
import pathlib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"

TARGETS = {
    "system_check.rs": SRC / "system_check.rs",
    "setup_migration.rs": SRC / "setup_migration.rs",
    "install_handoff.rs": SRC / "install_handoff.rs",
    "oobe.rs": SRC / "oobe.rs",
}


def _norm(path: pathlib.Path) -> str:
    raw = path.read_text(encoding="utf-8")
    return (
        " ".join(raw.split())
        .replace("( ", "(")
        .replace(" )", ")")
        .replace(" .", ".")
    )


class TestSystemCheckSetupMigrationInstallHandoffAndOobeBaremetalParity(unittest.TestCase):
    def test_spdx_safe_rust_and_zero_network_in_all_four_modules(self) -> None:
        for name, path in TARGETS.items():
            raw = path.read_text(encoding="utf-8")
            self.assertTrue(
                raw.startswith("// SPDX-License-Identifier: MPL-2.0\n"),
                f"{name} missing MPL-2.0 SPDX header",
            )
            prod = "\n".join(l for l in raw.split("#[cfg(test)]")[0].splitlines() if not l.lstrip().startswith("//"))
            for forbidden in ("unsafe ", "unsafe{", "std::net", "TcpStream", "UdpSocket", "reqwest"):
                self.assertNotIn(forbidden, prod, f"{name} contains forbidden token {forbidden!r}")

    def test_system_check_baremetal_parity_guards_and_tests(self) -> None:
        text = _norm(TARGETS["system_check.rs"])
        for marker in (
            "(meta.permissions().mode() & 0o222) == 0",
            "(meta.permissions().mode() & 0o444) == 0",
            "(fmeta.permissions().mode() & 0o444) == 0",
            r"""s.replace('\\', "/").split('/').any(|seg| seg == "..")""",
            "baremetal_refuses_0o555_dir_0o000_report_and_backslash_traversal",
        ):
            self.assertIn(marker, text, f"system_check.rs missing marker: {marker}")

    def test_setup_migration_baremetal_parity_guards_and_tests(self) -> None:
        text = _norm(TARGETS["setup_migration.rs"])
        for marker in (
            "fn scrub_user_path(raw: &str) -> String",
            '"/<user-dir>"',
            "(meta.permissions().mode() & 0o444) == 0",
            "(meta.permissions().mode() & 0o222) == 0",
            r"""s.replace('\\', "/").split('/').any(|seg| seg == "..")""",
            "baremetal_refuses_0o555_export_0o000_file_backslash_traversal_and_scrubs_pii",
        ):
            self.assertIn(marker, text, f"setup_migration.rs missing marker: {marker}")

    def test_install_handoff_baremetal_parity_guards_and_tests(self) -> None:
        text = _norm(TARGETS["install_handoff.rs"])
        for marker in (
            "(meta.permissions().mode() & 0o222) == 0",
            r"""raw_s.replace('\\', "/").split('/').any(|seg| seg == "..")""",
            "baremetal_refuses_0o555_ancestor_with_zero_residue_and_backslash_traversal",
        ):
            self.assertIn(marker, text, f"install_handoff.rs missing marker: {marker}")

    def test_oobe_baremetal_parity_guards_and_tests(self) -> None:
        text = _norm(TARGETS["oobe.rs"])
        for marker in (
            "fn has_symlink_ancestor(path: &Path) -> bool",
            "(meta.permissions().mode() & 0o444) == 0",
            "(meta.permissions().mode() & 0o222) == 0",
            r"""s.replace('\\', "/").split('/').any(|seg| seg == "..")""",
            "baremetal_refuses_0o000_oobe_files_0o555_nested_ancestor_and_backslash_traversal",
        ):
            self.assertIn(marker, text, f"oobe.rs missing marker: {marker}")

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
