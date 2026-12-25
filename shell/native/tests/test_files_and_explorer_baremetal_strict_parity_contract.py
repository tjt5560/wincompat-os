#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for
`shell/native/src/{fsops.rs,local_files.rs,files_tabs_archive.rs,explorer.rs,quick_look.rs,batch_rename.rs}`.
"""

from __future__ import annotations

import ast
import pathlib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"

TARGETS = {
    "fsops.rs": SRC / "fsops.rs",
    "local_files.rs": SRC / "local_files.rs",
    "files_tabs_archive.rs": SRC / "files_tabs_archive.rs",
    "explorer.rs": SRC / "explorer.rs",
    "quick_look.rs": SRC / "quick_look.rs",
    "batch_rename.rs": SRC / "batch_rename.rs",
}


def _norm(path: pathlib.Path) -> str:
    raw = path.read_text(encoding="utf-8")
    return (
        " ".join(raw.split())
        .replace("( ", "(")
        .replace(" )", ")")
        .replace(" .", ".")
    )


class TestFilesAndExplorerBaremetalStrictParity(unittest.TestCase):
    def test_spdx_safe_rust_and_zero_network(self) -> None:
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

    def test_fsops_and_batch_rename_readonly_and_unreadable_guards(self) -> None:
        fsops = _norm(TARGETS["fsops.rs"])
        for marker in (
            "(opened.mode() & 0o444) == 0",
            "(pm.mode() & 0o222) == 0",
            "(am.mode() & 0o222) == 0",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
        ):
            self.assertIn(marker, fsops, f"fsops.rs missing marker: {marker}")

        br = _norm(TARGETS["batch_rename.rs"])
        for marker in (
            "(dir_meta.permissions().mode() & 0o222) == 0",
            'refusing batch rename in read-only directory',
            'undo refused: directory is read-only or unavailable',
            "crate::text::scrub_user_path(&e.to_string())",
        ):
            self.assertIn(marker, br, f"batch_rename.rs missing marker: {marker}")

    def test_local_files_archive_explorer_and_quick_look_parity(self) -> None:
        lf = _norm(TARGETS["local_files.rs"])
        self.assertIn("(fmeta.permissions().mode() & 0o444) == 0", lf)
        self.assertIn("O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY", lf)

        arch = _norm(TARGETS["files_tabs_archive.rs"])
        self.assertIn("(meta.permissions().mode() & 0o444) == 0", arch)

        exp = _norm(TARGETS["explorer.rs"])
        self.assertIn("wcos_shell::text::scrub_user_path(&e.to_string())", exp)

        ql = _norm(TARGETS["quick_look.rs"])
        self.assertIn("(meta.permissions().mode() & 0o444) == 0", ql)
        self.assertIn("(fmeta.permissions().mode() & 0o444) == 0", ql)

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
