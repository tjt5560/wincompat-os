#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for
`shell/native/src/{apps.rs,launch.rs,settings.rs,personalize.rs,pinned.rs,start.rs}`.
"""

from __future__ import annotations

import ast
import pathlib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"

TARGETS = {
    "apps.rs": SRC / "apps.rs",
    "launch.rs": SRC / "launch.rs",
    "settings.rs": SRC / "settings.rs",
    "personalize.rs": SRC / "personalize.rs",
    "pinned.rs": SRC / "pinned.rs",
    "start.rs": SRC / "start.rs",
}


def _norm(path: pathlib.Path) -> str:
    raw = path.read_text(encoding="utf-8")
    return (
        " ".join(raw.split())
        .replace("( ", "(")
        .replace(" )", ")")
        .replace(" .", ".")
    )


class TestAppsLaunchSettingsPersonalizePinnedStartBaremetalStrictParity(unittest.TestCase):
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

    def test_settings_and_personalize_readonly_ancestor_and_unreadable_guards(self) -> None:
        st = _norm(TARGETS["settings.rs"])
        for marker in (
            "(fmeta.permissions().mode() & 0o444) == 0",
            "(am.permissions().mode() & 0o222) == 0",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
        ):
            self.assertIn(marker, st, f"settings.rs missing marker: {marker}")

        pers = _norm(TARGETS["personalize.rs"])
        for marker in (
            "(fmeta.permissions().mode() & 0o444) == 0",
            "(meta.permissions().mode() & 0o222) == 0",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
        ):
            self.assertIn(marker, pers, f"personalize.rs missing marker: {marker}")

    def test_launch_pinned_start_and_apps_parity(self) -> None:
        ln = _norm(TARGETS["launch.rs"])
        self.assertIn("(fmeta.permissions().mode() & 0o444) == 0", ln)
        self.assertIn("crate::text::scrub_user_path(msg)", ln)

        pn = _norm(TARGETS["pinned.rs"])
        self.assertIn("(fmeta.permissions().mode() & 0o444) == 0", pn)
        self.assertIn("O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY", pn)

        sr = _norm(TARGETS["start.rs"])
        self.assertIn("(meta.permissions().mode() & 0o444) == 0", sr)
        self.assertIn("(fmeta.permissions().mode() & 0o444) == 0", sr)

        apps_prod = "\n".join(
            l
            for l in TARGETS["apps.rs"].read_text(encoding="utf-8").split("#[cfg(test)]")[0].splitlines()
            if not l.lstrip().startswith("//")
        )
        for forbidden in ("std::fs", "OpenOptions", "Command::new"):
            self.assertNotIn(forbidden, apps_prod)

    def test_json_rs_remains_byte_identical_to_security_verifier(self) -> None:
        shell_json = (SRC / "json.rs").read_bytes()
        sec_json = (REPO / "security" / "rust-verifier" / "src" / "json.rs").read_bytes()
        self.assertEqual(shell_json, sec_json)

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
