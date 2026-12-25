#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for
`shell/native/{build.rs,src/scroll.rs,src/tray_flyout.rs}`.
"""

from __future__ import annotations

import ast
import pathlib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
NATIVE = REPO / "shell" / "native"

TARGETS = {
    "build.rs": NATIVE / "build.rs",
    "scroll.rs": NATIVE / "src" / "scroll.rs",
    "tray_flyout.rs": NATIVE / "src" / "tray_flyout.rs",
}


def _norm(path: pathlib.Path) -> str:
    raw = path.read_text(encoding="utf-8")
    return (
        " ".join(raw.split())
        .replace("( ", "(")
        .replace(" )", ")")
        .replace(" .", ".")
    )


class TestBuildScrollAndTrayFlyoutBaremetalStrictParity(unittest.TestCase):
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

    def test_build_rs_remains_deterministic_offline_and_stdlib_only(self) -> None:
        raw = TARGETS["build.rs"].read_text(encoding="utf-8")
        self.assertIn('cargo:rustc-link-lib=dylib=gtk4-layer-shell', raw)
        self.assertIn('cargo:rerun-if-changed=build.rs', raw)
        for forbidden in ("std::env", "std::fs", "std::process", "Command::new"):
            self.assertNotIn(forbidden, raw)

    def test_scroll_and_tray_flyout_scrub_user_paths_and_bound_inputs(self) -> None:
        sc = _norm(TARGETS["scroll.rs"])
        for marker in (
            "scrub_surface_user_path(surface)",
            "sanitize_surface_name_scrubs_user_paths_and_separators",
            "clamp_scroll_delta",
            "clamp_viewport_offset",
        ):
            self.assertIn(marker, sc, f"scroll.rs missing marker: {marker}")

        tf = _norm(TARGETS["tray_flyout.rs"])
        for marker in (
            "crate::text::scrub_user_path(bounded)",
            "l.set_use_markup(false)",
            "sanitize_flyout_text_scrubs_posix_and_windows_user_paths",
        ):
            self.assertIn(marker, tf, f"tray_flyout.rs missing marker: {marker}")

    def test_json_rs_remains_byte_identical_to_security_verifier(self) -> None:
        shell_json = (NATIVE / "src" / "json.rs").read_bytes()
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
