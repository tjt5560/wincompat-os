#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone negative contract: Shell Python and Rust scrubbers redact
percent-encoded backslash user paths (/home%5Calice/x, /home%5calice/x,
%5Chome%5Calice%5Cx, file:///%5Croot%5Csecret.txt, /home%255Calice/x,
C:%5CUsers%5Calice%5Cx) while keeping /rootfs, /root-cert.pem, /%5Crootfs,
/rootfs%5Cetc, and 100%2525 ok completely unchanged.
"""
from __future__ import annotations

import ast
import importlib.util
import pathlib
import re
import subprocess
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]

PY_SCRUBBERS = (
    ("shell/mockup/fonts.py", "_USER_PATH_RE", True),
    ("shell/mockup/screenshot.py", "_USER_PATH_RE", False),
    ("shell/spike/harness/scoring.py", "_PII_PATH_RE", True),
    ("shell/spike/harness/spike_harness.py", "_PII_PATH_RE", True),
    ("shell/native/tests/atspi_nodes.py", "_USER_PATH_RE", True),
    ("shell/native/tests/live_shell_test.py", "_USER_PATH_RE", True),
    ("shell/native/tests/probe_window.py", "_USER_PATH_RE", True),
)

REDACT_HOME_CASES = (
    "/home%5Calice/x",
    "/home%5calice/x",
    "%5Chome%5Calice%5Cx",
    "/home%255Calice/x",
    "C:%5CUsers%5Calice%5Cx",
    "open /home%5Calice/x failed",
)

REDACT_ROOT_CASES = (
    "file:///%5Croot%5Csecret.txt",
    "file:///%5croot%5csecret.txt",
    "file://localhost/%5Croot%5Csecret.txt",
    "%5Croot%5Csecret.txt",
    "%5Croot",
)

PRESERVE_CASES = (
    "/rootfs",
    "/rootfs/etc/os-release",
    "/root-cert.pem",
    "/%5Crootfs",
    "/rootfs%5Cetc",
    "%5Crootfs%5Cetc",
    "%5Croot-cert.pem",
    "100%2525 ok",
    "keep /rootfs and /root-cert.pem and /%5Crootfs and /rootfs%5Cetc",
)


def _load_scrubber(path: pathlib.Path, var_name: str, can_import: bool):
    if can_import:
        spec = importlib.util.spec_from_file_location(f"wcos_bslpct_{path.stem}", path)
        if spec is None or spec.loader is None:
            raise AssertionError(f"failed to create module spec for {path}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod._scrub_pii

    # screenshot.py executes CLI code at import time; extract only the regex
    # assignment and def _scrub_pii via AST and execute them in an isolated dict.
    src = path.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(path))
    selected = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id == var_name for t in node.targets):
                selected.append(node)
        elif isinstance(node, ast.FunctionDef) and node.name == "_scrub_pii":
            selected.append(node)
    if len(selected) != 2:
        raise AssertionError(f"{path}: expected {var_name} and _scrub_pii in AST")
    mini_mod = ast.Module(body=selected, type_ignores=[])
    ast.fix_missing_locations(mini_mod)
    ns = {"re": re}
    exec(compile(mini_mod, str(path), "exec"), ns)
    return ns["_scrub_pii"]


class ShellEncodedBackslashPathPiiNegativeContractTest(unittest.TestCase):
    def test_python_scrubbers_redact_encoded_backslash_paths_and_preserve_controls(
        self,
    ) -> None:
        for rel, var_name, can_import in PY_SCRUBBERS:
            path = REPO / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            scrub = _load_scrubber(path, var_name, can_import)

            for sample in REDACT_HOME_CASES:
                out = scrub(sample)
                self.assertIn(
                    "<user-path>",
                    out,
                    f"{rel} failed to redact {sample!r} -> {out!r}",
                )
                self.assertNotIn(
                    "alice",
                    out.lower(),
                    f"{rel} leaked username in {sample!r} -> {out!r}",
                )

            for sample in REDACT_ROOT_CASES:
                out = scrub(sample)
                self.assertIn(
                    "<user-path>",
                    out,
                    f"{rel} failed to redact {sample!r} -> {out!r}",
                )
                self.assertNotIn(
                    "secret.txt",
                    out.lower(),
                    f"{rel} leaked root subpath in {sample!r} -> {out!r}",
                )

            for sample in PRESERVE_CASES:
                out = scrub(sample)
                self.assertEqual(
                    out,
                    sample,
                    f"{rel} altered control string {sample!r} -> {out!r}",
                )

            mixed = "open /home%5Calice/x with /%5Crootfs and /rootfs%5Cetc"
            mixed_out = scrub(mixed)
            self.assertIn("<user-path>", mixed_out, f"{rel} missed PII in mixed line")
            self.assertNotIn("alice", mixed_out.lower(), f"{rel} leaked username in mixed line")
            self.assertIn("/%5Crootfs", mixed_out, f"{rel} mangled /%5Crootfs in mixed line")
            self.assertIn("/rootfs%5Cetc", mixed_out, f"{rel} mangled /rootfs%5Cetc in mixed line")

    def test_rust_scrubbers_have_encoded_backslash_support_and_unit_tests(
        self,
    ) -> None:
        rust_checks = (
            (
                "shell/native/src/text.rs",
                (
                    "fn match_unix_user_prefix(",
                    "/home%5Calice/x",
                    "/home%5calice/x",
                    "%5Chome%5Calice%5Cx",
                    "file:///%5Croot%5Csecret.txt",
                    "/home%255Calice/x",
                    "/%5Crootfs",
                    "/rootfs%5Cetc",
                ),
            ),
            (
                "shell/native/src/scroll.rs",
                (
                    "fn scroll_match_unix_user_prefix(",
                    "/home%5Calice/x",
                    "/home%5calice/x",
                    "%5Chome%5Calice%5Cx",
                    "file:///%5Croot%5Csecret.txt",
                    "/home%255Calice/x",
                    "/%5Crootfs",
                    "/rootfs%5Cetc",
                ),
            ),
            (
                "shell/native/src/compat_report.rs",
                (
                    "fn report_match_unix_user_prefix(",
                    "/home%5Calice/x",
                    "/home%5calice/x",
                    "%5Chome%5Calice%5Cx",
                    "file:///%5Croot%5Csecret.txt",
                    "/home%255Calice/x",
                    "/%5Crootfs",
                    "/rootfs%5Cetc",
                ),
            ),
        )
        for rel, markers in rust_checks:
            text = (REPO / rel).read_text(encoding="utf-8")
            for marker in markers:
                self.assertIn(
                    marker,
                    text,
                    f"{rel} missing required encoded-backslash marker {marker!r}",
                )


    def test_wcos_desktop_session_scrubber_redacts_percent_encoded_paths(self) -> None:
        session = REPO / "shell" / "session" / "wcos-desktop-session"
        self.assertTrue(session.is_file(), "missing shell/session/wcos-desktop-session")
        fn_src = subprocess.check_output(
            ["sed", "-n", "/^scrub_user_path()/,/^}/p", str(session)],
            text=True,
        )
        self.assertIn("scrub_user_path()", fn_src)

        def run_scrub(sample: str) -> str:
            res = subprocess.run(
                ["sh", "-eu", "-c", f'{fn_src}\nscrub_user_path "$1"', "sh", sample],
                capture_output=True,
                text=True,
                check=True,
                env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"},
            )
            return res.stdout

        encoded_home_cases = (
            "/home%2falice/x",
            "/home%2Falice/x",
            "/home%5calice%5cx",
            "/home%5Calice/x",
            "%5Chome%5Calice%5Cx",
            "/home%255Calice/x",
            "/home%252falice/x",
            "C:%5CUsers%5Calice%5Cx",
            "open /home%5calice%5cx failed",
        )
        for sample in encoded_home_cases:
            out = run_scrub(sample)
            self.assertIn(
                "/<user-dir>",
                out,
                f"wcos-desktop-session failed to redact {sample!r} -> {out!r}",
            )
            self.assertNotIn(
                "alice",
                out.lower(),
                f"wcos-desktop-session leaked username in {sample!r} -> {out!r}",
            )

        encoded_root_cases = (
            "/root%2Fsecret.txt",
            "/root%2fsecret.txt",
            "/root%5csecret.txt",
            "/root%5Csecret.txt",
            "/root%255csecret.txt",
            "/root%252fsecret.txt",
            "file:///root%2Fsecret.txt",
            "file:///root%5csecret.txt",
            "file:///%5Croot%5Csecret.txt",
            "%5Croot%5Csecret.txt",
            "%5Croot",
        )
        for sample in encoded_root_cases:
            out = run_scrub(sample)
            self.assertIn(
                "/<user-dir>",
                out,
                f"wcos-desktop-session failed to redact {sample!r} -> {out!r}",
            )
            self.assertNotIn(
                "secret.txt",
                out.lower(),
                f"wcos-desktop-session leaked root subpath in {sample!r} -> {out!r}",
            )

        for sample in PRESERVE_CASES + (r"/rootfs\etc",):
            out = run_scrub(sample)
            self.assertEqual(
                out,
                sample,
                f"wcos-desktop-session altered control {sample!r} -> {out!r}",
            )

        mixed = (
            "A=/home%2falice/x B=/home%5calice%5cx C=/root%2Fsecret.txt "
            "D=/root%5csecret.txt E=/rootfs F=/root-cert.pem G=/rootfs%5Cetc "
            "H=/%5Crootfs"
        )
        mixed_out = run_scrub(mixed)
        self.assertNotIn("alice", mixed_out.lower(), f"mixed leaked alice: {mixed_out!r}")
        self.assertNotIn(
            "secret.txt", mixed_out.lower(), f"mixed leaked secret.txt: {mixed_out!r}"
        )
        self.assertIn("E=/rootfs", mixed_out)
        self.assertIn("F=/root-cert.pem", mixed_out)
        self.assertIn("G=/rootfs%5Cetc", mixed_out)
        self.assertIn("H=/%5Crootfs", mixed_out)

if __name__ == "__main__":
    unittest.main()
