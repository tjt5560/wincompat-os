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


if __name__ == "__main__":
    unittest.main()
