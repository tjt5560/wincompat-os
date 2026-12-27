#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone negative contract: Shell Python and Rust scrubbers redact
double-encoded user paths (/home%252Falice/x, /home%252falice/x,
%252Fhome%252Falice/x, file:///%2572oot/secret.txt) while keeping plain and
double-encoded /rootfs, /root-cert.pem, and 100%2525 ok completely unchanged.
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
    "/home%252Falice/x",
    "/home%252falice/x",
    "%252Fhome%252Falice/x",
    "%252fhome%252falice%252Fx",
    "open /home%252Falice/x failed",
    "file://localhost%252Fhome%252Falice/secret.txt",
)

REDACT_ROOT_CASES = (
    "file:///%2572oot/secret.txt",
    "file:///%2552oot/secret.txt",
    "file://localhost/%2572oot/secret.txt",
    "%252Froot%252Fsecret.txt",
    "%252Froot",
    "%252fROOT/secret.txt",
)

PRESERVE_CASES = (
    "/rootfs",
    "/rootfs/etc/os-release",
    "/root-cert.pem",
    "%252Frootfs/etc/os-release",
    "file:///%2572ootfs/etc/os-release",
    "%252Froot-cert.pem",
    "file:///%2572oot-cert.pem",
    "100%2525 ok",
    "100%25 ok",
    "keep %252Frootfs/etc/os-release and file:///%2572ootfs/etc/os-release and %252Froot-cert.pem and 100%2525 ok",
)


def _load_scrubber(path: pathlib.Path, var_name: str, can_import: bool):
    if can_import:
        spec = importlib.util.spec_from_file_location(f"wcos_dblpct_{path.stem}", path)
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


class ShellDoubleEncodedPathPiiNegativeContractTest(unittest.TestCase):
    def test_python_scrubbers_redact_double_encoded_paths_and_preserve_controls(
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

            mixed = "open /home%252Falice/x with %252Frootfs/etc/os-release and 100%2525 ok"
            mixed_out = scrub(mixed)
            self.assertIn("<user-path>", mixed_out, f"{rel} missed PII in mixed line")
            self.assertNotIn("alice", mixed_out.lower(), f"{rel} leaked username in mixed line")
            self.assertIn(
                "%252Frootfs/etc/os-release",
                mixed_out,
                f"{rel} mangled encoded rootfs in mixed line",
            )
            self.assertIn("100%2525 ok", mixed_out, f"{rel} mangled 100%2525 ok in mixed line")

    def test_rust_scrubbers_have_iterative_percent_decode_and_double_encoded_tests(
        self,
    ) -> None:
        rust_checks = (
            (
                "shell/native/src/text.rs",
                (
                    "fn decode_percent_once_with_spans(",
                    "fn decode_percent_with_spans(",
                    "/home%252Falice/x",
                    "/home%252falice/x",
                    "%252Fhome%252Falice/x",
                    "file:///%2572oot/secret.txt",
                    "file:///%2572ootfs/etc/os-release",
                    "%252Frootfs/etc/os-release",
                    "%252Froot-cert.pem",
                    "100%2525 ok",
                ),
            ),
            (
                "shell/native/src/scroll.rs",
                (
                    "fn scroll_decode_percent_once_with_spans(",
                    "fn scroll_decode_percent_with_spans(",
                    "/home%252Falice/x",
                    "/home%252falice/x",
                    "%252Fhome%252Falice/x",
                    "file:///%2572oot/secret.txt",
                    "file:///%2572ootfs/etc/os-release",
                    "%252Frootfs/etc/os-release",
                    "%252Froot-cert.pem",
                    "100%2525 ok",
                ),
            ),
            (
                "shell/native/src/compat_report.rs",
                (
                    "fn report_decode_percent_once_with_spans(",
                    "fn report_decode_percent_with_spans(",
                    "/home%252Falice/x",
                    "/home%252falice/x",
                    "%252Fhome%252Falice/x",
                    "file:///%2572oot/secret.txt",
                    "file:///%2572ootfs/etc/os-release",
                    "%252Frootfs/etc/os-release",
                    "%252Froot-cert.pem",
                    "100%2525 ok",
                ),
            ),
        )
        for rel, markers in rust_checks:
            text = (REPO / rel).read_text(encoding="utf-8")
            for marker in markers:
                self.assertIn(
                    marker,
                    text,
                    f"{rel} missing required double-encoded marker {marker!r}",
                )


if __name__ == "__main__":
    unittest.main()
