#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone negative contract: Shell Python and Rust scrubbers redact
percent-encoded user paths (/home%2Falice/x, /home%2falice/x, %2Fhome%2Falice/x,
file:///%72oot/secret.txt, %2Froot%2Fsecret.txt) while keeping plain and
percent-encoded /rootfs and /root-cert.pem completely unchanged.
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
    "/home%2Falice/x",
    "/home%2falice/x",
    "%2Fhome%2Falice/x",
    "%2fhome%2falice%2Fx",
    "open /home%2Falice/x failed",
    "file://localhost%2Fhome%2Falice/secret.txt",
)

REDACT_ROOT_CASES = (
    "file:///%72oot/secret.txt",
    "file:///%52oot/secret.txt",
    "file://localhost/%72oot/secret.txt",
    "%2Froot%2Fsecret.txt",
    "%2Froot",
    "%2fROOT/secret.txt",
)

PRESERVE_CASES = (
    "/rootfs",
    "/rootfs/etc/os-release",
    "/root-cert.pem",
    "%2Frootfs/etc/os-release",
    "file:///%72ootfs/etc/os-release",
    "%2Froot-cert.pem",
    "keep %2Frootfs/etc/os-release and file:///%72ootfs/etc/os-release and %2Froot-cert.pem",
    "progress 100% done foo%ZZbar",
)


def _load_scrubber(path: pathlib.Path, var_name: str, can_import: bool):
    if can_import:
        spec = importlib.util.spec_from_file_location(f"wcos_pct_{path.stem}", path)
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


class ShellPercentEncodedPathPiiNegativeContractTest(unittest.TestCase):
    def test_python_scrubbers_redact_percent_encoded_paths_and_preserve_rootfs(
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
                self.assertNotIn(
                    "/root",
                    out.lower(),
                    f"{rel} leaked /root in {sample!r} -> {out!r}",
                )
                self.assertNotIn(
                    "%72oot",
                    out.lower(),
                    f"{rel} leaked %72oot in {sample!r} -> {out!r}",
                )

            for sample in PRESERVE_CASES:
                out = scrub(sample)
                self.assertEqual(
                    out,
                    sample,
                    f"{rel} mangled preserved text {sample!r} -> {out!r}",
                )

    def test_rust_scrubbers_include_percent_aware_redaction_and_unit_tests(
        self,
    ) -> None:
        for rel, fn_name in (
            ("shell/native/src/text.rs", "scrub_user_path_percent_aware"),
            ("shell/native/src/scroll.rs", "scrub_surface_user_path_percent_aware"),
            ("shell/native/src/compat_report.rs", "redact_unix_paths_percent_aware"),
        ):
            src = (REPO / rel).read_text(encoding="utf-8")
            self.assertIn(fn_name, src, f"{rel} missing {fn_name}")
            for marker in (
                "/home%2Falice/x",
                "/home%2falice/x",
                "%2Fhome%2Falice/x",
                "file:///%72oot/secret.txt",
                "file:///%72ootfs/etc/os-release",
                "%2Froot-cert.pem",
            ):
                self.assertIn(marker, src, f"{rel} missing unit test case {marker}")


if __name__ == "__main__":
    unittest.main()
