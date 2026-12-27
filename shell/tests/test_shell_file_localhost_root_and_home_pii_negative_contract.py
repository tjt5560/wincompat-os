#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone negative contract: Shell Python and Rust scrubbers redact
file://localhost/root, file://localhost/root/<path>, and
file://localhost/home/<user> (plus file:/// variants) while keeping
file://localhost/rootfs and file://localhost/root-cert.pem unchanged.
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

REDACT_ROOT_CASES = (
    "file://localhost/root",
    "file://localhost/ROOT",
    "file://localhost/root/secret.txt",
    "file://localhost/ROOT/secret.txt",
    "file:///root",
    "file:///root/secret.txt",
    "see file://localhost/root/secret.txt now",
)

REDACT_HOME_CASES = (
    "file://localhost/home/alice/secret.txt",
    "file://localhost/home/bob",
    "file://localhost/Users/carol/Documents/note.txt",
    "file:///home/alice/secret.txt",
    "open file://localhost/home/alice/secret.txt failed",
)

PRESERVE_CASES = (
    "file://localhost/rootfs",
    "file://localhost/rootfs/etc/os-release",
    "file://localhost/ROOTFS/etc/os-release",
    "file://localhost/root-cert.pem",
    "file:///rootfs/etc/os-release",
    "file:///root-cert.pem",
)


def _extract_regex_pattern(path: pathlib.Path, var_name: str) -> re.Pattern[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == var_name:
                    call = node.value
                    if (
                        isinstance(call, ast.Call)
                        and call.args
                        and isinstance(call.args[0], ast.Constant)
                        and isinstance(call.args[0].value, str)
                    ):
                        return re.compile(call.args[0].value, re.IGNORECASE)
    raise AssertionError(f"{path}: could not extract regex {var_name}")


def _load_module(path: pathlib.Path, mod_name: str):
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"failed to create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ShellFileLocalhostRootAndHomePiiNegativeContractTest(unittest.TestCase):
    def test_python_scrubbers_redact_file_localhost_root_and_home_and_preserve_rootfs(
        self,
    ) -> None:
        for rel, var_name, can_import in PY_SCRUBBERS:
            path = REPO / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            pattern = _extract_regex_pattern(path, var_name)
            scrub = (
                _load_module(path, f"wcos_flh_{path.stem}")._scrub_pii
                if can_import
                else (lambda s, p=pattern: p.sub("<user-path>", str(s)))
            )

            for sample in REDACT_ROOT_CASES:
                out = scrub(sample)
                self.assertIn(
                    "<user-path>",
                    out,
                    f"{rel} failed to redact {sample!r} -> {out!r}",
                )
                self.assertNotIn(
                    "/root",
                    out.lower(),
                    f"{rel} leaked /root in {sample!r} -> {out!r}",
                )

            for sample in REDACT_HOME_CASES:
                out = scrub(sample)
                self.assertIn(
                    "<user-path>",
                    out,
                    f"{rel} failed to redact {sample!r} -> {out!r}",
                )
                for leaked in ("alice", "bob", "carol", "/home/", "/users/"):
                    self.assertNotIn(
                        leaked,
                        out.lower(),
                        f"{rel} leaked {leaked!r} in {sample!r} -> {out!r}",
                    )

            for sample in PRESERVE_CASES:
                out = scrub(sample)
                self.assertEqual(
                    out,
                    sample,
                    f"{rel} mangled preserved URI {sample!r} -> {out!r}",
                )

    def test_rust_text_rs_locks_file_localhost_root_home_and_rootfs_unit_tests(
        self,
    ) -> None:
        src = (REPO / "shell/native/src/text.rs").read_text(encoding="utf-8")
        for expected in (
            'scrub_user_path("file://localhost/root/secret.txt")',
            'scrub_user_path("file://localhost/home/alice/secret.txt")',
            'scrub_user_path("file://localhost/rootfs/etc/os-release")',
            'scrub_user_path("file://localhost/root-cert.pem")',
        ):
            self.assertIn(
                expected,
                src,
                f"shell/native/src/text.rs missing unit test assertion: {expected}",
            )


if __name__ == "__main__":
    unittest.main()
