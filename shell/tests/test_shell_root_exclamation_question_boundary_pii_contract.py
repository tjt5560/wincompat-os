#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone negative contract: Shell Python and Rust scrubbers redact
case-insensitive /root! and /root? while keeping /rootfs and /root-cert.pem
unchanged.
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

REDACT_CASES = (
    "/root!",
    "/ROOT!",
    "/Root!",
    "/root?",
    "/ROOT?",
    "/Root?",
    "check /root! now",
    "is it /root? yes",
    "both /root! and /ROOT? here",
)

PRESERVE_CASES = (
    "/rootfs",
    "/rootfs/etc/os-release",
    "/ROOTFS/etc/os-release",
    "/root-cert.pem",
    "keep /rootfs/etc/os-release and /root-cert.pem untouched",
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


class ShellRootExclamationQuestionBoundaryPiiContractTest(unittest.TestCase):
    def test_python_scrubbers_redact_root_excl_and_question_and_preserve_rootfs(
        self,
    ) -> None:
        for rel, var_name, can_import in PY_SCRUBBERS:
            path = REPO / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            pattern = _extract_regex_pattern(path, var_name)
            scrub = (
                _load_module(path, f"wcos_punct_{path.stem}")._scrub_pii
                if can_import
                else (lambda s, p=pattern: p.sub("<user-path>", str(s)))
            )

            for sample in REDACT_CASES:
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

            for sample in PRESERVE_CASES:
                out = scrub(sample)
                self.assertEqual(
                    out,
                    sample,
                    f"{rel} mangled non-home path {sample!r} -> {out!r}",
                )

    def test_rust_root_boundary_helpers_handle_excl_and_question(self) -> None:
        for rel in (
            "shell/native/src/text.rs",
            "shell/native/src/scroll.rs",
            "shell/native/src/compat_report.rs",
        ):
            src = (REPO / rel).read_text(encoding="utf-8")
            compact = " ".join(src.split())
            self.assertIn(
                "!(c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))",
                compact,
                f"{rel} missing generalized non-[A-Za-z0-9_-] boundary",
            )
            self.assertIn("/root!", src, f"{rel} missing /root! unit test")
            self.assertIn("/ROOT?", src, f"{rel} missing /ROOT? unit test")


if __name__ == "__main__":
    unittest.main()
