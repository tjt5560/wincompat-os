#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone negative contract: Shell Rust and Python path scrubbers redact
case-insensitive bare /root and /root/<subpath> while preserving /rootfs and
/root-cert.pem untouched.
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
)

REDACT_CASES = (
    "/root",
    "/ROOT",
    "/Root",
    "open /root failed",
    "open /root. retry",
    "see (/root) now",
    "see (/ROOT) now",
    "list [/root] ok",
    "a /root, b /root; c /root: done",
    "open /root/secret/key.pem failed",
    "open /ROOT/.config/wcos/shell.conf failed",
    "open /home/alice/file.txt failed",
    r"open C:\Users\bob\Desktop\x.png failed",
)

PRESERVE_CASES = (
    "/rootfs",
    "/rootfs/etc/os-release",
    "/ROOTFS/etc/os-release",
    "/root-cert.pem",
    "mounted /rootfs/etc/os-release and /root-cert.pem cleanly",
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


class ShellRootPiiAndRootfsPreservationContractTest(unittest.TestCase):
    def test_python_scrubbers_redact_root_and_preserve_rootfs(self) -> None:
        for rel, var_name, can_import in PY_SCRUBBERS:
            path = REPO / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            pattern = _extract_regex_pattern(path, var_name)
            scrub = (
                _load_module(path, f"wcos_scrub_{path.stem}")._scrub_pii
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
                self.assertNotIn(
                    "alice",
                    out,
                    f"{rel} leaked username in {sample!r} -> {out!r}",
                )
                self.assertNotIn(
                    "bob",
                    out,
                    f"{rel} leaked Windows username in {sample!r} -> {out!r}",
                )

            for sample in PRESERVE_CASES:
                out = scrub(sample)
                self.assertEqual(
                    out,
                    sample,
                    f"{rel} mangled non-home path {sample!r} -> {out!r}",
                )

    def test_rust_production_scrubbers_cover_case_insensitive_root_and_preserve_rootfs(
        self,
    ) -> None:
        text_rs = (REPO / "shell/native/src/text.rs").read_text(encoding="utf-8")
        self.assertIn("pub fn scrub_root_path(", text_rs)
        self.assertIn('eq_ignore_ascii_case(b"/root")', text_rs)
        self.assertIn('scrub_root_path(&out, "/<user-dir>")', text_rs)
        self.assertIn("/rootfs/etc/os-release", text_rs)
        self.assertIn("/root-cert.pem", text_rs)

        for rel, expected_call in (
            ("shell/native/src/main.rs", "crate::text::scrub_user_path(raw)"),
            (
                "shell/native/src/notice.rs",
                'crate::text::scrub_root_path(&out, "<user-path>")',
            ),
            (
                "shell/native/src/setup_migration.rs",
                'crate::text::scrub_root_path(&out, "/<user-dir>")',
            ),
            (
                "shell/native/src/start.rs",
                'crate::text::scrub_root_path(&out, "<user-path>")',
            ),
        ):
            src = (REPO / rel).read_text(encoding="utf-8")
            self.assertIn(expected_call, src, f"{rel} missing {expected_call}")
            self.assertIn("/rootfs", src, f"{rel} missing /rootfs unit test")
            self.assertIn("/ROOT", src, f"{rel} missing case-insensitive /ROOT unit test")

        scroll_rs = (REPO / "shell/native/src/scroll.rs").read_text(encoding="utf-8")
        self.assertIn('eq_ignore_ascii_case(b"/root")', scroll_rs)
        self.assertIn("/rootfs/etc/os-release", scroll_rs)

        compat_rs = (REPO / "shell/native/src/compat_report.rs").read_text(
            encoding="utf-8"
        )
        self.assertIn('eq_ignore_ascii_case(b"/root")', compat_rs)
        self.assertIn("/rootfs/etc/os-release", compat_rs)
        self.assertIn("/root-cert.pem", compat_rs)
        self.assertIn("/root.", compat_rs)


if __name__ == "__main__":
    unittest.main()
