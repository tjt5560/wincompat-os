#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone negative contract: _scrub_pii in shell/native/tests/{atspi_nodes,
live_shell_test,probe_window}.py redacts case-insensitive bare /root and
/root/<subpath> while preserving /rootfs and /root-cert.pem untouched.
"""
from __future__ import annotations

import importlib.util
import pathlib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]

TARGET_MODULES = (
    "shell/native/tests/atspi_nodes.py",
    "shell/native/tests/live_shell_test.py",
    "shell/native/tests/probe_window.py",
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
    "/root/secret.txt",
    "open /root/secret.txt failed",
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


def _load_module(path: pathlib.Path, mod_name: str):
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"failed to create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ShellNativeTestsRootPiiAndRootfsPreservationContractTest(unittest.TestCase):
    def test_scrub_pii_redacts_root_and_preserves_rootfs(self) -> None:
        for rel in TARGET_MODULES:
            path = REPO / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            mod = _load_module(path, f"wcos_native_test_{path.stem}")
            scrub = mod._scrub_pii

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


if __name__ == "__main__":
    unittest.main()
