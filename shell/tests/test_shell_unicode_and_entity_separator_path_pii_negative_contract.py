#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
r"""Standalone negative contract: Shell Python, Rust, and wcos-desktop-session
scrubbers redact %u005c, %u002f, &#92;, and &bsol; path separators (plus drop
any leftover "25" on /root%252fsecret.txt in wcos-desktop-session) while
preserving /rootfs, /root-cert.pem, and /rootfs\etc controls unchanged.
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
    "/home%u005calice/x",
    "/home%u005Calice/x",
    "/home%u002falice/x",
    "/home%u002Falice/x",
    "/home&#92;alice/x",
    "/home&#x5c;alice/x",
    "/home&bsol;alice/x",
    "/home&sol;alice/x",
    "open /home%u005calice/x and /home&#92;alice/x failed",
)

REDACT_ROOT_CASES = (
    "/root%u005csecret.txt",
    "/root%u002fsecret.txt",
    "/root&#92;secret.txt",
    "/root&#x5c;secret.txt",
    "/root&bsol;secret.txt",
    "file:///root%u005csecret.txt",
    "file:///root&#92;secret.txt",
    "/root%252fsecret.txt",
    "/root%255csecret.txt",
)

PRESERVE_CASES = (
    "/rootfs",
    "/rootfs/etc/os-release",
    "/root-cert.pem",
    r"/rootfs\etc",
    "/rootfs%u005cetc",
    "/rootfs&#92;etc",
    "/rootfs&bsol;etc",
    "100%25 ok",
)


def _load_scrubber(path: pathlib.Path, var_name: str, can_import: bool):
    if can_import:
        spec = importlib.util.spec_from_file_location(f"wcos_unient_{path.stem}", path)
        if spec is None or spec.loader is None:
            raise AssertionError(f"failed to create module spec for {path}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod._scrub_pii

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


class ShellUnicodeAndEntitySeparatorPathPiiNegativeContractTest(unittest.TestCase):
    def test_python_scrubbers_redact_unicode_and_entity_separators(self) -> None:
        for rel, var_name, can_import in PY_SCRUBBERS:
            path = REPO / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            scrub = _load_scrubber(path, var_name, can_import)

            for sample in REDACT_HOME_CASES:
                out = scrub(sample)
                self.assertIn("<user-path>", out, f"{rel} missed {sample!r} -> {out!r}")
                self.assertNotIn(
                    "alice", out.lower(), f"{rel} leaked alice in {sample!r} -> {out!r}"
                )

            for sample in REDACT_ROOT_CASES:
                out = scrub(sample)
                self.assertIn("<user-path>", out, f"{rel} missed {sample!r} -> {out!r}")
                self.assertNotIn(
                    "secret.txt",
                    out.lower(),
                    f"{rel} leaked secret.txt in {sample!r} -> {out!r}",
                )
                self.assertNotIn(
                    "25", out, f"{rel} left stray 25 in {sample!r} -> {out!r}"
                )

            for sample in PRESERVE_CASES:
                out = scrub(sample)
                self.assertEqual(
                    out, sample, f"{rel} altered control {sample!r} -> {out!r}"
                )

    def test_wcos_desktop_session_redacts_unicode_entity_and_double_encoded_root(
        self,
    ) -> None:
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

        for sample in REDACT_HOME_CASES:
            out = run_scrub(sample)
            self.assertIn("/<user-dir>", out, f"session missed {sample!r} -> {out!r}")
            self.assertNotIn(
                "alice", out.lower(), f"session leaked alice in {sample!r} -> {out!r}"
            )

        for sample in REDACT_ROOT_CASES:
            out = run_scrub(sample)
            self.assertIn("/<user-dir>", out, f"session missed {sample!r} -> {out!r}")
            self.assertNotIn(
                "secret.txt",
                out.lower(),
                f"session leaked secret.txt in {sample!r} -> {out!r}",
            )
            self.assertNotIn(
                "25", out, f"session left stray 25 in {sample!r} -> {out!r}"
            )

        self.assertEqual(run_scrub("/root%252fsecret.txt"), "/<user-dir>")
        self.assertEqual(run_scrub("/root%255csecret.txt"), "/<user-dir>")

        for sample in PRESERVE_CASES:
            out = run_scrub(sample)
            self.assertEqual(
                out, sample, f"session altered control {sample!r} -> {out!r}"
            )

    def test_rust_scrubbers_cover_unicode_and_entity_separators(self) -> None:
        rust_checks = (
            (
                "shell/native/src/text.rs",
                (
                    'b"%u005c"',
                    'b"&#92;"',
                    'b"&bsol;"',
                    "fn scrub_user_path_redacts_unicode_and_entity_separators_and_preserves_rootfs(",
                    "/home%u005calice/x",
                    "/root&#92;secret.txt",
                ),
            ),
            (
                "shell/native/src/scroll.rs",
                (
                    'b"%u005c"',
                    'b"&#92;"',
                    'b"&bsol;"',
                    "fn scrub_surface_user_path_redacts_unicode_and_entity_separators_and_preserves_rootfs(",
                    "/home%u005calice/x",
                    "/root&#92;secret.txt",
                ),
            ),
            (
                "shell/native/src/compat_report.rs",
                (
                    'b"%u005c"',
                    'b"&#92;"',
                    'b"&bsol;"',
                    "fn redact_comment_redacts_unicode_and_entity_separators_and_preserves_rootfs(",
                    "/home%u005calice/x",
                    "/root&#92;secret.txt",
                ),
            ),
            (
                "shell/native/src/notice.rs",
                (
                    "fn scrub_notice_redacts_unicode_and_entity_separators_and_preserves_rootfs(",
                    "/home%u005calice/x",
                    "/root&#92;secret.txt",
                ),
            ),
            (
                "shell/native/src/setup_migration.rs",
                (
                    "fn scrub_user_path_redacts_unicode_and_entity_separators_and_preserves_rootfs(",
                    "/home%u005calice/x",
                    "/root&#92;secret.txt",
                ),
            ),
            (
                "shell/native/src/start.rs",
                (
                    "fn scrub_start_error_redacts_unicode_and_entity_separators_and_preserves_rootfs(",
                    "/home%u005calice/x",
                    "/root&#92;secret.txt",
                ),
            ),
        )
        for rel, markers in rust_checks:
            text = (REPO / rel).read_text(encoding="utf-8")
            for marker in markers:
                self.assertIn(
                    marker, text, f"{rel} missing required marker {marker!r}"
                )


if __name__ == "__main__":
    unittest.main()
