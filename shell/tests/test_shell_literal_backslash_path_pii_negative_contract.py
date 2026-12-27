#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone negative contract: Shell Python, POSIX shell, and Rust scrubbers
redact literal backslash user paths (/home\\alice/x,
/home\\alice\\Documents\\notes.txt, \\home\\alice\\x, /Users\\alice\\x,
\\Users\\alice\\x, /root\\secret.txt, \\root\\secret.txt) while keeping
/rootfs, /rootfs/etc/os-release, /root-cert.pem, and /rootfs\\etc completely
unchanged.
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
    r"/home\alice/x",
    r"/home\alice\Documents\notes.txt",
    r"\home\alice\x",
    r"/Users\alice\x",
    r"\Users\alice\x",
    r"/run\media\alice\usb\x",
    r"\media\alice\x",
    r"\mnt\alice\x",
    r"C:\Users\alice\x",
    r"open /home\alice\Documents\notes.txt failed",
)

REDACT_ROOT_CASES = (
    r"/root\secret.txt",
    r"file:///root\secret.txt",
    r"\root\secret.txt",
    r"file:///\root\secret.txt",
    r"file://localhost/\root\secret.txt",
    r"open /root\secret.txt failed",
)

PRESERVE_CASES = (
    "/rootfs",
    "/rootfs/etc/os-release",
    "/root-cert.pem",
    r"/rootfs\etc",
    r"\rootfs",
    r"/\rootfs",
    r"\rootfs\etc",
    r"\root-cert.pem",
    r"keep /rootfs and /root-cert.pem and /rootfs\etc",
)


def _load_scrubber(path: pathlib.Path, var_name: str, can_import: bool):
    if can_import:
        spec = importlib.util.spec_from_file_location(f"wcos_litbsl_{path.stem}", path)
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


class ShellLiteralBackslashPathPiiNegativeContractTest(unittest.TestCase):
    def test_python_scrubbers_redact_literal_backslash_paths_and_preserve_controls(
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

            mixed = r"open /home\alice\Documents\notes.txt and /root\secret.txt with /rootfs and /root-cert.pem and /rootfs\etc"
            mixed_out = scrub(mixed)
            self.assertIn("<user-path>", mixed_out, f"{rel} missed PII in mixed line")
            self.assertNotIn("alice", mixed_out.lower(), f"{rel} leaked username in mixed line")
            self.assertNotIn("secret.txt", mixed_out.lower(), f"{rel} leaked root subpath in mixed line")
            self.assertIn("/rootfs", mixed_out, f"{rel} mangled /rootfs in mixed line")
            self.assertIn("/root-cert.pem", mixed_out, f"{rel} mangled /root-cert.pem in mixed line")
            self.assertIn(r"/rootfs\etc", mixed_out, f"{rel} mangled /rootfs\\etc in mixed line")

    def test_wcos_desktop_session_scrubber_redacts_literal_backslash_paths(
        self,
    ) -> None:
        script = REPO / "shell/session/wcos-desktop-session"
        self.assertTrue(script.is_file(), "missing shell/session/wcos-desktop-session")
        sh_syntax = subprocess.run(
            ["sh", "-n", str(script)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(sh_syntax.returncode, 0, sh_syntax.stderr)

        payload = (
            r"A=/home\alice/x B=/home\alice\Documents\notes.txt "
            r"C=\home\alice\x D=/Users\alice\x E=\Users\alice\x "
            r"F=/root\secret.txt F2=file:///root\secret.txt G=/rootfs H=/root-cert.pem I=/rootfs\etc"
        )
        cmd = (
            f"eval \"$(sed -n '/^scrub_user_path()/,/^}}/p' {str(script)!r})\"; "
            'scrub_user_path "$1"'
        )
        res = subprocess.run(
            ["sh", "-c", cmd, "sh", payload],
            capture_output=True,
            text=True,
            check=False,
            env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"},
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        out = res.stdout
        self.assertNotIn("alice", out.lower(), f"wcos-desktop-session leaked username: {out!r}")
        self.assertNotIn("secret.txt", out.lower(), f"wcos-desktop-session leaked /root subpath: {out!r}")
        self.assertIn("/<user-dir>", out, f"wcos-desktop-session missing redaction: {out!r}")
        self.assertIn("G=/rootfs", out, f"wcos-desktop-session mangled /rootfs: {out!r}")
        self.assertIn("H=/root-cert.pem", out, f"wcos-desktop-session mangled /root-cert.pem: {out!r}")
        self.assertIn(r"I=/rootfs\etc", out, f"wcos-desktop-session mangled /rootfs\\etc: {out!r}")

    def test_rust_scrubbers_have_literal_backslash_support_and_unit_tests(
        self,
    ) -> None:
        rust_checks = (
            (
                "shell/native/src/text.rs",
                (
                    "fn scrub_user_path_redacts_literal_backslash_paths_and_preserves_rootfs(",
                    r"/home\alice/x",
                    r"/home\alice\Documents\notes.txt",
                    r"\home\alice\x",
                    r"/Users\alice\x",
                    r"\Users\alice\x",
                    r"/root\secret.txt",
                    r"file:///root\secret.txt",
                    "contains(\"secret.txt\")",
                    r"/rootfs\etc",
                ),
            ),
            (
                "shell/native/src/scroll.rs",
                (
                    "fn scrub_surface_user_path_redacts_literal_backslash_paths_and_preserves_rootfs(",
                    r"/home\alice/x",
                    r"/home\alice\Documents\notes.txt",
                    r"\home\alice\x",
                    r"/Users\alice\x",
                    r"\Users\alice\x",
                    r"/root\secret.txt",
                    r"file:///root\secret.txt",
                    "contains(\"secret.txt\")",
                    r"/rootfs\etc",
                ),
            ),
            (
                "shell/native/src/compat_report.rs",
                (
                    r"/home\alice/x",
                    r"/home\alice\Documents\notes.txt",
                    r"\home\alice\x",
                    r"/Users\alice\x",
                    r"\Users\alice\x",
                    r"/root\secret.txt",
                    r"file:///root\secret.txt",
                    "contains(\"secret.txt\")",
                    r"/rootfs\etc",
                ),
            ),
            (
                "shell/native/src/notice.rs",
                (
                    "crate::text::scrub_user_path(",
                    "fn scrub_notice_redacts_literal_backslash_paths_and_preserves_rootfs(",
                    r"/home\alice/x",
                    r"file:///root\secret.txt",
                    "contains(\"secret.txt\")",
                    r"/rootfs\etc",
                ),
            ),
            (
                "shell/native/src/setup_migration.rs",
                (
                    "crate::text::scrub_user_path(raw)",
                    "fn scrub_user_path_redacts_literal_backslash_paths_and_preserves_rootfs(",
                    r"/home\alice/x",
                    r"file:///root\secret.txt",
                    "contains(\"secret.txt\")",
                    r"/rootfs\etc",
                ),
            ),
            (
                "shell/native/src/start.rs",
                (
                    "crate::text::scrub_user_path(",
                    "fn scrub_start_error_redacts_literal_backslash_paths_and_preserves_rootfs(",
                    r"/home\alice/x",
                    r"file:///root\secret.txt",
                    "contains(\"secret.txt\")",
                    r"/rootfs\etc",
                ),
            ),
        )
        for rel, markers in rust_checks:
            text = (REPO / rel).read_text(encoding="utf-8")
            for marker in markers:
                self.assertIn(
                    marker,
                    text,
                    f"{rel} missing required literal-backslash marker {marker!r}",
                )


if __name__ == "__main__":
    unittest.main()
