# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract tests for explorer_desktop, shell_scroll, shell_session, and shell_themes."""

import ast
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SMOKE_DIR = REPO_ROOT / "testing" / "smoke"
sys.path.insert(0, str(SMOKE_DIR))

import explorer_desktop as exp  # noqa: E402
import shell_scroll as scroll  # noqa: E402
import shell_session as sess  # noqa: E402
import shell_themes as themes  # noqa: E402

SCRIPTS = (
    SMOKE_DIR / "explorer_desktop.py",
    SMOKE_DIR / "shell_scroll.py",
    SMOKE_DIR / "shell_session.py",
    SMOKE_DIR / "shell_themes.py",
)

FORBIDDEN_NET_MODULES = {
    "urllib",
    "urllib.request",
    "http",
    "http.client",
    "requests",
    "httpx",
    "ftplib",
    "smtplib",
}


def _run_cli(script: pathlib.Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


class TestExplorerAndShellSmokeBoundaryContract(unittest.TestCase):
    def test_ast_zero_network_and_no_shell_true(self):
        for script in SCRIPTS:
            tree = ast.parse(script.read_text(encoding="utf-8"), filename=str(script))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(alias.name, FORBIDDEN_NET_MODULES, str(script))
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, str(script))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(node.module, FORBIDDEN_NET_MODULES, str(script))
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, str(script))
                elif isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell":
                            self.assertFalse(
                                isinstance(kw.value, ast.Constant) and kw.value.value is True,
                                f"{script} uses shell=True",
                            )

    def test_shell_session_guards_paths_names_and_0700_0600_perms(self):
        with tempfile.TemporaryDirectory(prefix="wcos-sess-contract-") as td:
            root = pathlib.Path(td)
            fake_bin = root / "wcos-shell"
            fake_bin.write_bytes(b"#!/bin/sh\n")
            out_dir = root / "out"
            out_dir.mkdir()

            for bad_name in ("", "../evil", "a/b", "bad name"):
                with self.assertRaises(ValueError):
                    sess.Session(fake_bin, out_dir, name=bad_name)
            for bad_path in ("/dev/null", "/proc/self/exe", "../escape"):
                with self.assertRaises(ValueError):
                    sess.Session(bad_path, out_dir)
                with self.assertRaises(ValueError):
                    sess.Session(fake_bin, bad_path)

            s = sess.Session(fake_bin, out_dir, name="live", settings="theme = aurora\n")
            try:
                self.assertEqual(stat.S_IMODE(s.tmp.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(s.settings.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE((s.tmp / "start-shell").stat().st_mode), 0o700)
            finally:
                shutil.rmtree(s.tmp, ignore_errors=True)

    def test_explorer_desktop_rejects_unsafe_paths_fifos_and_bad_timeout(self):
        with tempfile.TemporaryDirectory(prefix="wcos-exp-contract-") as td:
            root = pathlib.Path(td)
            vdir = root / "v"
            vdir.mkdir()
            os.mkfifo(vdir / "serial.log")
            with self.assertRaises(ValueError):
                exp.verdict(vdir)

            for cli_args in (
                ("--verdict-only", "/proc"),
                ("--verdict-only", "../escape"),
                ("--verdict-only", str(vdir)),
                ("--image", "/dev/null"),
                ("--timeout", "0"),
            ):
                res = _run_cli(SMOKE_DIR / "explorer_desktop.py", *cli_args)
                self.assertEqual(res.returncode, 2, f"args={cli_args} stderr={res.stderr!r}")

    def test_shell_themes_and_scroll_reject_dups_nan_fifos_unsafe_paths_and_write_0600(self):
        with tempfile.TemporaryDirectory(prefix="wcos-shell-smoke-contract-") as td:
            root = pathlib.Path(td)
            dup_themes = root / "dup_themes"
            dup_themes.mkdir()
            (dup_themes / "facts.json").write_text('{"a": 1, "a": 2}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                themes.verdict(dup_themes)

            nan_scroll = root / "nan_scroll"
            nan_scroll.mkdir()
            (nan_scroll / "results.json").write_text('{"fps": NaN}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                scroll.verdict(nan_scroll)

            fifo_themes = root / "fifo_themes"
            fifo_themes.mkdir()
            os.mkfifo(fifo_themes / "aurora.ppm")
            with self.assertRaises(ValueError):
                themes.verdict(fifo_themes)

            out_json = root / "nested" / "facts.json"
            themes._write_json_atomic_0600(out_json, {"ok": True})
            self.assertEqual(stat.S_IMODE(out_json.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(out_json.parent.stat().st_mode), 0o700)
            with self.assertRaises(ValueError):
                themes._write_json_atomic_0600(root / "bad.json", {"x": float("inf")})

            for cli_args in (
                ("--verdict-only", "/proc"),
                ("--verdict-only", "../escape"),
                ("--verdict-only", str(dup_themes)),
                ("--bin", "/dev/null"),
                ("--out", "../escape"),
            ):
                res = _run_cli(SMOKE_DIR / "shell_themes.py", *cli_args)
                self.assertEqual(res.returncode, 2, f"shell_themes args={cli_args} stderr={res.stderr!r}")

            for cli_args in (
                ("--verdict-only", "/proc"),
                ("--verdict-only", "../escape"),
                ("--verdict-only", str(nan_scroll)),
                ("--bin", "/dev/null"),
                ("--out", "../escape"),
                ("--seconds", "0"),
            ):
                res = _run_cli(SMOKE_DIR / "shell_scroll.py", *cli_args)
                self.assertEqual(res.returncode, 2, f"shell_scroll args={cli_args} stderr={res.stderr!r}")


if __name__ == "__main__":
    unittest.main()
