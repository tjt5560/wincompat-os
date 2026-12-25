#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract tests for explorer_desktop, shell_live, hypothesis_check, and rust_check.

Verifies symlink/FIFO refusal, missing/unreadable/corrupt inputs, and 0o555 read-only output dirs
fail closed with zero tracebacks and zero partial files, with zero network and zero QEMU.
"""
from __future__ import annotations

import ast
import contextlib
import io
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[3]
EXPLORER_DESKTOP = REPO / "testing/smoke/explorer_desktop.py"
SHELL_LIVE = REPO / "testing/smoke/shell_live.py"
HYPOTHESIS_CHECK = REPO / "testing/ci/hypothesis_check.py"
RUST_CHECK = REPO / "testing/ci/rust_check.py"

sys.path.insert(0, str(REPO / "testing/smoke"))
sys.path.insert(0, str(REPO / "testing/ci"))
import explorer_desktop  # noqa: E402
import rust_check  # noqa: E402
import shell_live  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset({"urllib", "http", "requests", "ftplib", "smtplib", "xmlrpc"})


def _run(script: pathlib.Path, *args: str, cwd: pathlib.Path | None = None, env: dict[str, str] | None = None):
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(cwd or REPO),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


class TestExplorerDesktopFailClosed(unittest.TestCase):
    def test_symlink_fifo_missing_and_unreadable_verdict_dir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-exp-fc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            link_dir = root / "link"
            link_dir.symlink_to(real_dir)
            fifo_path = root / "fifo"
            os.mkfifo(fifo_path)

            for bad in (link_dir, fifo_path, root / "missing"):
                p = _run(EXPLORER_DESKTOP, "--verdict-only", str(bad))
                self.assertEqual(p.returncode, 2, msg=f"{bad}: {p.stdout}\n{p.stderr}")
                self.assertNotIn("Traceback", p.stderr)
                self.assertNotIn("Traceback", p.stdout)

            # Symlinked serial.log inside verdict dir
            sym_dir = root / "sym_serial"
            sym_dir.mkdir()
            target = root / "target.log"
            target.write_text("WCOS-SYSTEMD-OK\n", encoding="utf-8")
            (sym_dir / "serial.log").symlink_to(target)
            p = _run(EXPLORER_DESKTOP, "--verdict-only", str(sym_dir))
            self.assertEqual(p.returncode, 2, msg=p.stderr)
            self.assertNotIn("Traceback", p.stderr)

            # Unreadable 0o000 serial.log inside verdict dir
            unr_dir = root / "unreadable_serial"
            unr_dir.mkdir()
            slog = unr_dir / "serial.log"
            slog.write_text("WCOS-SYSTEMD-OK\n", encoding="utf-8")
            slog.chmod(0o000)
            try:
                if os.geteuid() != 0:
                    p = _run(EXPLORER_DESKTOP, "--verdict-only", str(unr_dir))
                    self.assertEqual(p.returncode, 2, msg=p.stderr)
                    self.assertNotIn("Traceback", p.stderr)
            finally:
                slog.chmod(0o600)

    def test_readonly_output_dir_and_bad_image_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-exp-ro-") as td:
            root = pathlib.Path(td)
            ro_cwd = root / "ro_cwd"
            ro_cwd.mkdir()
            img = root / "disk.img"
            img.write_bytes(b"fake")
            ro_cwd.chmod(0o555)
            try:
                if os.geteuid() != 0:
                    p = _run(EXPLORER_DESKTOP, "--image", str(img), cwd=ro_cwd)
                    self.assertEqual(p.returncode, 2, msg=p.stderr)
                    self.assertNotIn("Traceback", p.stderr)
                    self.assertEqual(list(ro_cwd.iterdir()), [])
            finally:
                ro_cwd.chmod(0o755)

            # Missing image leaves zero partial output dirs
            clean_cwd = root / "clean_cwd"
            clean_cwd.mkdir()
            p = _run(EXPLORER_DESKTOP, "--image", str(root / "no-such.img"), cwd=clean_cwd)
            self.assertEqual(p.returncode, 2, msg=p.stderr)
            self.assertNotIn("Traceback", p.stderr)
            self.assertEqual(list(clean_cwd.iterdir()), [])

            # Directory as --image fails closed with zero partial output dirs
            p = _run(EXPLORER_DESKTOP, "--image", str(clean_cwd), cwd=clean_cwd)
            self.assertEqual(p.returncode, 2, msg=p.stderr)
            self.assertNotIn("Traceback", p.stderr)
            self.assertEqual(list(clean_cwd.iterdir()), [])


class TestShellLiveFailClosed(unittest.TestCase):
    def test_symlink_fifo_missing_and_corrupt_facts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sl-fc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            link_dir = root / "link"
            link_dir.symlink_to(real_dir)
            fifo_path = root / "fifo"
            os.mkfifo(fifo_path)

            for bad in (link_dir, fifo_path, root / "missing"):
                p = _run(SHELL_LIVE, "--verdict-only", str(bad))
                self.assertEqual(p.returncode, 2, msg=f"{bad}: {p.stdout}\n{p.stderr}")
                self.assertNotIn("Traceback", p.stderr)

            # Corrupt / wrong-typed facts.json shapes must fail closed (exit 1, zero traceback)
            bad_facts = [
                "{truncated",
                '["not-an-object"]',
                '{"themes": [], "scroll": "bad"}',
                '{"reference": true, "scroll": {"numbers": {"fps": 60}, "renderer": "bad"}}',
            ]
            for idx, payload in enumerate(bad_facts):
                d = root / f"facts_{idx}"
                d.mkdir()
                (d / "facts.json").write_text(payload, encoding="utf-8")
                (d / "serial.log").write_text("WCOS-SYSTEMD-OK\nfailed-units=[]\n", encoding="utf-8")
                p = _run(SHELL_LIVE, "--verdict-only", str(d))
                self.assertEqual(p.returncode, 1, msg=f"case {idx}: {p.stdout}\n{p.stderr}")
                self.assertNotIn("Traceback", p.stderr)
                self.assertNotIn("Traceback", p.stdout)

            # Unreadable 0o000 serial.log fails closed with exit 2 and zero traceback
            unr = root / "unr"
            unr.mkdir()
            slog = unr / "serial.log"
            slog.write_text("WCOS-SYSTEMD-OK\n", encoding="utf-8")
            slog.chmod(0o000)
            try:
                if os.geteuid() != 0:
                    p = _run(SHELL_LIVE, "--verdict-only", str(unr))
                    self.assertEqual(p.returncode, 2, msg=p.stderr)
                    self.assertNotIn("Traceback", p.stderr)
            finally:
                slog.chmod(0o600)

    def test_readonly_results_root_fails_closed_without_partial_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sl-ro-") as td:
            root = pathlib.Path(td)
            ro_root = root / "ro_root"
            ro_root.mkdir()
            img = root / "disk.img"
            img.write_bytes(b"fake")
            ro_root.chmod(0o555)
            try:
                if os.geteuid() != 0:
                    stderr_buf = io.StringIO()
                    stdout_buf = io.StringIO()
                    with (
                        mock.patch.object(shell_live.shot, "ROOT", ro_root),
                        mock.patch.object(shell_live.shutil, "which", return_value="/usr/bin/qemu-system-x86_64"),
                        contextlib.redirect_stdout(stdout_buf),
                        contextlib.redirect_stderr(stderr_buf),
                    ):
                        rc = shell_live.main(["--image", str(img)])
                    self.assertEqual(rc, 2, msg=stderr_buf.getvalue())
                    self.assertNotIn("Traceback", stderr_buf.getvalue())
                    self.assertEqual(list(ro_root.iterdir()), [])
            finally:
                ro_root.chmod(0o755)


class TestHypothesisCheckFailClosed(unittest.TestCase):
    def test_invalid_max_examples_and_readonly_env(self) -> None:
        for bad in ("0", "-5", "10001", "abc", "10\x01", " "):
            p = _run(HYPOTHESIS_CHECK, "--max-examples", bad)
            self.assertEqual(p.returncode, 2, msg=f"{bad!r}: {p.stderr}")
            self.assertNotIn("Traceback", p.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-hyp-ro-") as td:
            ro = pathlib.Path(td) / "ro"
            ro.mkdir()
            ro.chmod(0o555)
            try:
                env = dict(os.environ, HOME=str(ro), TMPDIR=str(ro), HYPOTHESIS_STORAGE_DIRECTORY=str(ro))
                p = _run(HYPOTHESIS_CHECK, "--max-examples", "5", env=env)
                self.assertIn(p.returncode, (0, 77), msg=f"{p.stdout}\n{p.stderr}")
                self.assertNotIn("Traceback", p.stderr)
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                ro.chmod(0o755)


class TestRustCheckFailClosed(unittest.TestCase):
    def test_symlink_fifo_missing_root_and_corrupt_manifests(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-rc-fc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            link_dir = root / "link"
            link_dir.symlink_to(real_dir)
            fifo_path = root / "fifo"
            os.mkfifo(fifo_path)

            for bad in (link_dir, fifo_path, root / "missing"):
                p = _run(RUST_CHECK, "--root", str(bad), "--smoke")
                self.assertEqual(p.returncode, 2, msg=f"{bad}: {p.stderr}")
                self.assertNotIn("Traceback", p.stderr)

            # Corrupt Cargo.toml
            corrupt_dir = root / "corrupt_toml"
            corrupt_dir.mkdir()
            (corrupt_dir / "Cargo.toml").write_text("[package\nbroken", encoding="utf-8")
            p = _run(RUST_CHECK, "--root", str(corrupt_dir), "--gate", "fmt")
            self.assertEqual(p.returncode, 1, msg=f"{p.stdout}\n{p.stderr}")
            self.assertNotIn("Traceback", p.stderr)

            # Malformed [workspace] members type
            bad_ws = root / "bad_ws"
            bad_ws.mkdir()
            (bad_ws / "Cargo.toml").write_text("[workspace]\nmembers = 123\n", encoding="utf-8")
            p = _run(RUST_CHECK, "--root", str(bad_ws), "--gate", "fmt")
            self.assertEqual(p.returncode, 1, msg=f"{p.stdout}\n{p.stderr}")
            self.assertNotIn("Traceback", p.stderr)

            # Corrupt deny.toml and corrupt Cargo.lock in license_gate()
            lic_root = root / "lic_root"
            (lic_root / "docs").mkdir(parents=True)
            (lic_root / "testing/rust").mkdir(parents=True)
            (lic_root / "crate").mkdir(parents=True)
            (lic_root / "docs/LICENSE_ALLOWLIST.md").write_text(
                "# Allowlist\n- **Allowed:** `MIT`.\n## 2. Vendored crates\n",
                encoding="utf-8",
            )
            (lic_root / "testing/rust/deny.toml").write_text("[licenses\nbroken", encoding="utf-8")
            (lic_root / "crate/Cargo.toml").write_text('[package]\nname="x"\nversion="0.1.0"\n', encoding="utf-8")
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                ok = rust_check.license_gate(lic_root, lic_root / "crate/Cargo.toml", False, "/bin/true", str(root))
            self.assertFalse(ok)
            self.assertIn("FAIL: rust-check: cannot read", out_buf.getvalue())

            # Fix deny.toml, corrupt Cargo.lock
            (lic_root / "testing/rust/deny.toml").write_text('[licenses]\nallow = ["MIT"]\n', encoding="utf-8")
            (lic_root / "crate/Cargo.lock").write_text("[[package\nbroken", encoding="utf-8")
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                ok = rust_check.license_gate(lic_root, lic_root / "crate/Cargo.toml", False, "/bin/true", str(root))
            self.assertFalse(ok)
            self.assertIn("FAIL: rust-check: cannot read", out_buf.getvalue())

    def test_readonly_tmpdir_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-rc-ro-") as td:
            root = pathlib.Path(td)
            crate_root = root / "repo"
            crate_root.mkdir()
            (crate_root / "Cargo.toml").write_text('[package]\nname="x"\nversion="0.1.0"\n', encoding="utf-8")
            ro_tmp = root / "ro_tmp"
            ro_tmp.mkdir()
            ro_tmp.chmod(0o555)
            try:
                if os.geteuid() != 0:
                    stderr_buf = io.StringIO()
                    stdout_buf = io.StringIO()
                    with (
                        mock.patch.object(rust_check.tempfile, "tempdir", str(ro_tmp)),
                        mock.patch.object(rust_check, "missing_tools", return_value=[]),
                        mock.patch.object(rust_check, "host_triple", return_value="x86_64-unknown-linux-gnu"),
                        contextlib.redirect_stdout(stdout_buf),
                        contextlib.redirect_stderr(stderr_buf),
                    ):
                        rc = rust_check.main(["--root", str(crate_root), "--gate", "fmt"])
                    self.assertEqual(rc, 2, msg=stderr_buf.getvalue())
                    self.assertNotIn("Traceback", stderr_buf.getvalue())
                    self.assertEqual(list(ro_tmp.iterdir()), [])
            finally:
                ro_tmp.chmod(0o755)


class TestOfflineAndSpdxHygiene(unittest.TestCase):
    def test_zero_network_imports_and_spdx(self) -> None:
        this_file = pathlib.Path(__file__).resolve()
        self.assertIn("SPDX-License-Identifier: MPL-2.0", this_file.read_text(encoding="utf-8"))
        for script in (EXPLORER_DESKTOP, SHELL_LIVE, HYPOTHESIS_CHECK, RUST_CHECK, this_file):
            tree = ast.parse(script.read_text(encoding="utf-8"), filename=str(script))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, msg=f"{script.name} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, msg=f"{script.name} imports from {node.module}")


if __name__ == "__main__":
    unittest.main()
