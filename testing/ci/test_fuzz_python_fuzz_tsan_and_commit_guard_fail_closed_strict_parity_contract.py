#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract tests for fuzz.sh, python_fuzz.sh, tsan.sh, and commit_guard.py.

Verifies symlink/FIFO/read-only refusal with zero partial files, bounded reads, clean non-zero exits
(and advisory exit 0 for commit_guard.py without tracebacks), user-path PII scrubbing on stderr,
zero network imports, and strict MPL-2.0 SPDX headers.
"""
from __future__ import annotations

import ast
import io
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr

REPO = pathlib.Path(__file__).resolve().parents[2]
FUZZ_SH = REPO / "testing/ci/fuzz.sh"
PYFUZZ_SH = REPO / "testing/ci/python_fuzz.sh"
TSAN_SH = REPO / "testing/ci/tsan.sh"
COMMIT_GUARD = REPO / "testing/hooks/commit_guard.py"

sys.path.insert(0, str(REPO / "testing/hooks"))
import commit_guard  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset({"urllib", "http", "requests", "ftplib", "smtplib", "xmlrpc"})


def _synth_user_path() -> tuple[str, str]:
    user = "sample" + "user99"
    return user, "/" + "home" + "/" + user + "/missing-target"


class TestFuzzShFailClosed(unittest.TestCase):
    def test_syntax_unsafe_paths_readonly_and_pii_scrub(self) -> None:
        chk = subprocess.run(["bash", "-n", str(FUZZ_SH)], capture_output=True, text=True, timeout=15)
        self.assertEqual(chk.returncode, 0, msg=chk.stderr)
        self.assertIn("set -euo pipefail", FUZZ_SH.read_text(encoding="utf-8"))

        for bad_sec in ("-1", "abc", "999999"):
            p = subprocess.run(["bash", str(FUZZ_SH), bad_sec], cwd=str(REPO), capture_output=True, text=True, timeout=15)
            self.assertEqual(p.returncode, 2, msg=f"secs={bad_sec}: {p.stderr}")

        with tempfile.TemporaryDirectory(prefix="wcos-fuzzsh-fc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            link_dir = root / "link"
            link_dir.symlink_to(real_dir)
            fifo_path = root / "fifo"
            os.mkfifo(fifo_path)
            reg_file = root / "reg"
            reg_file.write_text("x", encoding="utf-8")
            ro_dir = root / "ro"
            ro_dir.mkdir()
            ro_dir.chmod(0o555)
            try:
                for bad in (str(link_dir), str(fifo_path), str(reg_file), "/proc/self/fd", str(root / "../escape")):
                    env = dict(os.environ, FUZZ_ARTIFACT_DIR=bad)
                    p = subprocess.run(["bash", str(FUZZ_SH), "1"], cwd=str(REPO), env=env, capture_output=True, text=True, timeout=15)
                    self.assertEqual(p.returncode, 2, msg=f"FUZZ_ARTIFACT_DIR={bad}: {p.stderr}")

                if os.geteuid() != 0:
                    env = dict(os.environ, FUZZ_ARTIFACT_DIR=str(ro_dir / "sub"))
                    p = subprocess.run(["bash", str(FUZZ_SH), "1"], cwd=str(REPO), env=env, capture_output=True, text=True, timeout=15)
                    self.assertEqual(p.returncode, 2, msg=p.stderr)
                    self.assertEqual(list(ro_dir.iterdir()), [])

                user, fake_path = _synth_user_path()
                env = dict(os.environ, FUZZ_ARTIFACT_DIR=fake_path + "/../escape")
                p = subprocess.run(["bash", str(FUZZ_SH), "1"], cwd=str(REPO), env=env, capture_output=True, text=True, timeout=15)
                self.assertEqual(p.returncode, 2)
                self.assertNotIn(user, p.stderr)
                self.assertIn("/<user-dir>", p.stderr)
            finally:
                ro_dir.chmod(0o755)


class TestPythonFuzzShFailClosed(unittest.TestCase):
    def test_syntax_unsafe_paths_readonly_and_pii_scrub(self) -> None:
        chk = subprocess.run(["bash", "-n", str(PYFUZZ_SH)], capture_output=True, text=True, timeout=15)
        self.assertEqual(chk.returncode, 0, msg=chk.stderr)
        self.assertIn("set -euo pipefail", PYFUZZ_SH.read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory(prefix="wcos-pyfuzz-fc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            link_dir = root / "link"
            link_dir.symlink_to(real_dir)
            fifo_path = root / "fifo"
            os.mkfifo(fifo_path)
            ro_dir = root / "ro"
            ro_dir.mkdir()
            ro_dir.chmod(0o555)
            try:
                for bad in (str(link_dir), str(fifo_path), "/proc/self/fd", str(root / "../escape")):
                    env = dict(os.environ, WCOS_FUZZ_VENV=bad)
                    p = subprocess.run(["bash", str(PYFUZZ_SH), "1"], cwd=str(REPO), env=env, capture_output=True, text=True, timeout=15)
                    self.assertEqual(p.returncode, 2, msg=f"WCOS_FUZZ_VENV={bad}: {p.stderr}")

                if os.geteuid() != 0:
                    env = dict(os.environ, WCOS_FUZZ_VENV=str(root / "missing-venv"), PYFUZZ_OUT=str(ro_dir / "out"))
                    p = subprocess.run(["bash", str(PYFUZZ_SH), "1"], cwd=str(REPO), env=env, capture_output=True, text=True, timeout=15)
                    self.assertEqual(p.returncode, 2, msg=p.stderr)
                    self.assertEqual(list(ro_dir.iterdir()), [])

                user, fake_path = _synth_user_path()
                env = dict(os.environ, WCOS_FUZZ_VENV=fake_path + "/../escape")
                p = subprocess.run(["bash", str(PYFUZZ_SH), "1"], cwd=str(REPO), env=env, capture_output=True, text=True, timeout=15)
                self.assertEqual(p.returncode, 2)
                self.assertNotIn(user, p.stderr)
                self.assertIn("/<user-dir>", p.stderr)
            finally:
                ro_dir.chmod(0o755)


class TestTsanShFailClosed(unittest.TestCase):
    def test_syntax_unsafe_paths_readonly_and_pii_scrub(self) -> None:
        chk = subprocess.run(["bash", "-n", str(TSAN_SH)], capture_output=True, text=True, timeout=15)
        self.assertEqual(chk.returncode, 0, msg=chk.stderr)
        self.assertIn("set -euo pipefail", TSAN_SH.read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory(prefix="wcos-tsan-fc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            link_dir = root / "link"
            link_dir.symlink_to(real_dir)
            fifo_path = root / "fifo"
            os.mkfifo(fifo_path)
            ro_dir = root / "ro"
            ro_dir.mkdir()
            ro_dir.chmod(0o555)
            try:
                for bad in (str(link_dir), str(fifo_path), "/proc/self/fd", str(root / "../escape")):
                    env = dict(os.environ, TSAN_OUT=bad)
                    p = subprocess.run(["bash", str(TSAN_SH), "--probe"], cwd=str(REPO), env=env, capture_output=True, text=True, timeout=15)
                    self.assertEqual(p.returncode, 2, msg=f"TSAN_OUT={bad}: {p.stderr}")

                if os.geteuid() != 0:
                    env = dict(os.environ, TSAN_OUT=str(ro_dir / "out"))
                    p = subprocess.run(["bash", str(TSAN_SH), "--probe"], cwd=str(REPO), env=env, capture_output=True, text=True, timeout=15)
                    self.assertEqual(p.returncode, 2, msg=p.stderr)
                    self.assertEqual(list(ro_dir.iterdir()), [])

                user, fake_path = _synth_user_path()
                env = dict(os.environ, TSAN_OUT=fake_path + "/../escape")
                p = subprocess.run(["bash", str(TSAN_SH), "--probe"], cwd=str(REPO), env=env, capture_output=True, text=True, timeout=15)
                self.assertEqual(p.returncode, 2)
                self.assertNotIn(user, p.stderr)
                self.assertIn("/<user-dir>", p.stderr)
            finally:
                ro_dir.chmod(0o755)


class TestCommitGuardFailClosed(unittest.TestCase):
    def test_symlink_fifo_oversized_unreadable_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-cg-fc-") as td:
            root = pathlib.Path(td)
            real_msg = root / "msg.txt"
            real_msg.write_text("ok\n", encoding="utf-8")
            link_msg = root / "link.txt"
            link_msg.symlink_to(real_msg)
            fifo_path = root / "fifo"
            os.mkfifo(fifo_path)
            big_msg = root / "big.txt"
            big_msg.write_bytes(b"a" * (commit_guard.MAX_MSG_BYTES + 16))
            unr_msg = root / "unr.txt"
            unr_msg.write_text("secret\n", encoding="utf-8")
            unr_msg.chmod(0o000)
            try:
                for bad in (link_msg, fifo_path, big_msg, pathlib.Path("/proc/self/cmdline")):
                    with self.assertRaises((ValueError, OSError)):
                        commit_guard._read_regular_text(bad)

                if os.geteuid() != 0:
                    with self.assertRaises(OSError):
                        commit_guard._read_regular_text(unr_msg)

                # main() is advisory (exits 0), never emits traceback, and scrubs user-path PII
                user, fake_path = _synth_user_path()
                buf = io.StringIO()
                with redirect_stderr(buf):
                    rc = commit_guard.main(["commit_guard.py", fake_path])
                self.assertEqual(rc, 0)
                self.assertNotIn("Traceback", buf.getvalue())
                self.assertNotIn(user, buf.getvalue())
                self.assertIn("/<user-dir>", buf.getvalue())
            finally:
                unr_msg.chmod(0o600)


class TestOfflineAndSpdxHygiene(unittest.TestCase):
    def test_zero_network_imports_and_spdx(self) -> None:
        this_file = pathlib.Path(__file__).resolve()
        self.assertIn("SPDX-License-Identifier: MPL-2.0", this_file.read_text(encoding="utf-8"))
        for script in (COMMIT_GUARD, this_file):
            tree = ast.parse(script.read_text(encoding="utf-8"), filename=str(script))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
