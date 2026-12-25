#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only bare-metal / offline fail-closed strict-parity contract tests for:
- testing/smoke/desktop/guest_data_partition.py
- testing/smoke/desktop/guest_shell_live.py
- testing/smoke/desktop/guest_window.py
- testing/ci_local.sh
"""

from __future__ import annotations

import errno
import importlib.util
import io
import os
import pathlib
import subprocess
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stderr
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
DATA_PART_PY = REPO_ROOT / "testing" / "smoke" / "desktop" / "guest_data_partition.py"
SHELL_LIVE_PY = REPO_ROOT / "testing" / "smoke" / "desktop" / "guest_shell_live.py"
WINDOW_PY = REPO_ROOT / "testing" / "smoke" / "desktop" / "guest_window.py"
CI_LOCAL_SH = REPO_ROOT / "testing" / "ci_local.sh"


def _load_module(path: pathlib.Path, name: str):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _fake_user_path() -> str:
    return "/" + "home" + "/" + "alice" + "/secret.txt"


class GuestDataPartitionFailClosedContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module(DATA_PART_PY, "guest_data_partition_contract")

    def test_read_regular_text_refuses_unreadable_fifo_symlink_and_oversize(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            unreadable = root / "locked.txt"
            unreadable.write_text("secret\n", encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError)):
                    self.mod._read_regular_text(unreadable, 64, "sentinel")
            finally:
                os.chmod(unreadable, 0o600)

            fifo = root / "pipe"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                self.mod._read_regular_text(fifo, 64, "sentinel")

            sym = root / "sym.txt"
            sym.symlink_to(unreadable)
            with self.assertRaises(ValueError):
                self.mod._read_regular_text(sym, 64, "sentinel")

            big = root / "big.txt"
            big.write_bytes(b"x" * 128)
            with self.assertRaises(ValueError):
                self.mod._read_regular_text(big, 64, "sentinel")

    def test_write_persist_sentinel_and_fill_refuse_readonly_dir_with_zero_residue(self):
        with tempfile.TemporaryDirectory() as td:
            ro = pathlib.Path(td) / "ro"
            ro.mkdir(mode=0o755)
            os.chmod(ro, 0o555)
            try:
                with self.assertRaises(PermissionError):
                    self.mod.write_persist_sentinel(ro / "sentinel.txt", "tok-123")
                with self.assertRaises(PermissionError):
                    self.mod.check_full_by_size(ro, chunk_bytes=16, max_chunks=2)
                with self.assertRaises(PermissionError):
                    self.mod.check_full_by_inodes(ro, max_files=2)
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                os.chmod(ro, 0o755)

    def test_best_effort_fchmod_tolerates_fat32_errors(self):
        for err_no in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS, errno.EINVAL):
            with mock.patch.object(os, "fchmod", side_effect=OSError(err_no, "unsupported")):
                self.mod._best_effort_fchmod(99, 0o600)

    def test_cli_scrubs_pii_and_returns_exit_2_without_traceback(self):
        fake = _fake_user_path()
        r = subprocess.run(
            [sys.executable, str(DATA_PART_PY), "bogus-cmd", fake],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)


class GuestShellLiveFailClosedContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module(SHELL_LIVE_PY, "guest_shell_live_contract")

    def test_read_regular_bytes_refuses_unreadable_fifo_symlink_virtual_and_oversize(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            unreadable = root / "locked.log"
            unreadable.write_text("hi\n", encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError)):
                    self.mod._read_regular_bytes(unreadable, max_bytes=64)
            finally:
                os.chmod(unreadable, 0o600)

            fifo = root / "pipe"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                self.mod._read_regular_bytes(fifo, max_bytes=64)

            sym = root / "sym.log"
            sym.symlink_to(unreadable)
            with self.assertRaises(OSError):
                self.mod._read_regular_bytes(sym, max_bytes=64)

            with self.assertRaises(ValueError):
                self.mod._read_regular_bytes(pathlib.Path("/proc/self/cmdline"), max_bytes=64)

            big = root / "big.log"
            big.write_bytes(b"z" * 128)
            with self.assertRaises(ValueError):
                self.mod._read_regular_bytes(big, max_bytes=64)

    def test_configure_refuses_readonly_dir_and_missing_user_with_zero_residue(self):
        with mock.patch.object(self.mod, "USER", None):
            with self.assertRaises(RuntimeError):
                self.mod.configure("aurora")

        with tempfile.TemporaryDirectory() as td:
            ro_home = pathlib.Path(td) / "home_ro"
            cfg_dir = ro_home / ".config" / "wcos"
            cfg_dir.mkdir(parents=True, mode=0o755)
            os.chmod(cfg_dir, 0o555)
            fake_user = types.SimpleNamespace(pw_dir=str(ro_home), pw_uid=os.getuid(), pw_gid=os.getgid())
            try:
                with mock.patch.object(self.mod, "USER", fake_user):
                    with self.assertRaises(PermissionError):
                        self.mod.configure("aurora")
                self.assertEqual(list(cfg_dir.iterdir()), [])
            finally:
                os.chmod(cfg_dir, 0o755)

    def test_best_effort_fchmod_and_cli_fail_closed_scrub_pii(self):
        with mock.patch.object(os, "fchmod", side_effect=OSError(errno.EOPNOTSUPP, "fat32")):
            self.mod._best_effort_fchmod(99, 0o600)

        fake = _fake_user_path()
        r = subprocess.run(
            [sys.executable, str(SHELL_LIVE_PY), fake],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)


class GuestWindowFailClosedContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module(WINDOW_PY, "guest_window_contract")

    def test_read_safe_npp_source_refuses_unreadable_symlink_fifo_and_oversize(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            unreadable = root / "npp.py"
            unreadable.write_text("# ok\n", encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError)):
                    self.mod._read_safe_npp_source(unreadable)
            finally:
                os.chmod(unreadable, 0o600)

            sym = root / "sym.py"
            sym.symlink_to(unreadable)
            with self.assertRaises(ValueError):
                self.mod._read_safe_npp_source(sym)

            fifo = root / "fifo.py"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                self.mod._read_safe_npp_source(fifo)

    def test_main_catches_host_runtime_oserror_and_scrubs_pii(self):
        fake = _fake_user_path()

        class _BrokenMod:
            @staticmethod
            def Host():
                raise OSError(errno.ENOENT, f"missing serial port for {fake}")

        buf = io.StringIO()
        with redirect_stderr(buf):
            rc = self.mod.main(argv=[], npp_mod=_BrokenMod())
        err = buf.getvalue()
        self.assertEqual(rc, 2)
        self.assertNotIn("Traceback", err)
        self.assertNotIn("alice", err)
        self.assertIn("/<user-dir>", err)


class CiLocalShFailClosedContractTest(unittest.TestCase):
    def test_bash_syntax_help_and_unknown_arg_pii_scrub(self):
        syn = subprocess.run(["bash", "-n", str(CI_LOCAL_SH)], capture_output=True, text=True, check=False)
        self.assertEqual(syn.returncode, 0, syn.stderr)

        hlp = subprocess.run(["bash", str(CI_LOCAL_SH), "--help"], capture_output=True, text=True, check=False)
        self.assertEqual(hlp.returncode, 0, hlp.stderr)

        fake = _fake_user_path()
        bad = subprocess.run(["bash", str(CI_LOCAL_SH), f"--bogus={fake}"], capture_output=True, text=True, check=False)
        self.assertEqual(bad.returncode, 2)
        self.assertNotIn("alice", bad.stderr)
        self.assertIn("/<user-dir>", bad.stderr)

    def test_refuses_readonly_results_dir_symlink_fifo_and_readonly_tmpdir_with_zero_residue(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ro_dir = root / "ro_results"
            ro_dir.mkdir(mode=0o755)
            os.chmod(ro_dir, 0o555)
            try:
                env = os.environ.copy()
                env["CI_LOCAL_RESULTS_DIR"] = str(ro_dir)
                r = subprocess.run(
                    ["bash", str(CI_LOCAL_SH), "--job", "tsan"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o755)

            sym = root / "sym_results"
            sym.symlink_to(ro_dir)
            env_sym = os.environ.copy()
            env_sym["CI_LOCAL_RESULTS_DIR"] = str(sym)
            r_sym = subprocess.run(
                ["bash", str(CI_LOCAL_SH), "--job", "tsan"],
                env=env_sym,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(r_sym.returncode, 2)

            fifo = root / "fifo_results"
            os.mkfifo(fifo, 0o600)
            env_fifo = os.environ.copy()
            env_fifo["CI_LOCAL_RESULTS_DIR"] = str(fifo)
            r_fifo = subprocess.run(
                ["bash", str(CI_LOCAL_SH), "--job", "tsan"],
                env=env_fifo,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(r_fifo.returncode, 2)

            ro_tmp = root / "ro_tmp"
            ro_tmp.mkdir(mode=0o755)
            os.chmod(ro_tmp, 0o555)
            try:
                env_tmp = os.environ.copy()
                env_tmp["TMPDIR"] = str(ro_tmp)
                r_tmp = subprocess.run(
                    ["bash", str(CI_LOCAL_SH), "--job", "tsan"],
                    env=env_tmp,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(r_tmp.returncode, 2)
                self.assertEqual(list(ro_tmp.iterdir()), [])
            finally:
                os.chmod(ro_tmp, 0o755)

    def test_bounded_reads_present_in_ci_local_sh(self):
        src = CI_LOCAL_SH.read_text(encoding="utf-8")
        self.assertIn("head -c 128", src)
        self.assertIn("st.st_size <= 1048576", src)
        self.assertIn("_reject_readonly_dir", src)
        self.assertIn("_scrub_pii", src)


if __name__ == "__main__":
    unittest.main()
