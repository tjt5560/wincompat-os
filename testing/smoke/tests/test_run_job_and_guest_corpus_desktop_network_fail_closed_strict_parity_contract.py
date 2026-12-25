#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only bare-metal / Live USB fail-closed strict-parity contract tests for:
- testing/ci/container/run-job.sh
- testing/smoke/corpus/guest_corpus.py
- testing/smoke/desktop/guest_desktop.py
- testing/smoke/network/guest_network.py

Zero network, zero QEMU, zero repo mutation.
"""

from __future__ import annotations

import ast
import contextlib
import errno
import io
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
RUN_JOB_SH = REPO_ROOT / "testing/ci/container/run-job.sh"
CORPUS_DIR = REPO_ROOT / "testing/smoke/corpus"
DESKTOP_DIR = REPO_ROOT / "testing/smoke/desktop"
NETWORK_DIR = REPO_ROOT / "testing/smoke/network"

for _d in (str(CORPUS_DIR), str(DESKTOP_DIR), str(NETWORK_DIR)):
    if _d not in sys.path:
        sys.path.insert(0, _d)

import guest_corpus  # noqa: E402
import guest_desktop  # noqa: E402
import guest_network  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "urllib3",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "socket",
        "ftplib",
        "smtplib",
        "ssl",
        "xmlrpc",
    }
)


def _synth_user_path() -> tuple[str, str]:
    user_tok = "sample" + "person"
    return user_tok, "/" + "ho" + "me/" + user_tok + "/secret/file.txt"


def _run_job(args: list[str], env_overrides: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    for key in ("WCOS_CI_STEPS", "FUZZ_SECONDS", "BASE", "WCOS_REQUIRE_DBUS", "TMPDIR"):
        env.pop(key, None)
    if env_overrides:
        env.update(env_overrides)
    return subprocess.run(
        ["bash", str(RUN_JOB_SH), *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


class TestRunJobBaremetalFailClosed(unittest.TestCase):
    def test_script_executable_syntax_and_hardening_markers(self) -> None:
        self.assertTrue(RUN_JOB_SH.is_file())
        self.assertTrue(os.stat(RUN_JOB_SH).st_mode & stat.S_IXUSR)
        chk = subprocess.run(["bash", "-n", str(RUN_JOB_SH)], capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(chk.returncode, 0, chk.stderr)
        src = RUN_JOB_SH.read_text(encoding="utf-8")
        for marker in ("set -euo pipefail", "umask 077", "_scrub_pii()", "_reject_readonly_dir()"):
            self.assertIn(marker, src)

    def test_rejects_readonly_steps_parent_and_unwritable_steps_with_zero_residue(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ro_dir = root / "ro_steps"
            ro_dir.mkdir(mode=0o755)
            os.chmod(ro_dir, 0o555)
            try:
                res = _run_job(["change-gate"], env_overrides={"WCOS_CI_STEPS": str(ro_dir / "steps.tsv")})
                self.assertEqual(res.returncode, 2, f"{res.stdout} {res.stderr}")
                self.assertEqual(list(ro_dir.iterdir()), [], "read-only steps dir must have zero residue")
            finally:
                os.chmod(ro_dir, 0o755)

            ro_file = root / "steps_ro.tsv"
            ro_file.write_text("", encoding="utf-8")
            os.chmod(ro_file, 0o444)
            try:
                res_f = _run_job(["change-gate"], env_overrides={"WCOS_CI_STEPS": str(ro_file)})
                self.assertEqual(res_f.returncode, 2, f"{res_f.stdout} {res_f.stderr}")
            finally:
                os.chmod(ro_file, 0o644)

    def test_rejects_unsafe_tmpdir_and_scrubs_pii_on_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ro_tmp = root / "ro_tmp"
            ro_tmp.mkdir(mode=0o755)
            os.chmod(ro_tmp, 0o555)
            try:
                res = _run_job(["change-gate"], env_overrides={"TMPDIR": str(ro_tmp)})
                self.assertEqual(res.returncode, 2, f"{res.stdout} {res.stderr}")
                self.assertEqual(list(ro_tmp.iterdir()), [])
            finally:
                os.chmod(ro_tmp, 0o755)

            sym_tmp = root / "sym_tmp"
            sym_tmp.symlink_to(root)
            self.assertEqual(_run_job(["change-gate"], env_overrides={"TMPDIR": str(sym_tmp)}).returncode, 2)
            self.assertEqual(_run_job(["change-gate"], env_overrides={"TMPDIR": "/proc/tmp"}).returncode, 2)

        user_tok, fake_path = _synth_user_path()
        res_pii = _run_job(["change-gate"], env_overrides={"WCOS_CI_STEPS": fake_path + "/../bad"})
        self.assertEqual(res_pii.returncode, 2)
        self.assertNotIn(user_tok, res_pii.stderr)
        self.assertIn("/<user-dir>", res_pii.stderr)


class TestGuestCorpusBaremetalFailClosed(unittest.TestCase):
    def test_read_regular_bytes_refuses_0000_and_assert_writable_dir_refuses_0555(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            unreadable = root / "locked.bin"
            unreadable.write_bytes(b"secret")
            os.chmod(unreadable, 0o000)
            try:
                with self.assertRaises(PermissionError):
                    guest_corpus._read_regular_bytes(unreadable, 1024, "locked")
            finally:
                os.chmod(unreadable, 0o600)

            ro_dir = root / "ro"
            ro_dir.mkdir(mode=0o755)
            os.chmod(ro_dir, 0o555)
            try:
                with self.assertRaises(PermissionError):
                    guest_corpus._assert_writable_dir(ro_dir, "ro dir")
            finally:
                os.chmod(ro_dir, 0o755)

    def test_disk_and_cli_fail_closed_with_pii_scrubbing(self) -> None:
        with self.assertRaises(ValueError):
            guest_corpus.disk("wcoscorpus", sys_block="/tmp/../etc")
        with self.assertRaises(ValueError):
            guest_corpus.disk("wcoscorpus", sys_block="/tmp/bad\npath")

        user_tok, fake_path = _synth_user_path()
        self.assertNotIn(user_tok, guest_corpus._scrub_pii(fake_path))
        self.assertIn("/<user-dir>", guest_corpus._scrub_pii(fake_path))

        buf = io.StringIO()
        with mock.patch.object(guest_corpus, "main", side_effect=OSError(f"boom at {fake_path}")):
            with contextlib.redirect_stderr(buf):
                rc = guest_corpus.cli([])
        self.assertEqual(rc, 2)
        self.assertNotIn(user_tok, buf.getvalue())
        self.assertIn("/<user-dir>", buf.getvalue())


class TestGuestDesktopBaremetalFailClosed(unittest.TestCase):
    def test_atomic_write_refuses_readonly_parent_with_zero_tmp_residue(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ro_dir = root / "ro_out"
            ro_dir.mkdir(mode=0o755)
            os.chmod(ro_dir, 0o555)
            try:
                with self.assertRaises(PermissionError):
                    guest_desktop._atomic_write_text(ro_dir / "launcher.conf", "data")
                self.assertEqual(list(ro_dir.iterdir()), [], "read-only parent must leave zero .tmp residue")
            finally:
                os.chmod(ro_dir, 0o755)

    def test_read_regular_text_refuses_0000_and_best_effort_fchmod_tolerates_fat32(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "conf"
            p.write_text("ok", encoding="utf-8")
            os.chmod(p, 0o000)
            try:
                with self.assertRaises(PermissionError):
                    guest_desktop._read_regular_text(p, 1024, "conf")
            finally:
                os.chmod(p, 0o600)

        for err_no in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS, errno.EINVAL):
            with mock.patch.object(os, "fchmod", side_effect=OSError(err_no, "fs unsupported")):
                guest_desktop._best_effort_fchmod(99, 0o600)
        with mock.patch.object(os, "fchmod", side_effect=OSError(errno.EIO, "io error")):
            with self.assertRaises(OSError):
                guest_desktop._best_effort_fchmod(99, 0o600)

    def test_run_handles_missing_binary_and_cli_scrubs_pii(self) -> None:
        self.assertEqual(guest_desktop.run("wcos-nonexistent-binary-12345"), "")
        user_tok, fake_path = _synth_user_path()
        buf = io.StringIO()
        with mock.patch.object(guest_desktop, "main", side_effect=OSError(f"fail at {fake_path}")):
            with contextlib.redirect_stderr(buf):
                rc = guest_desktop.cli([])
        self.assertEqual(rc, 2)
        self.assertNotIn(user_tok, buf.getvalue())
        self.assertIn("/<user-dir>", buf.getvalue())

        src = (DESKTOP_DIR / "guest_desktop.py").read_text(encoding="utf-8")
        self.assertNotIn('open("/proc/self/cgroup"', src)
        self.assertNotIn('open("/proc/sys/dev/tty/legacy_tiocsti"', src)


class TestGuestNetworkBaremetalFailClosed(unittest.TestCase):
    def test_read_regular_text_and_safe_unlink_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            reg = root / "status.json"
            reg.write_text('{"state": "off"}', encoding="utf-8")
            self.assertEqual(guest_network._read_regular_text(reg), '{"state": "off"}')

            os.chmod(reg, 0o000)
            try:
                with self.assertRaises(PermissionError):
                    guest_network._read_regular_text(reg)
            finally:
                os.chmod(reg, 0o600)

            with self.assertRaises(ValueError):
                guest_network._read_regular_text(pathlib.Path("/proc/self/status"))

            sym = root / "sym.json"
            sym.symlink_to(reg)
            with self.assertRaises(ValueError):
                guest_network._safe_unlink(sym)

            fifo = root / "pipe"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                guest_network._safe_unlink(fifo)

            ro_dir = root / "ro_unlink"
            ro_dir.mkdir(mode=0o755)
            victim = ro_dir / "keep.json"
            victim.write_text("{}", encoding="utf-8")
            os.chmod(ro_dir, 0o555)
            try:
                with self.assertRaises(PermissionError):
                    guest_network._safe_unlink(victim)
                self.assertTrue(victim.exists())
            finally:
                os.chmod(ro_dir, 0o755)

            guest_network._safe_unlink(victim)
            self.assertFalse(victim.exists())

    def test_phase_validation_up_missing_mac_and_cli_pii_scrubbing(self) -> None:
        for bad in ("", "BAD", "../evil", "a b", "off\n"):
            with self.assertRaises(ValueError):
                guest_network.phase(bad)

        with mock.patch.object(guest_network.glob, "glob", return_value=[]):
            with self.assertRaises(RuntimeError):
                guest_network.up()

        user_tok, fake_path = _synth_user_path()
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            rc = guest_network.cli(["--bogus", fake_path])
        self.assertEqual(rc, 2)
        self.assertNotIn(user_tok, buf.getvalue())
        self.assertIn("/<user-dir>", buf.getvalue())


class TestContractSelfHygiene(unittest.TestCase):
    def test_zero_network_imports_and_spdx(self) -> None:
        me = pathlib.Path(__file__)
        src = me.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]))
        tree = ast.parse(src, filename=str(me))
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".")[0])
        self.assertEqual(roots & FORBIDDEN_NET_MODULES, set())


if __name__ == "__main__":
    unittest.main()
