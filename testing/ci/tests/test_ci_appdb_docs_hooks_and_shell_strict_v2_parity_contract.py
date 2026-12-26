#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict v2 bare-metal / clean-archive fail-closed parity contract
for the 10 CI, AppDB, docs, hooks, and shell scripts:

- testing/ci/container/run-job.sh
- testing/ci_local.sh
- testing/smoke/phase1/pending.sh
- testing/appdb/gen_list.py
- testing/ci/check_change_ships_test.py
- testing/ci/hypothesis_check.py
- testing/ci/pc_queue.py
- testing/ci/rust_check.py
- testing/docs/check_docs_consistency.py
- testing/hooks/commit_guard.py
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[3]
PY_SCRIPTS = (
    "testing/appdb/gen_list.py",
    "testing/ci/check_change_ships_test.py",
    "testing/ci/hypothesis_check.py",
    "testing/ci/pc_queue.py",
    "testing/ci/rust_check.py",
    "testing/docs/check_docs_consistency.py",
    "testing/hooks/commit_guard.py",
)
PATH_PY_SCRIPTS = (
    "testing/appdb/gen_list.py",
    "testing/ci/pc_queue.py",
    "testing/ci/rust_check.py",
    "testing/docs/check_docs_consistency.py",
    "testing/hooks/commit_guard.py",
)
WRITABLE_PY_SCRIPTS = (
    "testing/appdb/gen_list.py",
    "testing/ci/pc_queue.py",
    "testing/ci/rust_check.py",
)


def _load_module(rel: str, name: str):
    path = REPO / rel
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class CiAppdbDocsHooksAndShellStrictV2ParityContractTest(unittest.TestCase):
    def test_01_unified_pii_scrubbing_all_python_scripts(self) -> None:
        win_single = "C:" + chr(92) + "Users" + chr(92) + "alice" + chr(92) + "file.txt"
        win_double = "C:" + chr(92) * 2 + "Users" + chr(92) * 2 + "alice" + chr(92) * 2 + "file.txt"
        samples = (
            "/home/alice/file.txt",
            "/Users/alice/file.txt",
            "/run/media/alice/USB/file.txt",
            "/media/alice/USB/file.txt",
            "/mnt/alice/file.txt",
            win_single,
            win_double,
            "D:/Users/alice/file.txt",
        )
        for idx, rel in enumerate(PY_SCRIPTS):
            mod = _load_module(rel, f"_v2_pii_{idx}")
            self.assertTrue(hasattr(mod, "_scrub_pii"), rel)
            for s in samples:
                out = mod._scrub_pii(f"err ({s})")
                self.assertNotIn("alice", out, (rel, s, out))
                self.assertIn("/<user-dir>", out, (rel, s, out))

    def test_02_repeated_slash_vfs_and_backslash_traversal_refused(self) -> None:
        bad_dotdot = "sub" + chr(92) + ".." + chr(92) + "escape"
        vfs_cases = ("//proc/self/status", "///dev/null", "///sys/class/net")
        for idx, rel in enumerate(PATH_PY_SCRIPTS):
            mod = _load_module(rel, f"_v2_path_{idx}")
            fn = getattr(mod, "_assert_safe_path")
            with self.assertRaises(ValueError, msg=(rel, bad_dotdot)):
                fn(pathlib.Path(bad_dotdot), "arg")
            for vp in vfs_cases:
                with self.assertRaises(ValueError, msg=(rel, vp)):
                    fn(pathlib.Path(vp), "arg")

    def test_03_readonly_0555_and_st_rdonly_and_non_int_flag(self) -> None:
        mods = [_load_module(rel, f"_v2_ro_{i}") for i, rel in enumerate(WRITABLE_PY_SCRIPTS)]
        with tempfile.TemporaryDirectory(prefix="wcos-v2-ro-") as td:
            ro = pathlib.Path(td) / "ro_usb"
            ro.mkdir(mode=0o755)
            os.chmod(ro, 0o555)
            try:
                for mod in mods:
                    with self.assertRaises(PermissionError, msg=mod.__name__):
                        mod._assert_writable_dir(ro / "nested" / "out", "out")
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                os.chmod(ro, 0o755)

            rw = pathlib.Path(td) / "rw_usb"
            rw.mkdir(mode=0o755)
            fake_ro = mock.Mock(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch("os.statvfs", return_value=fake_ro):
                for mod in mods:
                    with self.assertRaises(PermissionError, msg=f"{mod.__name__} swallowed ST_RDONLY"):
                        mod._assert_writable_dir(rw / "sub", "out")
            fake_nonint = mock.Mock(f_flag="not-an-int")
            with mock.patch("os.statvfs", return_value=fake_nonint):
                for mod in mods:
                    mod._assert_writable_dir(rw / "sub", "out")
            self.assertEqual(list(rw.iterdir()), [])

    def test_04_zero_mode_unreadable_file_and_fat32_fchmod(self) -> None:
        gl = _load_module("testing/appdb/gen_list.py", "_v2_gl000")
        cg = _load_module("testing/hooks/commit_guard.py", "_v2_cg000")
        pq = _load_module("testing/ci/pc_queue.py", "_v2_pq000")
        with tempfile.TemporaryDirectory(prefix="wcos-v2-000-") as td:
            f = pathlib.Path(td) / "msg.txt"
            f.write_text("hello\n", encoding="utf-8")
            os.chmod(f, 0o000)
            try:
                with self.assertRaises(PermissionError):
                    gl._read_regular_text(f, 1024, label="msg")
                with self.assertRaises(PermissionError):
                    cg._read_regular_text(f, 1024, label="msg")
            finally:
                os.chmod(f, 0o600)
            with mock.patch("os.fchmod", side_effect=PermissionError("FAT32")):
                gl._safe_fchmod(99999, 0o600)
                pq._safe_fchmod(99999, 0o600)

    def test_05_shell_scripts_clean_archive_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sh-v2-") as td:
            root = pathlib.Path(td)
            (root / "Makefile").write_text("all:\n\t@true\n", encoding="utf-8")
            (root / "testing" / "ci" / "container").mkdir(parents=True, exist_ok=True)
            (root / "testing" / "smoke" / "phase1").mkdir(parents=True, exist_ok=True)
            for rel in (
                "testing/ci/container/run-job.sh",
                "testing/ci_local.sh",
                "testing/smoke/phase1/pending.sh",
            ):
                shutil.copy2(REPO / rel, root / rel)
            assert not (root / ".git").exists()

            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": "/nonexistent",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            # 1. run-job.sh refuses ///proc and backslash .. in WCOS_CI_STEPS
            for bad in ("///proc/self/environ", "foo" + chr(92) + ".." + chr(92) + "bar"):
                e = dict(env, WCOS_CI_STEPS=bad)
                r = subprocess.run(
                    ["bash", str(root / "testing/ci/container/run-job.sh"), "build-test"],
                    cwd=str(root), env=e, capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(r.returncode, 2, (bad, r.stderr))

            # 2. run-job.sh refuses 0o555 read-only TMPDIR with zero residue
            ro = root / "ro_tmp"
            ro.mkdir(mode=0o755)
            os.chmod(ro, 0o555)
            try:
                e = dict(env, TMPDIR=str(ro / "nested"))
                r = subprocess.run(
                    ["bash", str(root / "testing/ci/container/run-job.sh"), "build-test"],
                    cwd=str(root), env=e, capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                os.chmod(ro, 0o755)

            # 3. ci_local.sh refuses ///proc in TMPDIR and scrubs /mnt PII in errors
            e = dict(env, TMPDIR="///proc/self/fd")
            r = subprocess.run(
                ["bash", str(root / "testing/ci_local.sh"), "--job", "build-test"],
                cwd=str(root), env=e, capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(r.returncode, 2, r.stderr)
            r2 = subprocess.run(
                ["bash", str(root / "testing/ci_local.sh"), "--bad=/mnt/alice/secret"],
                cwd=str(root), env=env, capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(r2.returncode, 2, r2.stderr)
            self.assertNotIn("alice", r2.stderr)
            self.assertIn("/<user-dir>", r2.stderr)

            # 4. pending.sh refuses ///dev/null and backslash .. in PHASE1_RESULTS_DIR
            for bad in ("///dev/null", "foo" + chr(92) + ".." + chr(92) + "bar"):
                e = dict(env, PHASE1_RESULTS_DIR=bad)
                r = subprocess.run(
                    ["sh", str(root / "testing/smoke/phase1/pending.sh"), "nonroot"],
                    cwd=str(root), env=e, capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(r.returncode, 2, (bad, r.stderr))


if __name__ == "__main__":
    unittest.main()
