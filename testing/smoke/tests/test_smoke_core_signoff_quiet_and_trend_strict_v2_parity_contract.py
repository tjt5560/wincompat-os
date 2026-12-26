#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict v2 bare-metal / clean-archive fail-closed parity contract
for the 8 core smoke, signoff, quiet-gate, and trend scripts:

- testing/smoke/smoke.py
- testing/smoke/corpus_signoff.py
- testing/smoke/data_partition_layout.py
- testing/smoke/network_quiet.py
- testing/smoke/phase3_signoff_check.py
- testing/smoke/phase4_signoff_check.py
- testing/smoke/shell_quiet.py
- testing/smoke/trend_report.py
"""
from __future__ import annotations

import errno
import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[3]
ALL_SCRIPTS = (
    "testing/smoke/smoke.py",
    "testing/smoke/corpus_signoff.py",
    "testing/smoke/data_partition_layout.py",
    "testing/smoke/network_quiet.py",
    "testing/smoke/phase3_signoff_check.py",
    "testing/smoke/phase4_signoff_check.py",
    "testing/smoke/shell_quiet.py",
    "testing/smoke/trend_report.py",
)
WRITER_SCRIPTS = (
    "testing/smoke/smoke.py",
    "testing/smoke/corpus_signoff.py",
    "testing/smoke/network_quiet.py",
    "testing/smoke/shell_quiet.py",
    "testing/smoke/trend_report.py",
)


def _load(rel: str):
    path = REPO / rel
    name = "_v2_" + pathlib.Path(rel).stem
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SmokeCoreSignoffQuietAndTrendStrictV2ParityContractTest(unittest.TestCase):
    def test_01_all_eight_unified_pii_repeated_slash_vfs_and_backslash_traversal(self) -> None:
        win_single = "C:" + chr(92) + "Users" + chr(92) + "alice" + chr(92) + "f.log"
        win_double = "C:" + chr(92) * 2 + "Users" + chr(92) * 2 + "alice" + chr(92) * 2 + "f.log"
        bad_dotdot = "sub" + chr(92) + ".." + chr(92) + "escape"
        for rel in ALL_SCRIPTS:
            mod = _load(rel)
            for sample in (
                "/home/alice/f.log",
                "/Users/alice/f.log",
                "/run/media/alice/USB/f.log",
                "/media/alice/USB/f.log",
                "/mnt/alice/f.log",
                win_single,
                win_double,
                "D:/Users/alice/f.log",
            ):
                out = mod._scrub_pii(f"err ({sample})")
                self.assertNotIn("alice", out, (rel, sample, out))
                self.assertIn("/<user-dir>", out, (rel, sample, out))

            for vp in ("//proc/self/status", "///dev/null", "///sys/class/net"):
                with self.assertRaises(ValueError, msg=(rel, vp)):
                    mod._assert_safe_path(pathlib.Path(vp), label="arg")

            with self.assertRaises(ValueError, msg=rel):
                mod._assert_safe_path(pathlib.Path(bad_dotdot), label="arg")

    def test_02_writers_st_rdonly_not_swallowed_non_int_flag_and_0555_zero_residue(self) -> None:
        rdonly_flag = getattr(os, "ST_RDONLY", 1)
        for rel in WRITER_SCRIPTS:
            mod = _load(rel)
            with tempfile.TemporaryDirectory(prefix="wcos-smv2-") as td:
                root = pathlib.Path(td)
                nested = root / "nested" / "sub"
                # ST_RDONLY must raise PermissionError (not swallowed by except OSError)
                with mock.patch.object(os, "statvfs", return_value=types.SimpleNamespace(f_flag=rdonly_flag)):
                    with self.assertRaises(PermissionError, msg=rel):
                        mod._assert_writable_dir(nested, label="out")
                # Non-int f_flag must not crash with TypeError
                with mock.patch.object(os, "statvfs", return_value=types.SimpleNamespace(f_flag="not-an-int")):
                    res = mod._assert_writable_dir(nested, label="out")
                    self.assertEqual(res, nested)

                # Symlinked deepest ancestor refused
                real_d = root / "real"
                real_d.mkdir()
                link_d = root / "link"
                os.symlink(real_d, link_d)
                with self.assertRaises((ValueError, PermissionError), msg=rel):
                    mod._assert_writable_dir(link_d / "deep", label="out")

                # 0o555 deepest ancestor refused with zero residue
                ro_d = root / "ro"
                ro_d.mkdir(mode=0o755)
                os.chmod(ro_d, 0o555)
                try:
                    with self.assertRaises(PermissionError, msg=rel):
                        mod._assert_writable_dir(ro_d / "deep", label="out")
                    self.assertEqual(list(ro_d.iterdir()), [])
                finally:
                    os.chmod(ro_d, 0o755)

    def test_03_fat32_chmod_tolerance_and_0000_unreadable_file(self) -> None:
        for rel in ("testing/smoke/network_quiet.py", "testing/smoke/shell_quiet.py"):
            mod = _load(rel)
            with mock.patch.object(os, "chmod", side_effect=OSError(errno.EPERM, "FAT32")):
                mod._safe_chmod(pathlib.Path("/tmp/nonexistent"), 0o600)

        tr = _load("testing/smoke/trend_report.py")
        with mock.patch.object(os, "fchmod", side_effect=OSError(errno.EPERM, "FAT32")):
            tr._best_effort_fchmod(999999, 0o600)

        with tempfile.TemporaryDirectory(prefix="wcos-sm000-") as td:
            f = pathlib.Path(td) / "unreadable.json"
            f.write_text("{}\n", encoding="utf-8")
            os.chmod(f, 0o000)
            try:
                sm = _load("testing/smoke/smoke.py")
                with self.assertRaises(PermissionError):
                    sm._read_regular_bytes(f, 1024, label="suite")
                cs = _load("testing/smoke/corpus_signoff.py")
                with self.assertRaises(PermissionError):
                    cs._read_regular_text(f, 1024, label="input")
            finally:
                os.chmod(f, 0o600)

    def test_04_clean_non_git_archive_cli_home_nonexistent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-smarch-") as td:
            root = pathlib.Path(td)
            (root / "testing" / "smoke").mkdir(parents=True, exist_ok=True)
            for rel in ("testing/smoke/smoke.py", "testing/smoke/trend_report.py"):
                shutil.copy2(REPO / rel, root / rel)
            assert not (root / ".git").exists()
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": "/nonexistent",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            r1 = subprocess.run(
                [sys.executable, str(root / "testing/smoke/smoke.py"), "--suite", "///proc/self/status"],
                cwd=str(root), env=env, capture_output=True, text=True, timeout=20,
            )
            self.assertNotEqual(r1.returncode, 0, r1.stdout)
            r2 = subprocess.run(
                [sys.executable, str(root / "testing/smoke/trend_report.py"), "--results-dir", "///sys/class/net"],
                cwd=str(root), env=env, capture_output=True, text=True, timeout=20,
            )
            self.assertNotEqual(r2.returncode, 0, r2.stdout)


if __name__ == "__main__":
    unittest.main()
