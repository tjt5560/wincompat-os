#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict v2 bare-metal / clean-archive fail-closed parity contract
for 7 CI, Phase 5/6/7 exit/signoff, and preview verification scripts:

- testing/ci/check_change_ships_test.py
- testing/ci/hypothesis_check.py
- testing/phase5/check_phase5_exits.py
- testing/phase6/check_phase6_exits.py
- testing/phase7/check_phase7_exits.py
- testing/phase7/generate_phase7_signoff.py
- testing/preview/check_image_contents.py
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


def _load(rel: str):
    path = REPO / rel
    name = "_v2_" + pathlib.Path(rel).stem
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class CiPhase567AndPreviewStrictV2ParityContractTest(unittest.TestCase):
    def test_01_all_seven_unified_pii_scrubbing(self) -> None:
        win_single = "C:" + chr(92) + "Users" + chr(92) + "alice" + chr(92) + "f.json"
        win_double = "C:" + chr(92) * 2 + "Users" + chr(92) * 2 + "alice" + chr(92) * 2 + "f.json"
        targets = (
            ("testing/ci/check_change_ships_test.py", "_scrub_pii"),
            ("testing/ci/hypothesis_check.py", "_scrub_pii"),
            ("testing/phase5/check_phase5_exits.py", "_scrub_pii"),
            ("testing/phase6/check_phase6_exits.py", "_scrub_pii"),
            ("testing/phase7/check_phase7_exits.py", "_scrub_pii"),
            ("testing/phase7/generate_phase7_signoff.py", "_scrub_user_path"),
            ("testing/preview/check_image_contents.py", "_scrub_pii"),
        )
        for rel, fn_name in targets:
            mod = _load(rel)
            fn = getattr(mod, fn_name)
            for sample in (
                "/home/alice/f.json",
                "/Users/alice/f.json",
                "/run/media/alice/USB/f.json",
                "/media/alice/USB/f.json",
                "/mnt/alice/f.json",
                win_single,
                win_double,
                "D:/Users/alice/f.json",
            ):
                out = fn(f"err ({sample})")
                self.assertNotIn("alice", out, (rel, sample, out))

    def test_02_repeated_slash_vfs_and_backslash_traversal_refusal(self) -> None:
        bad_dotdot = "sub" + chr(92) + ".." + chr(92) + "escape"
        cst = _load("testing/ci/check_change_ships_test.py")
        for vp in ("//proc/self", "///dev/null", "///sys/class"):
            with self.assertRaises(RuntimeError, msg=vp):
                cst._validate_root(vp)

        validators = (
            ("testing/phase5/check_phase5_exits.py", lambda m, p: m._assert_safe_path(p)),
            ("testing/phase6/check_phase6_exits.py", lambda m, p: m._reject_special_or_symlink(p)),
            ("testing/phase7/check_phase7_exits.py", lambda m, p: m._reject_special_or_symlink(p)),
            ("testing/phase7/generate_phase7_signoff.py", lambda m, p: m._reject_symlink(p, "arg")),
            ("testing/preview/check_image_contents.py", lambda m, p: m._assert_safe_path(p)),
        )
        for rel, call in validators:
            mod = _load(rel)
            exc_t = (ValueError, getattr(mod, "CheckError", ValueError))
            for vp in ("//proc/self/status", "///dev/null", "///sys/class/net"):
                with self.assertRaises(exc_t, msg=(rel, vp)):
                    call(mod, pathlib.Path(vp))
            with self.assertRaises(exc_t, msg=rel):
                call(mod, pathlib.Path(bad_dotdot))

    def test_03_writers_st_rdonly_not_swallowed_non_int_flag_and_0555_zero_residue(self) -> None:
        rdonly_flag = getattr(os, "ST_RDONLY", 1)
        writers = (
            ("testing/phase7/check_phase7_exits.py", lambda m, d: m._assert_writable_dir(d, label="out")),
            ("testing/phase7/generate_phase7_signoff.py", lambda m, d: m._assert_writable_dir(d, "out")),
            ("testing/preview/check_image_contents.py", lambda m, d: m._assert_writable_dir(d, label="out")),
        )
        for rel, call in writers:
            mod = _load(rel)
            with tempfile.TemporaryDirectory(prefix="wcos-p7v2-") as td:
                root = pathlib.Path(td)
                nested = root / "nested" / "sub"
                with mock.patch.object(os, "statvfs", return_value=types.SimpleNamespace(f_flag=rdonly_flag)):
                    with self.assertRaises(PermissionError, msg=rel):
                        call(mod, nested)
                with mock.patch.object(os, "statvfs", return_value=types.SimpleNamespace(f_flag="not-an-int")):
                    call(mod, nested)

                ro_d = root / "ro"
                ro_d.mkdir(mode=0o755)
                os.chmod(ro_d, 0o555)
                try:
                    with self.assertRaises(PermissionError, msg=rel):
                        call(mod, ro_d / "deep")
                    self.assertEqual(list(ro_d.iterdir()), [])
                finally:
                    os.chmod(ro_d, 0o755)

    def test_04_fat32_chmod_and_clean_non_git_archive_home_nonexistent(self) -> None:
        cic = _load("testing/preview/check_image_contents.py")
        with mock.patch.object(os, "chmod", side_effect=OSError(errno.EPERM, "FAT32")):
            cic._safe_chmod(pathlib.Path("/tmp/nonexistent"), 0o700)

        with tempfile.TemporaryDirectory(prefix="wcos-p7arch-") as td:
            root = pathlib.Path(td)
            (root / "testing" / "ci").mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO / "testing/ci/check_change_ships_test.py", root / "testing/ci/check_change_ships_test.py")
            assert not (root / ".git").exists()
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": "/nonexistent",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            r = subprocess.run(
                [sys.executable, str(root / "testing/ci/check_change_ships_test.py"), "--root", "///proc/self"],
                cwd=str(root), env=env, capture_output=True, text=True, timeout=20,
            )
            self.assertNotEqual(r.returncode, 0, r.stdout)


if __name__ == "__main__":
    unittest.main()
