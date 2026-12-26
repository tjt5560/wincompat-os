#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict v2 bare-metal / clean-archive fail-closed parity contract
for the final 7 testing/smoke/ guest scripts (100% testing/ strict v2 coverage):

- testing/smoke/data_partition_guest.py
- testing/smoke/corpus/guest_corpus.py
- testing/smoke/desktop/guest_data_partition.py
- testing/smoke/desktop/guest_desktop.py
- testing/smoke/desktop/guest_shell_live.py
- testing/smoke/desktop/guest_window.py
- testing/smoke/network/guest_network.py
"""
from __future__ import annotations

import errno
import importlib.util
import os
import pathlib
import tempfile
import types
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[3]
GUEST_SCRIPTS = (
    "testing/smoke/data_partition_guest.py",
    "testing/smoke/corpus/guest_corpus.py",
    "testing/smoke/desktop/guest_data_partition.py",
    "testing/smoke/desktop/guest_desktop.py",
    "testing/smoke/desktop/guest_shell_live.py",
    "testing/smoke/desktop/guest_window.py",
    "testing/smoke/network/guest_network.py",
)


def _load(rel: str):
    path = REPO / rel
    name = "_v2g_" + pathlib.Path(rel).stem
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _get_validator(mod):
    for fn in ("_assert_safe_path", "_assert_safe_cli_path", "_validate_safe_path", "_assert_safe_npp_path"):
        v = getattr(mod, fn, None)
        if v is not None:
            if fn == "_assert_safe_cli_path":
                return lambda p: v(p, "arg")
            return v
    raise AssertionError(f"no path validator found in {mod.__name__}")


class SmokeGuestSevenScriptsStrictV2ParityContractTest(unittest.TestCase):
    def test_01_all_seven_guest_scripts_unified_pii_rootfs_boundary_vfs_and_traversal(self) -> None:
        win_single = "C:" + chr(92) + "Users" + chr(92) + "alice" + chr(92) + "f.log"
        win_double = "C:" + chr(92) * 2 + "USERS" + chr(92) * 2 + "alice" + chr(92) * 2 + "f.log"
        bad_dotdot = "sub" + chr(92) + ".." + chr(92) + "escape"
        for rel in GUEST_SCRIPTS:
            mod = _load(rel)
            for sample in (
                "/home/alice/f.log",
                "/USERS/alice/f.log",
                "/run/media/alice/USB/f.log",
                "/media/alice/USB/f.log",
                "/mnt/alice/f.log",
                "/root/secret.log",
                win_single,
                win_double,
                "d:/users/alice/f.log",
            ):
                out = mod._scrub_pii(f"err ({sample})")
                self.assertNotIn("alice", out, (rel, sample, out))
                self.assertNotIn("/root/secret", out, (rel, sample, out))
                self.assertIn("/<user-dir>", out, (rel, sample, out))
            self.assertIn("/rootfs-wine/ok", mod._scrub_pii("/rootfs-wine/ok"), rel)

            validator = _get_validator(mod)
            for vp in ("//proc/self/status", "///dev/null", "///sys/class/net"):
                with self.assertRaises(ValueError, msg=(rel, vp)):
                    validator(vp)
            with self.assertRaises(ValueError, msg=rel):
                validator(bad_dotdot)

    def test_02_st_rdonly_non_int_flag_0555_zero_residue_and_non_recursive_fat32_safe_chmod(self) -> None:
        rdonly_flag = getattr(os, "ST_RDONLY", 1)
        for rel in GUEST_SCRIPTS:
            mod = _load(rel)
            with tempfile.TemporaryDirectory(prefix="wcos-gv2-") as td:
                root = pathlib.Path(td)
                nested = root / "nested" / "sub"
                with mock.patch.object(os, "statvfs", return_value=types.SimpleNamespace(f_flag=rdonly_flag)):
                    with self.assertRaises(PermissionError, msg=rel):
                        mod._assert_writable_dir(nested, label="out")
                with mock.patch.object(os, "statvfs", return_value=types.SimpleNamespace(f_flag="not-an-int")):
                    res = mod._assert_writable_dir(nested, label="out")
                    self.assertEqual(res, nested)

                ro_d = root / "ro"
                ro_d.mkdir(mode=0o755)
                os.chmod(ro_d, 0o555)
                try:
                    with self.assertRaises(PermissionError, msg=rel):
                        mod._assert_writable_dir(ro_d / "deep", label="out")
                    self.assertEqual(list(ro_d.iterdir()), [])
                finally:
                    os.chmod(ro_d, 0o755)

                # Verify _safe_chmod actually invokes os.chmod (not self-recursion) and tolerates FAT32 EPERM
                f = root / "sample.txt"
                f.write_text("ok", encoding="utf-8")
                mod._safe_chmod(f, 0o600)
                with mock.patch.object(os, "chmod", side_effect=OSError(errno.EPERM, "FAT32")) as m_ch:
                    mod._safe_chmod(f, 0o600)
                    m_ch.assert_called_once()


if __name__ == "__main__":
    unittest.main()
