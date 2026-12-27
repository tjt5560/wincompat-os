#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict v2 bare-metal / clean-archive fail-closed parity contract
for the 8 desktop & shell smoke scripts:

- testing/smoke/desktop_reference.sh
- testing/smoke/desktop_screenshot.py
- testing/smoke/desktop_window.py
- testing/smoke/explorer_desktop.py
- testing/smoke/shell_live.py
- testing/smoke/shell_scroll.py
- testing/smoke/shell_session.py
- testing/smoke/shell_themes.py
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
SMOKE_DIR = str(REPO / "testing" / "smoke")
if SMOKE_DIR not in sys.path:
    sys.path.insert(0, SMOKE_DIR)

PY_SCRIPTS = (
    "testing/smoke/desktop_screenshot.py",
    "testing/smoke/desktop_window.py",
    "testing/smoke/explorer_desktop.py",
    "testing/smoke/shell_live.py",
    "testing/smoke/shell_scroll.py",
    "testing/smoke/shell_session.py",
    "testing/smoke/shell_themes.py",
)


def _load(rel: str):
    path = REPO / rel
    name = "_v2_" + pathlib.Path(rel).stem
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SmokeDesktopAndShellScriptsStrictV2ParityContractTest(unittest.TestCase):
    def test_01_all_seven_py_unified_pii_repeated_slash_vfs_and_backslash_traversal(self) -> None:
        win_single = "C:" + chr(92) + "Users" + chr(92) + "alice" + chr(92) + "f.png"
        win_double = "C:" + chr(92) * 2 + "Users" + chr(92) * 2 + "alice" + chr(92) * 2 + "f.png"
        bad_dotdot = "sub" + chr(92) + ".." + chr(92) + "escape"
        for rel in PY_SCRIPTS:
            mod = _load(rel)
            for sample in (
                "/home/alice/f.png",
                "/Users/alice/f.png",
                "/run/media/alice/USB/f.png",
                "/media/alice/USB/f.png",
                "/mnt/alice/f.png",
                win_single,
                win_double,
                "D:/Users/alice/f.png",
            ):
                out = mod._scrub_pii(f"err ({sample})")
                self.assertNotIn("alice", out, (rel, sample, out))
                self.assertIn("/<user-dir>", out, (rel, sample, out))

            validator = getattr(mod, "_assert_safe_path", None) or getattr(mod, "_assert_safe_cli_path")
            for vp in ("//proc/self/status", "///dev/null", "///sys/class/net"):
                with self.assertRaises(ValueError, msg=(rel, vp)):
                    validator(vp, "arg")
            with self.assertRaises(ValueError, msg=rel):
                validator(bad_dotdot, "arg")

    def test_02_writers_st_rdonly_non_int_flag_0555_zero_residue_and_fat32_chmod(self) -> None:
        rdonly_flag = getattr(os, "ST_RDONLY", 1)
        for rel in PY_SCRIPTS:
            mod = _load(rel)
            with tempfile.TemporaryDirectory(prefix="wcos-dsv2-") as td:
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

            with mock.patch.object(os, "chmod", side_effect=OSError(errno.EPERM, "FAT32")):
                mod._safe_chmod(pathlib.Path("/tmp/nonexistent"), 0o600)

    def test_03_desktop_reference_sh_stripped_path_rootfs_boundary_and_clean_archive(self) -> None:
        src = (REPO / "testing/smoke/desktop_reference.sh").read_text(encoding="utf-8")
        start = src.index("_scrub_pii() {")
        end = src.index("\n}", start) + 2
        fn = src[start:end]
        win_double = "C:" + chr(92) * 2 + "Users" + chr(92) * 2 + "alice" + chr(92) * 2 + "f"
        sample = f"/rootfs-wine/ok /root/priv /mnt/alice{chr(92)}..{chr(92)}x {win_double}"
        r = subprocess.run(
            ["/bin/bash", "-c", fn + '\n_scrub_pii "$1"', "_", sample],
            env={"PATH": "", "HOME": "/nonexistent"},
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("/rootfs-wine/ok", r.stdout)
        self.assertNotIn("alice", r.stdout)
        self.assertNotIn("/root/priv", r.stdout)
        for boundary_sample, expected_output in (
            ("/root", "/<user-dir>"),
            ("/root: x", "/<user-dir>: x"),
            ("%2Froot%2Fpriv", "/<user-dir>"),
            ("/rootfs /root-name", "/rootfs /root-name"),
        ):
            boundary = subprocess.run(
                ["/bin/bash", "-c", fn + '\n_scrub_pii "$1"', "_", boundary_sample],
                env={"PATH": "", "HOME": "/nonexistent"},
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(boundary.returncode, 0, boundary.stderr)
            self.assertEqual(boundary.stdout, expected_output)

        with tempfile.TemporaryDirectory(prefix="wcos-dref-") as td:
            root = pathlib.Path(td)
            (root / "testing" / "smoke").mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO / "testing/smoke/desktop_reference.sh", root / "testing/smoke/desktop_reference.sh")
            assert not (root / ".git").exists()
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": "/nonexistent",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            r2 = subprocess.run(
                ["bash", str(root / "testing/smoke/desktop_reference.sh"), "///proc/self/fd", "0" * 64],
                cwd=str(root), env=env, capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(r2.returncode, 2, r2.stderr)


if __name__ == "__main__":
    unittest.main()
