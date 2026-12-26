#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict v2 bare-metal Live USB / clean-archive parity contract for
kernel/systemd-image/{wcos_display_caps,wcos_file_history,wcos_live_persistence,wcos_system_check}.py
and kernel/systemd-image/open-hook-compare/open_hook.c.
"""
from __future__ import annotations

import errno
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
IMG_DIR = REPO / "kernel" / "systemd-image"
PY_TARGETS = (
    "wcos_display_caps.py",
    "wcos_file_history.py",
    "wcos_live_persistence.py",
    "wcos_system_check.py",
)
C_TARGET = "open-hook-compare/open_hook.c"


def _load_mod(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
    }


class TestSystemdImagePyAndOpenHookStrictV2Parity(unittest.TestCase):
    def test_spdx_headers_preserved(self) -> None:
        for rel in PY_TARGETS:
            text = (IMG_DIR / rel).read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:300], rel)
        c_text = (IMG_DIR / C_TARGET).read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MIT", c_text[:300])

    def test_python_modules_strict_v2_invariants_in_clean_archive(self) -> None:
        samples = [
            ("/home/alice_sp2/x", "alice_sp2"),
            ("/USERS/bob_sp2/x", "bob_sp2"),
            ("/run/media/carol_sp2/usb", "carol_sp2"),
            ("/media/dave_sp2/usb", "dave_sp2"),
            ("/mnt/erin_sp2\\..\\x", "erin_sp2"),
            ("C:\\Users\\frank_sp2\\x", "frank_sp2"),
            ("c:\\\\users\\\\grace_sp2\\\\x", "grace_sp2"),
            ("D:/Users/heidi_sp2/x", "heidi_sp2"),
            ("/root/secret_sp2", "/root"),
        ]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch = root / "archive" / "kernel" / "systemd-image"
            arch.mkdir(parents=True)
            for rel in PY_TARGETS:
                shutil.copy2(IMG_DIR / rel, arch / rel)
            self.assertFalse((root / "archive" / ".git").exists())

            ro_dir = root / "ro_555"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            sym_dir = root / "sym_ro"
            sym_dir.symlink_to(ro_dir)
            try:
                for idx, rel in enumerate(PY_TARGETS):
                    mod = _load_mod(arch / rel, f"_v2_si_mod_{idx}")
                    scrub_fn = getattr(mod, "_redact_user_path", None) or getattr(mod, "scrub_text")
                    for raw, tok in samples:
                        out = scrub_fn(raw)
                        self.assertNotIn(tok, out, f"{rel} leaked {tok!r} in {out!r}")
                    self.assertIn("/rootfs-wine/etc", scrub_fn("/tmp/rootfs-wine/etc"), rel)

                    ro_fn = getattr(mod, "_is_readonly_fs", None) or getattr(mod, "_is_readonly_target")
                    self.assertTrue(ro_fn(ro_dir / "nested" / "out"), rel)
                    self.assertFalse(ro_fn(sym_dir), f"{rel} must not follow symlink in readonly probe")

                    w_dir = root / f"rw_{idx}"
                    w_dir.mkdir()
                    with mock.patch("os.statvfs", return_value=SimpleNamespace(f_flag=None)):
                        self.assertFalse(ro_fn(w_dir), f"{rel} must guard non-int f_flag")
                    with mock.patch("os.statvfs", return_value=SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))):
                        self.assertTrue(ro_fn(w_dir), f"{rel} must detect ST_RDONLY")

                # Repeated-slash virtual-fs and backslash traversal with PII scrubbing
                dc = sys.modules["_v2_si_mod_0"]
                for bad in ("///proc/self", "//dev/null", "///sys/power"):
                    self.assertTrue(dc._is_forbidden_virtual_path(Path(bad)))
                with self.assertRaises(ValueError) as cm:
                    dc._assert_safe_profile_path(Path("/mnt/zara_dc\\..\\p.json"))
                self.assertNotIn("zara_dc", str(cm.exception))

                fh = sys.modules["_v2_si_mod_1"]
                for bad in ("///proc/self", "//dev/null", "///sys/power"):
                    self.assertTrue(fh._is_forbidden_virtual_path(Path(bad)))

                lp = sys.modules["_v2_si_mod_2"]
                for bad in ("///proc/self", "//dev/null", "///sys/power"):
                    self.assertTrue(lp._is_forbidden_virtual_path(Path(bad)))

                sc = sys.modules["_v2_si_mod_3"]
                for bad in ("///proc/self", "//dev/null", "///sys/power"):
                    with self.assertRaises(sc.SystemCheckError):
                        sc._assert_no_traversal_or_symlink(Path(bad), "out_dir")
                with self.assertRaises(sc.SystemCheckError) as cm_sc:
                    sc._assert_no_traversal_or_symlink(Path("D:/Users/zara_sc\\..\\out"), "out_dir")
                self.assertNotIn("zara_sc", str(cm_sc.exception))

                # 0o000 unreadable file refused by wcos_system_check._read_small_text
                ufile = root / "unreadable_000.txt"
                ufile.write_text("secret", encoding="utf-8")
                os.chmod(ufile, 0o000)
                try:
                    self.assertEqual(sc._read_small_text(ufile), "")
                finally:
                    os.chmod(ufile, 0o600)

                # FAT32-tolerant chmod/fchmod
                with mock.patch("os.fchmod", side_effect=OSError(errno.ENOSYS, "enosys")):
                    dc._best_effort_fchmod(0, 0o600)
                    fh._best_effort_chmod(0, 0o600)
                    lp._best_effort_chmod(0, 0o600)
            finally:
                os.chmod(ro_dir, 0o700)

    def test_open_hook_c_compiles_clean_and_enforces_strict_v2_refusals(self) -> None:
        gcc = shutil.which("gcc")
        if not gcc:
            self.skipTest("gcc not installed")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            c_copy = root / "open_hook.c"
            shutil.copy2(IMG_DIR / C_TARGET, c_copy)
            bin_path = root / "open_hook"
            comp = subprocess.run(
                [gcc, "-O2", "-Wall", "-Wextra", "-Werror", "-o", str(bin_path), str(c_copy)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(comp.returncode, 0, f"gcc failed: {comp.stderr}")

            ok_dir = root / "ok_dir"
            ok_dir.mkdir()
            ok_cmd = root / "ok_cmd"
            ok_cmd.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(ok_cmd, 0o755)

            # Repeated leading-slash virtual-fs refusal
            for bad in ("///proc/self", "//dev/null", "///sys/power"):
                r = subprocess.run(
                    [str(bin_path), "none", bad, str(ok_cmd)],
                    capture_output=True, text=True, env=_clean_env(), timeout=10,
                )
                self.assertNotEqual(r.returncode, 0, f"open_hook should refuse {bad}")

            # Backslash traversal refusal with case-insensitive POSIX & Windows PII scrubbed
            for raw, tok in (
                ("/HOME/zara_c1\\..\\dir", "zara_c1"),
                ("d:/USERS/zara_c2\\..\\dir", "zara_c2"),
            ):
                r = subprocess.run(
                    [str(bin_path), "none", raw, str(ok_cmd)],
                    capture_output=True, text=True, env=_clean_env(), timeout=10,
                )
                self.assertNotEqual(r.returncode, 0)
                self.assertNotIn(tok, r.stdout + r.stderr, f"open_hook leaked {tok}")

            # 0o000 unreadable directory and command refusal
            u_dir = root / "u_dir_000"
            u_dir.mkdir()
            os.chmod(u_dir, 0o000)
            u_cmd = root / "u_cmd_000"
            u_cmd.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(u_cmd, 0o000)
            try:
                r_ud = subprocess.run(
                    [str(bin_path), "none", str(u_dir), str(ok_cmd)],
                    capture_output=True, text=True, env=_clean_env(), timeout=10,
                )
                self.assertNotEqual(r_ud.returncode, 0)
                r_uc = subprocess.run(
                    [str(bin_path), "none", str(ok_dir), str(u_cmd)],
                    capture_output=True, text=True, env=_clean_env(), timeout=10,
                )
                self.assertNotEqual(r_uc.returncode, 0)
            finally:
                os.chmod(u_dir, 0o700)
                os.chmod(u_cmd, 0o700)


if __name__ == "__main__":
    unittest.main()
