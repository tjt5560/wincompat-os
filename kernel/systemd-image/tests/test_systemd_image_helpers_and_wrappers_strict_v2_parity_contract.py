#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict v2 bare-metal Live USB / clean-archive parity contract for
kernel/systemd-image helper scripts and thin wrapper entrypoints:
build_manifest.py, gpu_timing_probe.py, host-watch.py, set_status_gids.py,
stage_firmware.py, stall-watch.py, wcos-hw-report, and wcos-system-check.
"""
from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
IMG_DIR = REPO / "kernel" / "systemd-image"
MIT_SCRIPTS = ("build_manifest.py", "gpu_timing_probe.py")
MPL_PY_SCRIPTS = (
    "host-watch.py",
    "set_status_gids.py",
    "stage_firmware.py",
    "stall-watch.py",
)
WRAPPERS = ("wcos-hw-report", "wcos-system-check")
ALL_PY = MIT_SCRIPTS + MPL_PY_SCRIPTS
ARCHIVE_SIBLINGS = (
    "wcos-hw-report",
    "wcos-system-check",
    "wcos_hw_report.py",
    "wcos_system_check.py",
    "wcos-hwcheck.py",
    "wcos_sleep_check.py",
    "wcos_display_caps.py",
    "wcos_file_history.py",
    "wcos_live_persistence.py",
    "wcos_ab_rollback.py",
) + ALL_PY


def _load_mod(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestHelpersAndWrappersStrictV2Parity(unittest.TestCase):
    def test_spdx_preservation_and_static_guards(self) -> None:
        for fname in MIT_SCRIPTS:
            text = (IMG_DIR / fname).read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MIT", text[:300], fname)
        for fname in MPL_PY_SCRIPTS + WRAPPERS:
            text = (IMG_DIR / fname).read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:300], fname)
        for fname in WRAPPERS:
            p = IMG_DIR / fname
            self.assertTrue(os.access(p, os.X_OK), f"{fname} not executable")
            r = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, f"bash -n failed for {fname}: {r.stderr}")
        for fname in ("build_manifest.py", "host-watch.py", "set_status_gids.py", "stage_firmware.py", "stall-watch.py"):
            text = (IMG_DIR / fname).read_text(encoding="utf-8")
            self.assertIn("isinstance(flag, int)", text, fname)
            self.assertIn("os.path.lexists", text, fname)
            self.assertIn("_best_effort_fchmod", text, fname)

    def test_unified_pii_scrubbing_across_all_six_python_helpers(self) -> None:
        samples = (
            ("/home/alice_h2/x", "alice_h2"),
            ("/Users/bob_h2/x", "bob_h2"),
            ("/run/media/carol_h2/usb", "carol_h2"),
            ("/media/dave_h2/usb", "dave_h2"),
            ("/mnt/erin_h2/usb", "erin_h2"),
            ("C:\\Users\\frank_h2\\Desktop\\f", "frank_h2"),
            ("C:\\\\Users\\\\grace_h2\\\\Desktop\\\\f", "grace_h2"),
            ("D:/Users/heidi_h2/Desktop/f", "heidi_h2"),
        )
        for idx, fname in enumerate(ALL_PY):
            mod = _load_mod(IMG_DIR / fname, f"_helpers_v2_{idx}")
            scrub = getattr(mod, "_redact_user_path", None) or getattr(mod, "_scrub_path", None)
            self.assertIsNotNone(scrub, f"missing scrub helper in {fname}")
            for raw, tok in samples:
                cleaned = scrub(raw)
                self.assertNotIn(tok, cleaned, f"{fname} leaked {tok!r} in {cleaned!r}")

    def test_statvfs_non_int_and_st_rdonly_guards(self) -> None:
        bm = _load_mod(IMG_DIR / "build_manifest.py", "_hv2_bm")
        sg = _load_mod(IMG_DIR / "set_status_gids.py", "_hv2_sg")
        sf = _load_mod(IMG_DIR / "stage_firmware.py", "_hv2_sf")
        hw = _load_mod(IMG_DIR / "host-watch.py", "_hv2_hw")
        sw = _load_mod(IMG_DIR / "stall-watch.py", "_hv2_sw")
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            target = d / "out.log"
            non_int = types.SimpleNamespace(f_flag="bad")
            rdonly = types.SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch.object(os, "statvfs", return_value=non_int):
                self.assertFalse(bm._is_readonly_dir(d))
                self.assertFalse(sg._is_readonly_target(d))
                self.assertFalse(sf._is_readonly_fs(d))
                hw._reject_readonly_target(target)
                sw._reject_readonly_target(target)
            with mock.patch.object(os, "statvfs", return_value=rdonly):
                self.assertTrue(bm._is_readonly_dir(d))
                self.assertTrue(sg._is_readonly_target(d))
                self.assertTrue(sf._is_readonly_fs(d))
                with self.assertRaises(OSError):
                    hw._reject_readonly_target(target)
                with self.assertRaises(OSError):
                    sw._reject_readonly_target(target)

    def test_wrappers_and_helpers_clean_archive_stripped_path_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch = root / "archive"
            arch.mkdir()
            for fname in ARCHIVE_SIBLINGS:
                shutil.copy2(IMG_DIR / fname, arch / fname)
            self.assertFalse((arch / ".git").exists())

            stripped_env = {"PATH": "", "HOME": "/nonexistent", "LC_ALL": "C"}
            for wrapper in WRAPPERS:
                r_help = subprocess.run(
                    ["/bin/bash", str(arch / wrapper), "--help"],
                    capture_output=True, text=True, env=stripped_env, timeout=15,
                )
                self.assertEqual(r_help.returncode, 0, f"{wrapper} --help failed under stripped PATH: {r_help.stderr}")

            ro_parent = root / "ro_parent"
            ro_parent.mkdir()
            os.chmod(ro_parent, 0o555)
            try:
                r_hw = subprocess.run(
                    ["/bin/bash", str(arch / "wcos-hw-report"), "--out", str(ro_parent / "sub" / "r.json")],
                    capture_output=True, text=True, env=stripped_env, timeout=15,
                )
                self.assertNotEqual(r_hw.returncode, 0)
                self.assertEqual(list(ro_parent.iterdir()), [])

                r_sc = subprocess.run(
                    ["/bin/bash", str(arch / "wcos-system-check"), "--out-dir", "/mnt/zara_sc\\..\\sub"],
                    capture_output=True, text=True, env=stripped_env, timeout=15,
                )
                self.assertNotEqual(r_sc.returncode, 0)
                self.assertNotIn("zara_sc", r_sc.stdout + r_sc.stderr)
            finally:
                os.chmod(ro_parent, 0o700)

            # Repeated-slash virtual-fs refusal on path guards
            bm = _load_mod(arch / "build_manifest.py", "_hv2_bm_arch")
            sg = _load_mod(arch / "set_status_gids.py", "_hv2_sg_arch")
            sf = _load_mod(arch / "stage_firmware.py", "_hv2_sf_arch")
            hw = _load_mod(arch / "host-watch.py", "_hv2_hw_arch")
            sw = _load_mod(arch / "stall-watch.py", "_hv2_sw_arch")
            with self.assertRaises(Exception):
                bm._assert_safe_host_path(Path("///proc/self"), "test")
            with self.assertRaises(Exception):
                sg._assert_safe_path(Path("//dev/null"), "test")
            with self.assertRaises(Exception):
                sf._check_safe_root(Path("///sys/power"), "test")
            with self.assertRaises(Exception):
                hw._assert_safe_path("///proc/self/cmdline", "out")
            with self.assertRaises(Exception):
                sw._assert_safe_path("//dev/null", "out")


if __name__ == "__main__":
    unittest.main()
