#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict v2 bare-metal Live USB / clean-archive parity contract for
kernel/baseline/{compare-baselines,measure-hardware-baseline,phase6_constrained_tuning}.py,
kernel/config/{check_verity_sig,merge_hardware_config}.py, and
kernel/sysext/{build-gpu-sysext,verify-gpu-sysext}.py.
"""
from __future__ import annotations

import errno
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
TARGETS = (
    "kernel/baseline/compare-baselines.py",
    "kernel/baseline/measure-hardware-baseline.py",
    "kernel/baseline/phase6_constrained_tuning.py",
    "kernel/config/check_verity_sig.py",
    "kernel/config/merge_hardware_config.py",
    "kernel/sysext/build-gpu-sysext.py",
    "kernel/sysext/verify-gpu-sysext.py",
)
WRITER_TARGETS = (
    "kernel/baseline/compare-baselines.py",
    "kernel/baseline/measure-hardware-baseline.py",
    "kernel/baseline/phase6_constrained_tuning.py",
    "kernel/config/merge_hardware_config.py",
    "kernel/sysext/build-gpu-sysext.py",
)


def _load_module(path: Path, name: str) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestBaselineConfigAndSysextStrictV2Parity(unittest.TestCase):
    def test_spdx_unified_pii_scrub_repeated_slash_and_traversal(self) -> None:
        pii_samples = [
            ("/home/alice_b2/x", "alice_b2"),
            ("/Users/bob_b2/x", "bob_b2"),
            ("/run/media/carol_b2/usb", "carol_b2"),
            ("/media/dave_b2/usb", "dave_b2"),
            ("/mnt/erin_b2/file", "erin_b2"),
            ("C:\\Users\\frank_b2\\x", "frank_b2"),
            ("c:\\\\users\\\\grace_b2\\\\x", "grace_b2"),
            ("D:/Users/heidi_b2/x", "heidi_b2"),
            ("/root/secret_b2", "/root/"),
        ]
        for idx, rel in enumerate(TARGETS):
            p = REPO / rel
            text = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:300], rel)
            mod = _load_module(p, f"_wcos_v2_bcs_{idx}")

            # Unified PII scrub + /rootfs boundary preservation
            for raw, tok in pii_samples:
                scrubbed = mod._redact_user_path(raw)
                self.assertNotIn(tok, scrubbed, f"{rel} leaked {tok!r} in {scrubbed!r}")
            self.assertEqual(mod._redact_user_path("/tmp/rootfs-wine/etc"), "/tmp/rootfs-wine/etc")

            # Repeated leading-slash virtual-fs refusal
            for bad in ("///proc/self", "//dev/null", "///sys/power"):
                arg = Path(bad) if rel != "kernel/baseline/compare-baselines.py" else bad
                with self.assertRaises(ValueError, msg=f"{rel} accepted {bad}"):
                    mod._assert_safe_path(arg, "test")

            # Backslash traversal refusal with PII scrubbed
            trav = "D:/Users/zara_trav\\..\\etc"
            arg_t = Path(trav) if rel != "kernel/baseline/compare-baselines.py" else trav
            with self.assertRaises(ValueError) as cm:
                mod._assert_safe_path(arg_t, "test")
            self.assertNotIn("zara_trav", str(cm.exception), f"{rel} leaked PII in ValueError")

    def test_writers_readonly_symlink_safe_st_rdonly_and_fat32_fchmod(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ro_dir = root / "ro"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            rw_dir = root / "rw"
            rw_dir.mkdir()
            symlink_dir = root / "sym"
            symlink_dir.symlink_to(ro_dir)

            try:
                for idx, rel in enumerate(WRITER_TARGETS):
                    mod = _load_module(REPO / rel, f"_wcos_v2_wr_{idx}")
                    fn = getattr(mod, "_is_readonly_target", None) or getattr(mod, "_is_readonly_fs")

                    # 0o555 deepest-existing-ancestor detected
                    self.assertTrue(fn(ro_dir / "nested" / "deep"), f"{rel} missed 0o555 ancestor")

                    # Symlinked ancestor not followed as writable/readonly via stat()
                    self.assertFalse(fn(symlink_dir / "nested"), f"{rel} followed symlink in readonly check")

                    # ST_RDONLY int vs non-int f_flag guard
                    fake_ro = types.SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
                    fake_bad = types.SimpleNamespace(f_flag="not-an-int")
                    with mock.patch("os.statvfs", return_value=fake_ro):
                        self.assertTrue(fn(rw_dir / "nested"), f"{rel} missed ST_RDONLY")
                    with mock.patch("os.statvfs", return_value=fake_bad):
                        self.assertFalse(fn(rw_dir / "nested"), f"{rel} crashed on non-int f_flag")

                    # FAT32-tolerant _best_effort_fchmod
                    for err_no in (errno.EPERM, errno.EOPNOTSUPP):
                        with mock.patch("os.fchmod", side_effect=OSError(err_no, "fat32")):
                            mod._best_effort_fchmod(99, 0o600)
            finally:
                os.chmod(ro_dir, 0o700)

    def test_clean_non_git_archive_cli_fail_closed_0000_and_0555(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch = root / "archive"
            for rel in TARGETS:
                dst = arch / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(REPO / rel, dst)
            self.assertFalse((arch / ".git").exists())

            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent", "LC_ALL": "C"}

            # 0o000 unreadable input refused by check_verity_sig.py
            unreadable = root / "unreadable.config"
            unreadable.write_text("CONFIG_DM_VERITY=y\n", encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                r = subprocess.run(
                    [sys.executable, str(arch / "kernel/config/check_verity_sig.py"), str(unreadable)],
                    capture_output=True, text=True, env=env, timeout=15,
                )
                self.assertNotEqual(r.returncode, 0, "check_verity_sig.py must refuse 0o000 config")
            finally:
                os.chmod(unreadable, 0o600)

            # 0o555 pre-mkdir zero-residue refusal by compare-baselines.py
            ro_out = root / "ro_out"
            ro_out.mkdir()
            os.chmod(ro_out, 0o555)
            try:
                r_ro = subprocess.run(
                    [
                        sys.executable,
                        str(arch / "kernel/baseline/compare-baselines.py"),
                        "--out",
                        str(ro_out / "nested" / "report.md"),
                        str(root / "missing.json"),
                    ],
                    capture_output=True, text=True, env=env, timeout=15,
                )
                self.assertNotEqual(r_ro.returncode, 0)
                self.assertFalse((ro_out / "nested").exists())
            finally:
                os.chmod(ro_out, 0o700)


if __name__ == "__main__":
    unittest.main()
