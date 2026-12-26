#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict v2 bare-metal parity contract for kernel/sysext/ and
kernel/minipc/ scripts in a clean non-.git archive (HOME=/nonexistent).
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
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
SYSEXT_DIR = REPO / "kernel" / "sysext"
MINIPC_DIR = REPO / "kernel" / "minipc"


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
    }


def _load_mod(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestSysextAndMinipcStrictV2Parity(unittest.TestCase):
    def test_spdx_syntax_and_powershell_strict_mode(self) -> None:
        all_scripts = [
            SYSEXT_DIR / "build-gpu-sysext.py",
            SYSEXT_DIR / "verify-gpu-sysext.py",
            MINIPC_DIR / "make-bundle.sh",
            MINIPC_DIR / "run-wcos.sh",
            MINIPC_DIR / "tests" / "test-run-wcos.sh",
            MINIPC_DIR / "run-wcos.ps1",
            MINIPC_DIR / "setup-check.ps1",
        ]
        for p in all_scripts:
            txt = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:300], str(p))

        for sh in (MINIPC_DIR / "make-bundle.sh", MINIPC_DIR / "run-wcos.sh", MINIPC_DIR / "tests" / "test-run-wcos.sh"):
            r = subprocess.run(["bash", "-n", str(sh)], capture_output=True, text=True, env=_clean_env(), timeout=15)
            self.assertEqual(r.returncode, 0, f"{sh.name}: {r.stderr}")

        for ps in (MINIPC_DIR / "run-wcos.ps1", MINIPC_DIR / "setup-check.ps1"):
            txt = ps.read_text(encoding="utf-8")
            self.assertIn("Set-StrictMode -Version Latest", txt, str(ps))

    def test_build_and_verify_sysext_strict_v2_in_clean_archive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch = root / "archive"
            (arch / "kernel" / "sysext").mkdir(parents=True)
            self.assertFalse((arch / ".git").exists())

            build_py = arch / "kernel" / "sysext" / "build-gpu-sysext.py"
            verify_py = arch / "kernel" / "sysext" / "verify-gpu-sysext.py"
            shutil.copy2(SYSEXT_DIR / "build-gpu-sysext.py", build_py)
            shutil.copy2(SYSEXT_DIR / "verify-gpu-sysext.py", verify_py)

            bmod = _load_mod(build_py, "wcos_build_gpu_sysext_v2")
            vmod = _load_mod(verify_py, "wcos_verify_gpu_sysext_v2")

            # ENOSYS tolerance on FAT32/exFAT fchmod
            with mock.patch("os.fchmod", side_effect=OSError(errno.ENOSYS, "not implemented")):
                bmod._best_effort_fchmod(99, 0o644)

            # Case-insensitive POSIX + Windows PII scrubbing and boundary-safe /root
            for mod in (bmod, vmod):
                scrub = mod._redact_user_path
                s1 = scrub("/HOME/AliceUser/secret and C:\\USERS\\BobUser\\file and /root/key and /rootfs-wine")
                self.assertNotIn("AliceUser", s1)
                self.assertNotIn("BobUser", s1)
                self.assertIn("/rootfs-wine", s1)

                # Repeated leading-slash virtual-fs refusal
                for bad in ("///proc/self/environ", "//dev/null", "///sys/kernel"):
                    with self.assertRaises(ValueError):
                        mod._assert_safe_path(Path(bad), "test")

            # 0o555 read-only output dir and 0o000 unreadable ABI fail closed under HOME=/nonexistent
            ro_dir = root / "ro_out"
            ro_dir.mkdir(mode=0o555)
            unreadable_abi = root / "abi_000.json"
            unreadable_abi.write_text("{}", encoding="utf-8")
            os.chmod(unreadable_abi, 0o000)
            try:
                r_ro = subprocess.run(
                    [
                        sys.executable, str(build_py),
                        "--driver", "nvidia-open",
                        "--kernel-release", "7.3.9-wcos",
                        "--modules-dir", str(root),
                        "--out-dir", str(ro_dir),
                    ],
                    capture_output=True, text=True, env=_clean_env(), timeout=20,
                )
                self.assertNotEqual(r_ro.returncode, 0)

                r_unr = subprocess.run(
                    [
                        sys.executable, str(verify_py),
                        "--artifact", str(root),
                        "--abi-json", str(unreadable_abi),
                    ],
                    capture_output=True, text=True, env=_clean_env(), timeout=20,
                )
                self.assertNotEqual(r_unr.returncode, 0)
            finally:
                os.chmod(ro_dir, 0o755)
                os.chmod(unreadable_abi, 0o644)

    def test_minipc_shell_case_insensitive_pii_and_fail_closed_in_clean_archive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch = root / "archive"
            (arch / "kernel" / "minipc").mkdir(parents=True)
            self.assertFalse((arch / ".git").exists())

            mb = arch / "kernel" / "minipc" / "make-bundle.sh"
            rw = arch / "kernel" / "minipc" / "run-wcos.sh"
            shutil.copy2(MINIPC_DIR / "make-bundle.sh", mb)
            shutil.copy2(MINIPC_DIR / "run-wcos.sh", rw)

            # Verify case-insensitive PII scrubbing in both scripts
            for sh in (mb, rw):
                r = subprocess.run(
                    [
                        "bash", "-c",
                        f'eval "$(sed -n "/^_scrub_path()/,/^}}/p" "{sh}")"; '
                        '_scrub_path "/HOME/AliceCase/x C:\\USERS\\BobCase\\y /ROOT/z /rootfs-wine"',
                    ],
                    capture_output=True, text=True, env=_clean_env(), timeout=15,
                )
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertNotIn("AliceCase", r.stdout)
                self.assertNotIn("BobCase", r.stdout)
                self.assertIn("/rootfs-wine", r.stdout)

            # Verify 0o555 results dir and 0o000 unreadable bundle fail closed under HOME=/nonexistent
            ro_res = root / "ro_results"
            ro_res.mkdir(mode=0o555)
            unr_bundle = root / "bundle_000"
            unr_bundle.write_text("x", encoding="utf-8")
            os.chmod(unr_bundle, 0o000)
            try:
                r1 = subprocess.run(
                    ["bash", str(rw), "--test", "boot", "--bundle", str(unr_bundle), "--results", str(ro_res)],
                    capture_output=True, text=True, env=_clean_env(), timeout=20,
                )
                self.assertNotEqual(r1.returncode, 0)
            finally:
                os.chmod(ro_res, 0o755)
                os.chmod(unr_bundle, 0o644)


if __name__ == "__main__":
    unittest.main()
