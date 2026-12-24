#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline unit tests for opt-in --with-gpu-sysext wiring in build-image.sh.

Zero sudo, zero QEMU, zero image rebuilds.
Exits 77 (SKIP) if mke2fs/debugfs are unavailable on the host when running the
ext4 .raw verification and staging tests.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SYSIMG_DIR = HERE.parent
ROOT = SYSIMG_DIR.parent.parent
BUILD_IMAGE = SYSIMG_DIR / "build-image.sh"
BUILD_SYSEXT = ROOT / "kernel" / "sysext" / "build-gpu-sysext.py"
VERIFY_SYSEXT = ROOT / "kernel" / "sysext" / "verify-gpu-sysext.py"
REQUIRED_MODULES = ("nvidia", "nvidia-modeset", "nvidia-drm", "nvidia-uvm")


def _has_e2fs_tools() -> bool:
    if os.environ.get("WCOS_SYSEXT_FORCE_NO_E2FS") == "1":
        return False
    for name in ("mke2fs", "debugfs"):
        found = shutil.which(name)
        if not found:
            for sbin in ("/usr/sbin", "/sbin"):
                cand = Path(sbin) / name
                if cand.is_file() and os.access(cand, os.X_OK):
                    found = str(cand)
                    break
        if not found:
            return False
    return True


HAS_E2FS = _has_e2fs_tools()


def _make_fake_modules_dir(base: Path) -> Path:
    mod_dir = base / "fake-mods"
    mod_dir.mkdir(parents=True, exist_ok=True)
    for name in REQUIRED_MODULES:
        (mod_dir / f"{name}.ko").write_bytes(b"\x7fELF" + name.encode("ascii") + b"\x00" * 32)
    return mod_dir


class TestBuildImageGpuSysext(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-build-image-sysext-"))
        self.fake_kernel = self.tmp / "bzImage-fake"
        self.fake_kernel.write_bytes(b"fake-bzimage")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_build_image(self, *args: str, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["KERNEL"] = str(self.fake_kernel)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["bash", str(BUILD_IMAGE), *args],
            capture_output=True,
            text=True,
            env=env,
        )

    def _build_test_raw(self, krelease: str = "7.3.9") -> tuple[Path, Path, Path, str]:
        mod_dir = _make_fake_modules_dir(self.tmp)
        symvers = self.tmp / "Module.symvers"
        symvers.write_text("0x12345678\tprintk\tvmlinux\tEXPORT_SYMBOL\n", encoding="utf-8")
        abi_sha = hashlib.sha256(symvers.read_bytes()).hexdigest()
        abi_digest_file = self.tmp / "MODULES_ABI.sha256"
        abi_digest_file.write_text(f"{abi_sha}\n", encoding="utf-8")
        out_dir = self.tmp / "sysext-out"
        out_dir.mkdir(parents=True, exist_ok=True)
        res = subprocess.run(
            [
                sys.executable,
                str(BUILD_SYSEXT),
                "--branch",
                "nvidia-open",
                "--driver-version",
                "570.124",
                "--kernel-release",
                krelease,
                "--abi-file",
                str(symvers),
                "--modules-dir",
                str(mod_dir),
                "--output-dir",
                str(out_dir),
                "--format",
                "ext4",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        raws = sorted(out_dir.glob("*.raw"))
        self.assertEqual(len(raws), 1, msg=f"expected 1 .raw in {out_dir}, got {raws}")
        return raws[0], symvers, abi_digest_file, abi_sha

    def test_bash_syntax_and_help(self) -> None:
        syn = subprocess.run(["bash", "-n", str(BUILD_IMAGE)], capture_output=True, text=True)
        self.assertEqual(syn.returncode, 0, msg=syn.stderr)

        res = self._run_build_image("--help")
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("--with-gpu-sysext", res.stdout)
        self.assertIn("--gpu-sysext-krelease", res.stdout)
        self.assertIn("--gpu-sysext-abi-file", res.stdout)
        self.assertIn("--dry-run", res.stdout)

    def test_static_wiring_order_and_systemd_enable(self) -> None:
        src = BUILD_IMAGE.read_text(encoding="utf-8")
        self.assertIn('verify-gpu-sysext.py', src)
        self.assertIn('verify_gpu_sysext "$GPU_SYSEXT"', src)
        self.assertLess(
            src.index('verify_gpu_sysext "$GPU_SYSEXT"'),
            src.index("sudo mmdebstrap"),
            "GPU sysext verification must run before sudo mmdebstrap",
        )
        self.assertIn('$DIR/var/lib/extensions', src)
        self.assertIn('sudo chroot "$DIR" systemctl enable systemd-sysext.service', src)

    def test_dry_run_without_sysext(self) -> None:
        res = self._run_build_image("--dry-run")
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("BUILD-IMAGE-DRY-RUN:", res.stdout)
        self.assertIn("gpu_sysext=none", res.stdout)

    def test_invalid_cli_arguments_rejected(self) -> None:
        bad_missing = self._run_build_image("--with-gpu-sysext", str(self.tmp / "missing.raw"), "--dry-run")
        self.assertEqual(bad_missing.returncode, 2)

        not_raw = self.tmp / "not-a-raw.img"
        not_raw.write_bytes(b"abc")
        bad_ext = self._run_build_image("--with-gpu-sysext", str(not_raw), "--dry-run")
        self.assertEqual(bad_ext.returncode, 2)

        bad_flag = self._run_build_image("--unknown-flag")
        self.assertEqual(bad_flag.returncode, 2)

        bad_stage = self._run_build_image("--stage-sysext-only", str(self.tmp))
        self.assertEqual(bad_stage.returncode, 2)

    @unittest.skipUnless(HAS_E2FS, "mke2fs/debugfs not installed")
    def test_dry_run_with_verified_gpu_sysext(self) -> None:
        raw, symvers, abi_digest_file, _abi_sha = self._build_test_raw(krelease="7.3.9")

        # 1) Using MODULES_ABI.sha256 digest file
        res1 = self._run_build_image(
            "--with-gpu-sysext",
            str(raw),
            "--gpu-sysext-krelease",
            "7.3.9",
            "--gpu-sysext-abi-file",
            str(abi_digest_file),
            "--dry-run",
        )
        self.assertEqual(res1.returncode, 0, msg=res1.stdout + res1.stderr)
        self.assertIn("VERIFY-GPU-SYSEXT: status=PASS", res1.stdout)
        self.assertIn(f"gpu_sysext_dest=/var/lib/extensions/{raw.name}", res1.stdout)
        self.assertIn("gpu_sysext_unit=systemd-sysext.service", res1.stdout)

        # 2) Using raw Module.symvers file directly
        res2 = self._run_build_image(
            "--with-gpu-sysext",
            str(raw),
            "--gpu-sysext-krelease",
            "7.3.9",
            "--gpu-sysext-abi-file",
            str(symvers),
            "--dry-run",
        )
        self.assertEqual(res2.returncode, 0, msg=res2.stdout + res2.stderr)
        self.assertIn("VERIFY-GPU-SYSEXT: status=PASS", res2.stdout)

    @unittest.skipUnless(HAS_E2FS, "mke2fs/debugfs not installed")
    def test_stage_sysext_only_stages_raw_and_enables_unit(self) -> None:
        raw, _symvers, _abi_digest_file, abi_sha = self._build_test_raw(krelease="7.3.9")
        fake_root = self.tmp / "rootfs"
        fake_root.mkdir()

        res = self._run_build_image(
            "--with-gpu-sysext",
            str(raw),
            "--gpu-sysext-krelease",
            "7.3.9",
            "--gpu-sysext-abi-sha256",
            abi_sha,
            "--stage-sysext-only",
            str(fake_root),
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("VERIFY-GPU-SYSEXT: status=PASS", res.stdout)
        self.assertIn("STAGE-GPU-SYSEXT:", res.stdout)

        staged_raw = fake_root / "var" / "lib" / "extensions" / raw.name
        self.assertTrue(staged_raw.is_file())
        self.assertEqual(
            hashlib.sha256(staged_raw.read_bytes()).hexdigest(),
            hashlib.sha256(raw.read_bytes()).hexdigest(),
        )
        self.assertEqual(stat.S_IMODE(staged_raw.stat().st_mode), 0o644)

        wants_link = (
            fake_root / "etc" / "systemd" / "system" / "sysinit.target.wants" / "systemd-sysext.service"
        )
        self.assertTrue(wants_link.is_symlink())
        self.assertEqual(os.readlink(wants_link), "/usr/lib/systemd/system/systemd-sysext.service")

    @unittest.skipUnless(HAS_E2FS, "mke2fs/debugfs not installed")
    def test_mismatched_krelease_or_abi_fails_before_staging(self) -> None:
        raw, _symvers, _abi_digest_file, abi_sha = self._build_test_raw(krelease="7.3.9")
        fake_root = self.tmp / "rootfs-fail"
        fake_root.mkdir()

        bad_kver = self._run_build_image(
            "--with-gpu-sysext",
            str(raw),
            "--gpu-sysext-krelease",
            "7.3.10",
            "--gpu-sysext-abi-sha256",
            abi_sha,
            "--stage-sysext-only",
            str(fake_root),
        )
        self.assertNotEqual(bad_kver.returncode, 0)
        self.assertFalse((fake_root / "var" / "lib" / "extensions" / raw.name).exists())

        bad_abi = self._run_build_image(
            "--with-gpu-sysext",
            str(raw),
            "--gpu-sysext-krelease",
            "7.3.9",
            "--gpu-sysext-abi-sha256",
            "0" * 64,
            "--stage-sysext-only",
            str(fake_root),
        )
        self.assertNotEqual(bad_abi.returncode, 0)
        self.assertFalse((fake_root / "var" / "lib" / "extensions" / raw.name).exists())


class TestBuildImagePreflight(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-build-image-preflight-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_missing_tools_named_before_any_change(self) -> None:
        # Private copy with no sudo on PATH: even a broken check could not build or touch the real work/.
        img = self.tmp / "kernel" / "systemd-image"
        img.mkdir(parents=True)
        script = Path(shutil.copy(BUILD_IMAGE, img / "build-image.sh"))
        kernel = self.tmp / "bzImage-fake"
        kernel.write_bytes(b"fake-bzimage")
        bindir = self.tmp / "bin"
        bindir.mkdir()
        for tool in ("dirname", "cat", "python3"):
            (bindir / tool).symlink_to(shutil.which(tool))
        r = subprocess.run([shutil.which("bash"), str(script)], env={"PATH": str(bindir), "KERNEL": str(kernel)},
                           capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 1, msg=r.stdout + r.stderr)
        line = next((x for x in r.stderr.splitlines() if x.startswith("error: missing image build tools")), "")
        for tool in ("sudo", "mmdebstrap", "truncate", "dd"):
            self.assertIn(tool, line.split(), msg=r.stderr)
        self.assertNotIn("python3", line.split())
        self.assertFalse((img / "work").exists())

    def test_cached_root_folder_needs_root_owner_and_setuid(self) -> None:
        text = BUILD_IMAGE.read_text(encoding="utf-8")
        func = next(x for x in text.splitlines() if x.startswith("rootfs_perms_ok()"))
        self.assertLess(text.index('! rootfs_perms_ok "$DIR"'), text.index("sudo mmdebstrap --mode=root"))

        def check(stat_output: str) -> int:
            # stand-in for stat, so the test needs neither root nor a real root folder
            code = f"stat() {{ echo '{stat_output}'; }}\n{func}\nrootfs_perms_ok /x"
            return subprocess.run(["bash", "-c", code], check=False).returncode

        self.assertEqual(check("0 4755"), 0)
        self.assertNotEqual(check("1000 4755"), 0)
        self.assertNotEqual(check("0 755"), 0)
        self.assertNotEqual(check("1000 755"), 0)
        self.assertNotEqual(check(""), 0)


def main() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    total = result.testsRun
    skipped = len(result.skipped)
    failed = len(result.failures) + len(result.errors)
    passed = total - failed - skipped
    if failed == 0 and skipped > 0:
        print(f"test_build_image_sysext: SKIP ({passed} passed, {skipped} skipped: missing mke2fs/debugfs)")
        return 77
    print(f"test_build_image_sysext: {passed} passed, {failed} failed")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
