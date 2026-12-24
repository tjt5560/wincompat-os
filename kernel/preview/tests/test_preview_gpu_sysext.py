#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline unit tests for opt-in GPU systemd-sysext metadata & lockstep verification
in kernel/preview/package-vm-preview.sh and kernel/preview/verify-preview-release.sh.

Zero sudo, zero QEMU, zero image rebuilds.
Exits 77 (SKIP) when mke2fs/debugfs are unavailable on the host.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PREVIEW_DIR = HERE.parent
ROOT = PREVIEW_DIR.parent.parent
PKG_SCRIPT = PREVIEW_DIR / "package-vm-preview.sh"
VER_SCRIPT = PREVIEW_DIR / "verify-preview-release.sh"
BUILD_SYSEXT = ROOT / "kernel" / "sysext" / "build-gpu-sysext.py"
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
HAS_QEMU_IMG = shutil.which("qemu-img") is not None
FORMAT_ARGS = [] if HAS_QEMU_IMG else ["--raw"]


def _make_fake_modules_dir(base: Path) -> Path:
    mod_dir = base / "fake-mods"
    mod_dir.mkdir(parents=True, exist_ok=True)
    for name in REQUIRED_MODULES:
        (mod_dir / f"{name}.ko").write_bytes(b"\x7fELF" + name.encode("ascii") + b"\x00" * 32)
    return mod_dir


class TestPreviewGpuSysext(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-preview-sysext-"))
        self.dummy_img = self.tmp / "dummy.img"
        self.dummy_img.write_bytes(b"\x00" * (1024 * 1024))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _build_test_raw(self, krelease: str = "7.3.9") -> tuple[Path, Path, Path, str]:
        mod_dir = _make_fake_modules_dir(self.tmp)
        symvers = self.tmp / "Module.symvers"
        symvers.write_text("0xabcdef01\tprintk\tvmlinux\tEXPORT_SYMBOL\n", encoding="utf-8")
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
        self.assertEqual(len(raws), 1)
        return raws[0], symvers, abi_digest_file, abi_sha

    def test_bash_syntax_and_help(self) -> None:
        for script in (PKG_SCRIPT, VER_SCRIPT):
            syn = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
            self.assertEqual(syn.returncode, 0, msg=f"{script}: {syn.stderr}")

        pkg_help = subprocess.run(["bash", str(PKG_SCRIPT), "--help"], capture_output=True, text=True)
        self.assertEqual(pkg_help.returncode, 0, msg=pkg_help.stderr)
        self.assertIn("--gpu-sysext", pkg_help.stdout)
        self.assertIn("--dry-run", pkg_help.stdout)

        ver_help = subprocess.run(["bash", str(VER_SCRIPT), "--help"], capture_output=True, text=True)
        self.assertEqual(ver_help.returncode, 0, msg=ver_help.stderr)
        self.assertIn("--require-gpu-sysext", ver_help.stdout)
        self.assertIn("--expected-kernel-abi-file", ver_help.stdout)

    def test_dry_run_without_sysext(self) -> None:
        res = subprocess.run(
            [
                "bash",
                str(PKG_SCRIPT),
                "--variant",
                "systemd",
                "--image",
                str(self.dummy_img),
                "--out-dir",
                str(self.tmp / "out"),
                *FORMAT_ARGS,
                "--no-tar",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("PACKAGE-VM-PREVIEW-DRY-RUN:", res.stdout)
        self.assertIn("gpu_sysext=none", res.stdout)
        self.assertFalse((self.tmp / "out").exists())

    def test_cli_rejects_bad_sysext_inputs(self) -> None:
        res_missing = subprocess.run(
            [
                "bash",
                str(PKG_SCRIPT),
                "--image",
                str(self.dummy_img),
                "--gpu-sysext",
                str(self.tmp / "missing.raw"),
                *FORMAT_ARGS,
                "--dry-run",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_missing.returncode, 2)

        not_raw = self.tmp / "bad.bin"
        not_raw.write_bytes(b"123")
        res_ext = subprocess.run(
            [
                "bash",
                str(PKG_SCRIPT),
                "--image",
                str(self.dummy_img),
                "--gpu-sysext",
                str(not_raw),
                *FORMAT_ARGS,
                "--dry-run",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_ext.returncode, 2)

    @unittest.skipUnless(HAS_E2FS, "mke2fs/debugfs not installed")
    def test_dry_run_with_verified_gpu_sysext_and_mismatch_rejection(self) -> None:
        raw, symvers, abi_digest_file, abi_sha = self._build_test_raw(krelease="7.3.9")

        ok_digest = subprocess.run(
            [
                "bash",
                str(PKG_SCRIPT),
                "--variant",
                "wine",
                "--image",
                str(self.dummy_img),
                "--gpu-sysext",
                str(raw),
                "--gpu-sysext-krelease",
                "7.3.9",
                "--gpu-sysext-abi-file",
                str(abi_digest_file),
                "--dry-run",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(ok_digest.returncode, 0, msg=ok_digest.stdout + ok_digest.stderr)
        self.assertIn(f"gpu_sysext={raw.name}", ok_digest.stdout)
        self.assertIn("gpu_sysext_branch=nvidia-open", ok_digest.stdout)
        self.assertIn("gpu_sysext_kernel_release=7.3.9", ok_digest.stdout)
        self.assertIn(f"gpu_sysext_abi_sha256={abi_sha}", ok_digest.stdout)

        ok_symvers = subprocess.run(
            [
                "bash",
                str(PKG_SCRIPT),
                "--image",
                str(self.dummy_img),
                "--gpu-sysext",
                str(raw),
                "--gpu-sysext-krelease",
                "7.3.9",
                "--gpu-sysext-abi-file",
                str(symvers),
                "--dry-run",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(ok_symvers.returncode, 0, msg=ok_symvers.stdout + ok_symvers.stderr)

        bad_krel = subprocess.run(
            [
                "bash",
                str(PKG_SCRIPT),
                "--image",
                str(self.dummy_img),
                "--gpu-sysext",
                str(raw),
                "--gpu-sysext-krelease",
                "7.3.10",
                "--gpu-sysext-abi-sha256",
                abi_sha,
                "--dry-run",
            ],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(bad_krel.returncode, 0)

        bad_abi = subprocess.run(
            [
                "bash",
                str(PKG_SCRIPT),
                "--image",
                str(self.dummy_img),
                "--gpu-sysext",
                str(raw),
                "--gpu-sysext-krelease",
                "7.3.9",
                "--gpu-sysext-abi-sha256",
                "0" * 64,
                "--dry-run",
            ],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(bad_abi.returncode, 0)

    @unittest.skipUnless(HAS_E2FS, "mke2fs/debugfs not installed")
    def test_end_to_end_package_and_verify_with_gpu_sysext_lockstep(self) -> None:
        raw, _symvers, abi_digest_file, abi_sha = self._build_test_raw(krelease="7.3.9")
        out_dir = self.tmp / "pkg-out"

        pkg = subprocess.run(
            [
                "bash",
                str(PKG_SCRIPT),
                "--variant",
                "systemd",
                "--image",
                str(self.dummy_img),
                "--out-dir",
                str(out_dir),
                "--version",
                "0.1.0-test",
                "--no-tar",
                "--gpu-sysext",
                str(raw),
                "--gpu-sysext-krelease",
                "7.3.9",
                "--gpu-sysext-abi-file",
                str(abi_digest_file),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(pkg.returncode, 0, msg=pkg.stdout + pkg.stderr)

        bundle_dir = out_dir / "wcos-vm-preview-systemd-0.1.0-test"
        manifest = json.loads((bundle_dir / "MANIFEST.json").read_text(encoding="utf-8"))
        self.assertIn("gpu-sysext", manifest["features"])
        self.assertEqual(manifest["gpu_sysext"]["name"], raw.name)
        self.assertEqual(manifest["gpu_sysext"]["kernel_release"], "7.3.9")
        self.assertEqual(manifest["gpu_sysext"]["kernel_abi_sha256"], abi_sha)

        # Positive verification with --require-gpu-sysext and --expected-kernel-abi-file
        ver_ok = subprocess.run(
            [
                "bash",
                str(VER_SCRIPT),
                "--skip-launcher-check",
                "--require-gpu-sysext",
                "--expected-kernel-abi-file",
                str(abi_digest_file),
                str(bundle_dir),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(ver_ok.returncode, 0, msg=ver_ok.stdout + ver_ok.stderr)
        self.assertIn(f"GPU sysext {raw.name} verified", ver_ok.stdout)

        # Negative verification: wrong expected ABI sha256 must fail
        ver_bad_abi = subprocess.run(
            [
                "bash",
                str(VER_SCRIPT),
                "--skip-launcher-check",
                "--require-gpu-sysext",
                "--expected-kernel-abi-sha256",
                "f" * 64,
                str(bundle_dir),
            ],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(ver_bad_abi.returncode, 0)

        # Negative verification: kernel_version vs gpu_sysext.kernel_release drift must fail
        manifest["kernel_version"] = "7.3.10"
        (bundle_dir / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        sums_lines = []
        for entry in sorted(bundle_dir.iterdir(), key=lambda p: p.name):
            if entry.is_file() and entry.name != "SHA256SUMS":
                digest = hashlib.sha256(entry.read_bytes()).hexdigest()
                sums_lines.append(f"{digest}  {entry.name}\n")
        (bundle_dir / "SHA256SUMS").write_text("".join(sums_lines), encoding="utf-8")

        ver_drift = subprocess.run(
            [
                "bash",
                str(VER_SCRIPT),
                "--skip-launcher-check",
                "--require-gpu-sysext",
                str(bundle_dir),
            ],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(ver_drift.returncode, 0)

    @unittest.skipUnless(HAS_QEMU_IMG, "qemu-img not installed")
    def test_require_gpu_sysext_fails_on_bundle_without_sysext(self) -> None:
        out_dir = self.tmp / "pkg-no-sysext"
        pkg = subprocess.run(
            [
                "bash",
                str(PKG_SCRIPT),
                "--variant",
                "systemd",
                "--image",
                str(self.dummy_img),
                "--out-dir",
                str(out_dir),
                "--version",
                "0.1.0-plain",
                "--no-tar",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(pkg.returncode, 0, msg=pkg.stdout + pkg.stderr)
        bundle_dir = out_dir / "wcos-vm-preview-systemd-0.1.0-plain"

        ver_default = subprocess.run(
            ["bash", str(VER_SCRIPT), "--skip-launcher-check", str(bundle_dir)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(ver_default.returncode, 0, msg=ver_default.stdout + ver_default.stderr)

        ver_req = subprocess.run(
            ["bash", str(VER_SCRIPT), "--skip-launcher-check", "--require-gpu-sysext", str(bundle_dir)],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(ver_req.returncode, 0)


def main() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestPreviewGpuSysext)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    total = result.testsRun
    skipped = len(result.skipped)
    failed = len(result.failures) + len(result.errors)
    passed = total - failed - skipped
    if failed == 0 and skipped > 0:
        print(f"test_preview_gpu_sysext: SKIP ({passed} passed, {skipped} skipped: missing host packaging tools)")
        return 77
    print(f"test_preview_gpu_sysext: {passed} passed, {failed} failed")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
