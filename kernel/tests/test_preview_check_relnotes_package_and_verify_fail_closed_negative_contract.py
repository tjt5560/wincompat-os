#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
  - kernel/preview/check_test_only.py
  - kernel/preview/generate-release-notes.sh
  - kernel/preview/package-vm-preview.sh
  - kernel/preview/verify-preview-release.sh
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CHECK_TEST_ONLY = REPO_ROOT / "kernel" / "preview" / "check_test_only.py"
GEN_RELNOTES = REPO_ROOT / "kernel" / "preview" / "generate-release-notes.sh"
PKG_PREVIEW = REPO_ROOT / "kernel" / "preview" / "package-vm-preview.sh"
VERIFY_RELEASE = REPO_ROOT / "kernel" / "preview" / "verify-preview-release.sh"
MIB = 1 << 20


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
        "LANG": "C",
    }
    if extra:
        env.update(extra)
    return env


def _run(cmd: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        env=_clean_env(extra_env),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _write_gpt_ext4_image(
    dest: Path,
    *,
    part_name: str = "root-x86-64",
    fs_label: str = "WCOS-ROOT",
    start_lba: int = 2048,
    end_lba: int = 4095,
    valid_ext4_magic: bool = True,
) -> None:
    """Create a small sparse raw image with a GPT header and ext4 superblock."""
    total_size = (start_lba * 512) + 4096
    buf = bytearray(total_size)
    # GPT header at LBA 1 (offset 512)
    buf[512:520] = b"EFI PART"
    struct.pack_into("<QII", buf, 512 + 72, 2, 1, 128)  # lba=2, count=1, size=128
    # Partition entry 0 at LBA 2 (offset 1024)
    entry_off = 1024
    struct.pack_into("<QQ", buf, entry_off + 32, start_lba, end_lba)
    encoded_name = part_name.encode("utf-16-le")
    buf[entry_off + 56 : entry_off + 56 + len(encoded_name)] = encoded_name
    # Ext4 superblock at start_lba * 512 + 1024
    sb_off = start_lba * 512 + 1024
    if valid_ext4_magic:
        buf[sb_off + 56 : sb_off + 58] = b"\x53\xef"
    raw_lbl = fs_label.encode("ascii")[:16]
    buf[sb_off + 120 : sb_off + 120 + len(raw_lbl)] = raw_lbl
    dest.write_bytes(buf)


class TestPreviewScriptsFailClosedContract(unittest.TestCase):
    def setUp(self) -> None:
        self.assertNotEqual(os.geteuid(), 0, "Contract test must run non-root")

    def test_syntax_and_help_for_shell_scripts(self) -> None:
        for script in (GEN_RELNOTES, PKG_PREVIEW, VERIFY_RELEASE):
            syn = _run(["bash", "-n", str(script)])
            self.assertEqual(syn.returncode, 0, f"bash -n failed for {script}: {syn.stderr}")
            hlp = _run(["bash", str(script), "--help"])
            self.assertEqual(hlp.returncode, 0, f"--help failed for {script}: {hlp.stderr}")

    def test_check_test_only_fail_closed_and_positive(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-cto-neg-") as td:
            root = Path(td)
            standin = root / "standin.img"
            standin.write_bytes(b"not-a-gpt-image")

            # Missing args, missing file, directory, symlink, symlinked ancestor, non-dir ancestor, FIFO, unreadable, traversal, /proc, ctrl char
            self.assertEqual(_run([sys.executable, str(CHECK_TEST_ONLY)]).returncode, 2)
            self.assertEqual(_run([sys.executable, str(CHECK_TEST_ONLY), str(root / "missing.img")]).returncode, 2)
            self.assertEqual(_run([sys.executable, str(CHECK_TEST_ONLY), str(root)]).returncode, 2)

            sym_img = root / "sym.img"
            sym_img.symlink_to(standin)
            self.assertEqual(_run([sys.executable, str(CHECK_TEST_ONLY), str(sym_img)]).returncode, 2)

            real_sub = root / "sub"
            real_sub.mkdir()
            (real_sub / "a.img").write_bytes(b"abc")
            sym_sub = root / "sym_sub"
            sym_sub.symlink_to(real_sub)
            self.assertEqual(_run([sys.executable, str(CHECK_TEST_ONLY), str(sym_sub / "a.img")]).returncode, 2)

            self.assertEqual(_run([sys.executable, str(CHECK_TEST_ONLY), str(standin / "child.img")]).returncode, 2)

            fifo_img = root / "img.fifo"
            os.mkfifo(fifo_img)
            self.assertEqual(_run([sys.executable, str(CHECK_TEST_ONLY), str(fifo_img)]).returncode, 2)

            unreadable = root / "no_read.img"
            unreadable.write_bytes(b"abc")
            unreadable.chmod(0o000)
            try:
                self.assertEqual(_run([sys.executable, str(CHECK_TEST_ONLY), str(unreadable)]).returncode, 2)
            finally:
                unreadable.chmod(0o600)

            self.assertEqual(_run([sys.executable, str(CHECK_TEST_ONLY), str(root) + "/../etc/passwd"]).returncode, 2)
            self.assertEqual(_run([sys.executable, str(CHECK_TEST_ONLY), "/proc/self/cmdline"]).returncode, 2)
            self.assertEqual(_run([sys.executable, str(CHECK_TEST_ONLY), "bad\npath.img"]).returncode, 2)

            # Truncated GPT, corrupt end_lba < start_lba, missing root partition, non-ext4 root
            trunc_gpt = root / "trunc.img"
            trunc_gpt.write_bytes(b"\x00" * 512 + b"EFI PART" + b"\x00" * 10)
            self.assertEqual(_run([sys.executable, str(CHECK_TEST_ONLY), str(trunc_gpt)]).returncode, 2)

            bad_lba = root / "bad_lba.img"
            _write_gpt_ext4_image(bad_lba, start_lba=2048, end_lba=1024)
            self.assertEqual(_run([sys.executable, str(CHECK_TEST_ONLY), str(bad_lba)]).returncode, 2)

            no_root = root / "no_root.img"
            _write_gpt_ext4_image(no_root, part_name="other-part")
            self.assertEqual(_run([sys.executable, str(CHECK_TEST_ONLY), str(no_root)]).returncode, 2)

            no_ext4 = root / "no_ext4.img"
            _write_gpt_ext4_image(no_ext4, valid_ext4_magic=False)
            self.assertEqual(_run([sys.executable, str(CHECK_TEST_ONLY), str(no_ext4)]).returncode, 2)

            # Marked test-only refuses with rc=1
            test_only = root / "desktop.img"
            _write_gpt_ext4_image(test_only, fs_label="WCOS-TEST-ONLY")
            self.assertEqual(_run([sys.executable, str(CHECK_TEST_ONLY), str(test_only)]).returncode, 1)

            # Positive: stand-in and normal WCOS-ROOT image pass with rc=0
            self.assertEqual(_run([sys.executable, str(CHECK_TEST_ONLY), str(standin)]).returncode, 0)
            good_img = root / "good.img"
            _write_gpt_ext4_image(good_img, fs_label="WCOS-ROOT")
            self.assertEqual(_run([sys.executable, str(CHECK_TEST_ONLY), str(good_img)]).returncode, 0)

    def test_generate_release_notes_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-rn-neg-") as td:
            root = Path(td)
            plain_file = root / "plain.txt"
            plain_file.write_text("x", encoding="utf-8")
            fake_arc = root / "demo.tar.gz"
            fake_arc.write_bytes(b"not-a-tar")

            # Missing args, unknown option, missing --output value
            self.assertEqual(_run(["bash", str(GEN_RELNOTES)]).returncode, 2)
            self.assertEqual(_run(["bash", str(GEN_RELNOTES), "--bogus"]).returncode, 2)
            self.assertEqual(_run(["bash", str(GEN_RELNOTES), "--output"]).returncode, 2)

            # Bad --output targets: directory, symlink, non-dir ancestor, traversal, /proc, read-only parent
            self.assertEqual(_run(["bash", str(GEN_RELNOTES), "--output", str(root), str(fake_arc)]).returncode, 2)
            sym_out = root / "sym_out.md"
            sym_out.symlink_to(plain_file)
            self.assertEqual(_run(["bash", str(GEN_RELNOTES), "--output", str(sym_out), str(fake_arc)]).returncode, 2)
            self.assertEqual(
                _run(["bash", str(GEN_RELNOTES), "--output", str(plain_file / "out.md"), str(fake_arc)]).returncode,
                2,
            )
            self.assertEqual(
                _run(["bash", str(GEN_RELNOTES), "--output", str(root) + "/../escape.md", str(fake_arc)]).returncode,
                2,
            )
            self.assertEqual(
                _run(["bash", str(GEN_RELNOTES), "--output", "/proc/self/fd/1", str(fake_arc)]).returncode,
                2,
            )
            ro_dir = root / "ro_out"
            ro_dir.mkdir()
            ro_dir.chmod(0o500)
            try:
                self.assertEqual(
                    _run(["bash", str(GEN_RELNOTES), "--output", str(ro_dir / "notes.md"), str(fake_arc)]).returncode,
                    2,
                )
            finally:
                ro_dir.chmod(0o700)

            # Bad archive inputs: missing, symlink, FIFO, non-dir ancestor, unreadable, missing/symlink/mismatched sidecar, bad TMPDIR
            self.assertNotEqual(_run(["bash", str(GEN_RELNOTES), str(root / "missing.tar.gz")]).returncode, 0)
            sym_arc = root / "sym.tar.gz"
            sym_arc.symlink_to(fake_arc)
            self.assertEqual(_run(["bash", str(GEN_RELNOTES), str(sym_arc)]).returncode, 2)
            fifo_arc = root / "arc.fifo"
            os.mkfifo(fifo_arc)
            self.assertEqual(_run(["bash", str(GEN_RELNOTES), str(fifo_arc)]).returncode, 2)
            self.assertEqual(_run(["bash", str(GEN_RELNOTES), str(plain_file / "a.tar.gz")]).returncode, 2)

            unreadable_arc = root / "unreadable.tar.gz"
            unreadable_arc.write_bytes(b"abc")
            unreadable_arc.chmod(0o000)
            try:
                self.assertEqual(_run(["bash", str(GEN_RELNOTES), str(unreadable_arc)]).returncode, 2)
            finally:
                unreadable_arc.chmod(0o600)

            # Missing sidecar -> rc=1; symlink sidecar -> rc=2; bad checksum sidecar -> rc=1
            self.assertEqual(_run(["bash", str(GEN_RELNOTES), str(fake_arc)]).returncode, 1)
            sidecar = Path(str(fake_arc) + ".sha256")
            sidecar.symlink_to(plain_file)
            self.assertEqual(_run(["bash", str(GEN_RELNOTES), str(fake_arc)]).returncode, 2)
            sidecar.unlink()
            sidecar.write_text("0" * 64 + "  demo.tar.gz\n", encoding="utf-8")
            self.assertEqual(_run(["bash", str(GEN_RELNOTES), str(fake_arc)]).returncode, 1)

            # Unsafe TMPDIR
            self.assertEqual(
                _run(["bash", str(GEN_RELNOTES), str(fake_arc)], extra_env={"TMPDIR": "/proc/self"}).returncode,
                2,
            )

    def test_package_vm_preview_fail_closed_and_dry_run(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-pkg-neg-") as td:
            root = Path(td)
            out_dir = root / "out"
            out_dir.mkdir()
            standin = root / "standin.img"
            standin.write_bytes(b"standin")
            plain_file = root / "not_a_dir"
            plain_file.write_text("x", encoding="utf-8")

            # Unknown option, bad variant, bad compress, bad version, bad ABI sha256, bad SOURCE_DATE_EPOCH, bad TMPDIR
            self.assertEqual(_run(["bash", str(PKG_PREVIEW), "--bogus"]).returncode, 2)
            self.assertEqual(
                _run(["bash", str(PKG_PREVIEW), "--dry-run", "--variant", "bogus", "--image", str(standin), "--out-dir", str(out_dir)]).returncode,
                2,
            )
            self.assertEqual(
                _run(["bash", str(PKG_PREVIEW), "--dry-run", "--compress", "lz4", "--image", str(standin), "--out-dir", str(out_dir)]).returncode,
                2,
            )
            self.assertEqual(
                _run(["bash", str(PKG_PREVIEW), "--dry-run", "--version", "../evil", "--image", str(standin), "--out-dir", str(out_dir)]).returncode,
                2,
            )
            self.assertEqual(
                _run(["bash", str(PKG_PREVIEW), "--dry-run", "--gpu-sysext-abi-sha256", "not-hex", "--image", str(standin), "--out-dir", str(out_dir)]).returncode,
                2,
            )
            self.assertEqual(
                _run(
                    ["bash", str(PKG_PREVIEW), "--dry-run", "--image", str(standin), "--out-dir", str(out_dir)],
                    extra_env={"SOURCE_DATE_EPOCH": "not-an-int"},
                ).returncode,
                2,
            )
            self.assertEqual(
                _run(
                    ["bash", str(PKG_PREVIEW), "--dry-run", "--image", str(standin), "--out-dir", str(out_dir)],
                    extra_env={"TMPDIR": "/dev/shm/../../etc"},
                ).returncode,
                2,
            )

            # Bad --out-dir: root '/', existing regular file, non-dir ancestor, symlink, read-only dir
            self.assertEqual(
                _run(["bash", str(PKG_PREVIEW), "--dry-run", "--image", str(standin), "--out-dir", "/"]).returncode,
                2,
            )
            self.assertEqual(
                _run(["bash", str(PKG_PREVIEW), "--dry-run", "--image", str(standin), "--out-dir", str(plain_file)]).returncode,
                2,
            )
            self.assertEqual(
                _run(["bash", str(PKG_PREVIEW), "--dry-run", "--image", str(standin), "--out-dir", str(plain_file / "sub")]).returncode,
                2,
            )
            sym_out = root / "sym_out"
            sym_out.symlink_to(out_dir)
            self.assertEqual(
                _run(["bash", str(PKG_PREVIEW), "--dry-run", "--image", str(standin), "--out-dir", str(sym_out)]).returncode,
                2,
            )
            ro_out = root / "ro_out"
            ro_out.mkdir()
            ro_out.chmod(0o500)
            try:
                self.assertEqual(
                    _run(["bash", str(PKG_PREVIEW), "--raw", "--no-tar", "--image", str(standin), "--out-dir", str(ro_out)]).returncode,
                    2,
                )
            finally:
                ro_out.chmod(0o700)

            # Test-only image refused even in --dry-run
            test_only = root / "desktop.img"
            _write_gpt_ext4_image(test_only, fs_label="WCOS-TEST-ONLY")
            self.assertEqual(
                _run(["bash", str(PKG_PREVIEW), "--dry-run", "--image", str(test_only), "--out-dir", str(out_dir)]).returncode,
                1,
            )

            # --verify on missing dir, regular file, symlink, incomplete dir
            self.assertNotEqual(_run(["bash", str(PKG_PREVIEW), "--verify", str(root / "no_bundle")]).returncode, 0)
            self.assertNotEqual(_run(["bash", str(PKG_PREVIEW), "--verify", str(plain_file)]).returncode, 0)
            self.assertEqual(_run(["bash", str(PKG_PREVIEW), "--verify", str(sym_out)]).returncode, 2)
            self.assertNotEqual(_run(["bash", str(PKG_PREVIEW), "--verify", str(out_dir)]).returncode, 0)

            # Positive offline --dry-run with stand-in image & temp out-dir
            ok = _run(["bash", str(PKG_PREVIEW), "--dry-run", "--raw", "--no-tar", "--image", str(standin), "--out-dir", str(out_dir)])
            self.assertEqual(ok.returncode, 0, ok.stderr)

    def test_verify_preview_release_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-vpr-neg-") as td:
            root = Path(td)
            plain_file = root / "plain.txt"
            plain_file.write_text("x", encoding="utf-8")
            abi_file = root / "abi.sha256"
            abi_file.write_text("a" * 64 + "\n", encoding="utf-8")

            # Missing args, unknown flag, bad ABI sha256, conflicting ABI flags, unsafe ABI file, unsafe TMPDIR
            self.assertEqual(_run(["bash", str(VERIFY_RELEASE)]).returncode, 2)
            self.assertEqual(_run(["bash", str(VERIFY_RELEASE), "--bogus"]).returncode, 2)
            self.assertEqual(
                _run(["bash", str(VERIFY_RELEASE), "--expected-kernel-abi-sha256", "xyz", str(root)]).returncode,
                2,
            )
            self.assertEqual(
                _run(
                    [
                        "bash",
                        str(VERIFY_RELEASE),
                        "--expected-kernel-abi-file",
                        str(abi_file),
                        "--expected-kernel-abi-sha256",
                        "a" * 64,
                        str(root),
                    ]
                ).returncode,
                2,
            )
            sym_abi = root / "sym_abi"
            sym_abi.symlink_to(abi_file)
            self.assertEqual(
                _run(["bash", str(VERIFY_RELEASE), "--expected-kernel-abi-file", str(sym_abi), str(root)]).returncode,
                2,
            )
            self.assertEqual(
                _run(
                    ["bash", str(VERIFY_RELEASE), "--expected-kernel-abi-file", str(plain_file / "abi"), str(root)]
                ).returncode,
                2,
            )
            self.assertEqual(
                _run(["bash", str(VERIFY_RELEASE), str(root)], extra_env={"TMPDIR": "/sys/kernel"}).returncode,
                2,
            )

            # Symlink target & non-directory ancestor target
            bundle = root / "bundle"
            bundle.mkdir()
            sym_bundle = root / "sym_bundle"
            sym_bundle.symlink_to(bundle)
            self.assertEqual(_run(["bash", str(VERIFY_RELEASE), str(sym_bundle)]).returncode, 2)
            self.assertEqual(_run(["bash", str(VERIFY_RELEASE), str(plain_file / "bundle")]).returncode, 2)

            # Corrupt bundle with boolean format_version: true must fail closed
            (bundle / "README.md").write_text("# demo\n", encoding="utf-8")
            (bundle / "run-wcos-vm.sh").write_text("#!/usr/bin/env bash\necho ok\n", encoding="utf-8")
            (bundle / "run-wcos-vm.ps1").write_text("Write-Host ok\n", encoding="utf-8")
            img_bytes = b"fake-qcow2"
            (bundle / "wcos-systemd.qcow2").write_bytes(img_bytes)
            manifest = {
                "format_version": True,
                "variant": "systemd",
                "recommended_mem_mib": 2048,
                "preview_version": "0.1.0-preview",
                "kernel_version": "7.3.9-wcos",
                "built_at_utc": "2026-12-26T00:00:00Z",
                "features": ["systemd-uefi"],
                "packaged_image": {"name": "wcos-systemd.qcow2", "bytes": len(img_bytes)},
                "files": [
                    {
                        "name": "wcos-systemd.qcow2",
                        "bytes": len(img_bytes),
                        "sha256": hashlib.sha256(img_bytes).hexdigest(),
                    }
                ],
            }
            (bundle / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")
            sums_lines = []
            for fname in ("MANIFEST.json", "README.md", "run-wcos-vm.sh", "run-wcos-vm.ps1", "wcos-systemd.qcow2"):
                digest = hashlib.sha256((bundle / fname).read_bytes()).hexdigest()
                sums_lines.append(f"{digest}  {fname}\n")
            (bundle / "SHA256SUMS").write_text("".join(sums_lines), encoding="utf-8")

            bad_bool = _run(["bash", str(VERIFY_RELEASE), "--skip-launcher-check", str(bundle)])
            self.assertNotEqual(bad_bool.returncode, 0, "boolean format_version: true must fail closed")


if __name__ == "__main__":
    unittest.main()
