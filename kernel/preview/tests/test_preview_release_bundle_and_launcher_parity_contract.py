#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only VM preview release-bundle and Linux/Windows launcher parity contract
across kernel/preview/{run-wcos-vm.sh,run-wcos-vm.ps1,package-vm-preview.sh,
verify-preview-release.sh,generate-release-notes.sh,check_test_only.py,README.md}
in a clean non-.git archive (HOME=/nonexistent).
"""
from __future__ import annotations

import os
import py_compile
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid
import zlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
PREV = REPO / "kernel" / "preview"
ROOT_X86_64_TYPE = uuid.UUID("4f68bce3-e8cd-4db1-96e7-fbcaf984b709").bytes_le


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
    }


def _make_synthetic_gpt_ext4_image(path: Path, label: bytes) -> None:
    """Create a minimal GPT raw image with a single root-x86-64 ext4 superblock."""
    sector = 512
    part_start_lba = 2048
    part_end_lba = 4095
    total_lbas = 4160
    buf = bytearray(total_lbas * sector)

    # GPT entry 0 at LBA 2
    entry = bytearray(128)
    entry[0:16] = ROOT_X86_64_TYPE
    entry[16:32] = uuid.UUID("4f68bce3-0000-4000-8000-0000000000a1").bytes_le
    struct.pack_into("<QQQ", entry, 32, part_start_lba, part_end_lba, 0)
    name_u16 = "root-x86-64".encode("utf-16-le")
    entry[56 : 56 + len(name_u16)] = name_u16
    entries = bytes(entry) + b"\x00" * (127 * 128)
    buf[2 * sector : 2 * sector + len(entries)] = entries

    # GPT header at LBA 1
    hdr = bytearray(92)
    hdr[0:8] = b"EFI PART"
    struct.pack_into("<II", hdr, 8, 0x00010000, 92)
    struct.pack_into("<QQQQ", hdr, 24, 1, total_lbas - 1, 34, total_lbas - 34)
    hdr[56:72] = uuid.UUID("11111111-2222-3333-4444-555555555555").bytes_le
    struct.pack_into("<QIII", hdr, 72, 2, 128, 128, zlib.crc32(entries) & 0xFFFFFFFF)
    struct.pack_into("<I", hdr, 16, zlib.crc32(hdr) & 0xFFFFFFFF)
    buf[sector : sector + 92] = hdr

    # Minimal ext4 superblock at partition offset + 1024
    sb_off = part_start_lba * sector + 1024
    struct.pack_into("<H", buf, sb_off + 0x38, 0xEF53)  # ext4 magic
    buf[sb_off + 0x78 : sb_off + 0x78 + len(label)] = label[:16]
    path.write_bytes(buf)


class TestPreviewReleaseBundleAndLauncherParity(unittest.TestCase):
    def test_spdx_syntax_and_safe_shell_hygiene(self) -> None:
        sh_files = [
            PREV / "run-wcos-vm.sh",
            PREV / "package-vm-preview.sh",
            PREV / "verify-preview-release.sh",
            PREV / "generate-release-notes.sh",
        ]
        ps_file = PREV / "run-wcos-vm.ps1"
        py_file = PREV / "check_test_only.py"

        for p in (*sh_files, ps_file, py_file):
            txt = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:300], str(p))

        for sh in sh_files:
            txt = sh.read_text(encoding="utf-8")
            self.assertIn("set -euo pipefail", txt, str(sh))
            bad_sed = re.findall(r"s#[^'\n]*(?:Users|home|root)[^'\n]*#g'", txt)
            self.assertEqual(bad_sed, [], f"{sh.name}: case-sensitive sed PII rule: {bad_sed}")
            r = subprocess.run(["bash", "-n", str(sh)], capture_output=True, text=True, env=_clean_env(), timeout=15)
            self.assertEqual(r.returncode, 0, f"{sh.name}: {r.stderr}")

        ps_txt = ps_file.read_text(encoding="utf-8")
        self.assertIn("Set-StrictMode -Version Latest", ps_txt)
        self.assertIn('$ErrorActionPreference = "Stop"', ps_txt)

        py_compile.compile(str(py_file), doraise=True)

    def test_linux_sh_and_windows_ps1_launcher_flag_and_offline_parity(self) -> None:
        sh_txt = (PREV / "run-wcos-vm.sh").read_text(encoding="utf-8")
        ps_txt = (PREV / "run-wcos-vm.ps1").read_text(encoding="utf-8")

        # Offline-by-default network isolation in BOTH launchers
        self.assertIn("-nic none", sh_txt)
        self.assertRegex(ps_txt, r'"-nic",\s*"none"')

        # Machine, watchdog, reboot, SMP, and Wine vs standard RAM parity
        self.assertIn('q35,accel=$ACCEL', sh_txt)
        self.assertRegex(ps_txt, r'"-machine",\s*"q35"')
        self.assertIn("i6300esb", sh_txt)
        self.assertIn("i6300esb", ps_txt)
        self.assertIn("-no-reboot", sh_txt)
        self.assertIn("-no-reboot", ps_txt)
        self.assertIn('SMP="${QEMU_SMP:-4}"', sh_txt)
        self.assertIn("[int]$Smp = 4", ps_txt)
        self.assertIn('MEM="3G"', sh_txt)
        self.assertIn('MEM="2G"', sh_txt)
        self.assertIn("3072", ps_txt)
        self.assertIn("2048", ps_txt)

        # CLI flag parity pairs (sh flag, ps1 param)
        for sh_flag, ps_param in (
            ("--check", "$Check"),
            ("--persist", "$Persist"),
            ("--serial-log", "$SerialLog"),
            ("--mem", "$Mem"),
            ("--smp", "$Smp"),
            ("--accel", "$Accel"),
            ("--timeout", "$Timeout"),
            ("--keep-reboot", "$KeepReboot"),
            ("--skip-verify", "$NoVerify"),
        ):
            self.assertIn(sh_flag, sh_txt, f"run-wcos-vm.sh missing {sh_flag}")
            self.assertIn(ps_param, ps_txt, f"run-wcos-vm.ps1 missing {ps_param}")

        # SHA256SUMS manifest verification in both launchers
        self.assertIn("SHA256SUMS", sh_txt)
        self.assertIn("SHA256SUMS", ps_txt)

    def test_strict_release_test_only_guard_and_readme_in_clean_archive(self) -> None:
        pkg_txt = (PREV / "package-vm-preview.sh").read_text(encoding="utf-8")
        ver_txt = (PREV / "verify-preview-release.sh").read_text(encoding="utf-8")
        notes_txt = (PREV / "generate-release-notes.sh").read_text(encoding="utf-8")
        readme_txt = (PREV / "README.md").read_text(encoding="utf-8")

        self.assertIn("check_test_only", pkg_txt)
        self.assertIn("SHA256SUMS", pkg_txt)
        self.assertIn("check_test_only", ver_txt)
        self.assertIn("--strict-release", ver_txt)
        self.assertIn("SHA256SUMS", ver_txt)
        self.assertIn("--strict-release", notes_txt)

        for doc_token in (
            "run-wcos-vm.sh",
            "run-wcos-vm.ps1",
            "package-vm-preview.sh",
            "verify-preview-release.sh",
            "generate-release-notes.sh",
            "--strict-release",
            "SHA256SUMS",
        ):
            self.assertIn(doc_token, readme_txt, f"kernel/preview/README.md missing {doc_token}")

        # Run check_test_only.py in a clean non-.git archive with HOME=/nonexistent
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch = root / "archive"
            (arch / "kernel" / "preview").mkdir(parents=True)
            self.assertFalse((arch / ".git").exists())

            cto = arch / "kernel" / "preview" / "check_test_only.py"
            shutil.copy2(PREV / "check_test_only.py", cto)

            clean_img = root / "clean.img"
            _make_synthetic_gpt_ext4_image(clean_img, b"wcos-root")
            r_ok = subprocess.run(
                [sys.executable, str(cto), str(clean_img)],
                capture_output=True, text=True, env=_clean_env(), timeout=15,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)

            bad_img = root / "testonly.img"
            _make_synthetic_gpt_ext4_image(bad_img, b"WCOS-TEST-ONLY")
            r_bad = subprocess.run(
                [sys.executable, str(cto), str(bad_img)],
                capture_output=True, text=True, env=_clean_env(), timeout=15,
            )
            self.assertNotEqual(r_bad.returncode, 0, "expected check_test_only.py to reject wcos-test-only label")

            no_root_img = root / "no_root.img"
            _make_synthetic_gpt_ext4_image(no_root_img, b"wcos-root")
            raw = bytearray(no_root_img.read_bytes())
            # Blank the partition name so no root-x86-64 partition exists
            raw[2 * 512 + 56 : 2 * 512 + 128] = b"\x00" * 72
            no_root_img.write_bytes(raw)
            r_noroot = subprocess.run(
                [sys.executable, str(cto), str(no_root_img)],
                capture_output=True, text=True, env=_clean_env(), timeout=15,
            )
            self.assertEqual(r_noroot.returncode, 2, "expected check_test_only.py to fail closed (rc=2) when GPT lacks root-x86-64")


if __name__ == "__main__":
    unittest.main()
