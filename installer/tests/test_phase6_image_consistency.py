#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 consistency & recovery regression checks.

Verifies alignment across the desktop image (`kernel/systemd-image/`) and the
hybrid UEFI Live ISO builder (`installer/make_live_iso.sh`) for:
  1. `wcos-desktop.service` renderer & session recovery defaults
     (`GSK_RENDERER=cairo`, `WLR_RENDERER=pixman`, `LIBSEAT_BACKEND=logind`,
     `StandardInput=null`, `Restart=always`).
  2. Constrained-RAM `vm.*` sysctls (`vm.swappiness`, `vm.vfs_cache_pressure`,
     `vm.dirty_ratio`, `vm.dirty_background_ratio`) across baseline code,
     desktop image builder, and Live ISO builder.
  3. `systemd-boot` hardening (`editor no`, `wcos.offline=1`, `quiet`,
     `loglevel=3`, zero network-boot flags).
  4. Offline dry-run of the USB-flash & exact-byte read-back verification steps
     documented in `installer/README.md` against a sparse temporary image file
     (never touching `/dev`).
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DESKTOP_SERVICE = REPO_ROOT / "kernel" / "systemd-image" / "desktop" / "wcos-desktop.service"
BUILD_IMAGE_SH = REPO_ROOT / "kernel" / "systemd-image" / "build-image.sh"
MAKE_LIVE_ISO_SH = REPO_ROOT / "installer" / "make_live_iso.sh"
INSTALLER_README = REPO_ROOT / "installer" / "README.md"

sys.path.insert(0, str(REPO_ROOT / "kernel" / "baseline"))
import phase6_constrained_tuning  # noqa: E402


_SYSCTL_LINE_RE = re.compile(r"^\s*(vm\.[a-z_]+)\s*=\s*(\d+)\s*$")


def _parse_sysctl_assignments(text: str) -> dict[str, int]:
    found: dict[str, int] = {}
    for line in text.splitlines():
        m = _SYSCTL_LINE_RE.match(line)
        if m:
            found[m.group(1)] = int(m.group(2))
    return found


def _run_live_iso_dry_run(tmp: Path) -> tuple[dict, Path]:
    fake_k = tmp / "bzImage-wcos"
    fake_i = tmp / "initramfs.cpio.gz"
    fake_e = tmp / "systemd-bootx64.efi"
    fake_k.write_bytes(b"WCOS-FAKE-KERNEL" * 16)
    fake_i.write_bytes(b"WCOS-FAKE-INITRD" * 16)
    fake_e.write_bytes(b"MZ" + b"\x00" * 62)

    stage = tmp / "stage"
    out = tmp / "out"
    proc = subprocess.run(
        [
            "bash",
            str(MAKE_LIVE_ISO_SH),
            "--kernel",
            str(fake_k),
            "--initramfs",
            str(fake_i),
            "--efi-boot",
            str(fake_e),
            "--out-dir",
            str(out),
            "--stage-dir",
            str(stage),
            "--version",
            "0.1.0-consistency-test",
            "--dry-run",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"make_live_iso.sh --dry-run failed: {proc.stderr}")
    return json.loads(proc.stdout), stage


def _dry_run_usb_flash_and_verify(
    iso_path: Path, sha_sidecar: Path, target_usb_file: Path
) -> tuple[bool, str]:
    """Offline dry-run of installer/README.md USB flash + exact-byte read-back."""
    expected_sha = sha_sidecar.read_text(encoding="utf-8").strip().split()[0].lower()
    iso_bytes = iso_path.read_bytes()
    actual_iso_sha = hashlib.sha256(iso_bytes).hexdigest()
    if actual_iso_sha != expected_sha:
        return False, "pre-flash SHA-256 mismatch"

    # Simulate flashing onto a larger raw USB stick (ISO + trailing zeroed sectors).
    usb_size = len(iso_bytes) + 65536
    with target_usb_file.open("wb") as fh:
        fh.write(iso_bytes)
        fh.write(b"\x00" * (usb_size - len(iso_bytes)))

    # Read back exactly len(iso_bytes) bytes (mirrors `head -c "$ISO_BYTES" /dev/sdX | sha256sum`).
    with target_usb_file.open("rb") as fh:
        readback = fh.read(len(iso_bytes))
    readback_sha = hashlib.sha256(readback).hexdigest()
    if readback_sha != expected_sha:
        return False, f"read-back mismatch: {readback_sha} != {expected_sha}"
    return True, readback_sha


class Phase6ImageConsistencyTests(unittest.TestCase):
    def test_desktop_service_and_live_iso_renderer_alignment(self) -> None:
        svc = DESKTOP_SERVICE.read_text(encoding="utf-8")
        for required in (
            "LIBSEAT_BACKEND=logind",
            "WLR_RENDERER=pixman",
            "GSK_RENDERER=cairo",
            "StandardInput=null",
            "Restart=always",
        ):
            self.assertIn(required, svc, f"missing {required} in wcos-desktop.service")

        with tempfile.TemporaryDirectory() as td:
            _, stage = _run_live_iso_dry_run(Path(td))
            profile = (stage / "iso-root" / "live" / "tuning" / "90-wcos-wine-tuning.sh").read_text(
                encoding="utf-8"
            )
            self.assertIn('export WLR_RENDERER="${WLR_RENDERER:-pixman}"', profile)
            self.assertIn('export GSK_RENDERER="${GSK_RENDERER:-cairo}"', profile)

    def test_constrained_ram_sysctls_aligned_across_sources(self) -> None:
        expected = dict(phase6_constrained_tuning.TUNED_SYSCTL_PROFILE)
        self.assertEqual(
            expected,
            {
                "vm.swappiness": 10,
                "vm.vfs_cache_pressure": 50,
                "vm.dirty_ratio": 10,
                "vm.dirty_background_ratio": 5,
            },
        )

        # 1) Desktop image builder (`kernel/systemd-image/build-image.sh`)
        build_sh = BUILD_IMAGE_SH.read_text(encoding="utf-8")
        self.assertIn("90-wcos-constrained-ram.conf", build_sh)
        self.assertEqual(_parse_sysctl_assignments(build_sh), expected)

        # 2) Live ISO builder (`installer/make_live_iso.sh --dry-run`)
        with tempfile.TemporaryDirectory() as td:
            _, stage = _run_live_iso_dry_run(Path(td))
            sysctl_dropin = (
                stage / "iso-root" / "live" / "tuning" / "90-wcos-constrained-ram.conf"
            ).read_text(encoding="utf-8")
            self.assertEqual(_parse_sysctl_assignments(sysctl_dropin), expected)

            manifest = json.loads(
                (stage / "iso-root" / "live" / "WCOS_LIVE_MANIFEST.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(manifest["constrained_ram_tuning"]["sysctl"], expected)

    def test_systemd_boot_hardening_aligned(self) -> None:
        build_sh = BUILD_IMAGE_SH.read_text(encoding="utf-8")
        self.assertIn("editor no", build_sh)

        with tempfile.TemporaryDirectory() as td:
            _, stage = _run_live_iso_dry_run(Path(td))
            loader = (stage / "esp-stage" / "loader" / "loader.conf").read_text(encoding="utf-8")
            self.assertIn("editor no", loader)

            for entry_name in ("wcos-try.conf", "wcos-install.conf"):
                entry = (stage / "esp-stage" / "loader" / "entries" / entry_name).read_text(
                    encoding="utf-8"
                )
                self.assertIn("wcos.offline=1", entry)
                self.assertIn("quiet", entry)
                self.assertIn("loglevel=3", entry)
                for forbidden in ("ip=", "nfsroot=", "http://", "https://"):
                    self.assertNotIn(forbidden, entry)

    def test_usb_flash_readme_and_offline_readback_dry_run(self) -> None:
        readme = INSTALLER_README.read_text(encoding="utf-8")
        for needle in (
            "LIVE_ISO_VERIFICATION.md",
            "sha256sum -c wcos-live-x86_64.iso.sha256",
            "phase5_security_verify.py verify-iso",
            "conv=fsync",
            "head -c",
        ):
            self.assertIn(needle, readme, f"missing {needle!r} in installer/README.md")

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fake_iso = tmp / "wcos-live-x86_64.iso"
            fake_iso.write_bytes(b"WCOS-DRYRUN-ISO-BLOCK" * 2048)
            digest = hashlib.sha256(fake_iso.read_bytes()).hexdigest()
            sidecar = tmp / "wcos-live-x86_64.iso.sha256"
            sidecar.write_text(f"{digest}  wcos-live-x86_64.iso\n", encoding="utf-8")
            usb_img = tmp / "fake-usb.img"

            ok, out_sha = _dry_run_usb_flash_and_verify(fake_iso, sidecar, usb_img)
            self.assertTrue(ok, f"expected clean read-back to pass: {out_sha}")
            self.assertEqual(out_sha, digest)

            # Corrupt 1 byte on the flashed USB image and confirm fail-closed detection.
            raw = bytearray(usb_img.read_bytes())
            raw[4096] ^= 0xFF
            usb_img.write_bytes(bytes(raw))
            corrupted_readback = hashlib.sha256(
                usb_img.read_bytes()[: fake_iso.stat().st_size]
            ).hexdigest()
            self.assertNotEqual(corrupted_readback, digest)

    def test_zero_network_imports(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        forbidden = {"socket", "urllib", "http", "ftplib", "requests", "httpx"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden)


if __name__ == "__main__":
    unittest.main()
