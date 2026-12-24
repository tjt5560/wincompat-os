#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for P7-DRV offline linux-firmware staging in build-image.sh."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
BUILD_IMAGE = REPO_ROOT / "kernel/systemd-image/build-image.sh"
STAGE_FIRMWARE = REPO_ROOT / "kernel/systemd-image/stage_firmware.py"
MAKE_LIVE_ISO = REPO_ROOT / "installer/make_live_iso.sh"

FORBIDDEN_NET_IMPORTS = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "paramiko",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
    }
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _env_with_fake_kernel(base: Path) -> dict[str, str]:
    k = base / "fake-bzImage-wcos"
    if not k.exists():
        k.write_bytes(b"fake-kernel")
    env = os.environ.copy()
    env["KERNEL"] = str(k)
    return env


def _make_valid_firmware_bundle(base: Path) -> Path:
    fw = base / "firmware-bundle"
    lib_fw = fw / "lib" / "firmware"
    lic_dir = fw / "licenses"
    lic_dir.mkdir(parents=True, exist_ok=True)

    (fw / "WHENCE").write_text(
        "Driver: amdgpu\nFile: amdgpu/gc_11_0_0_me.bin.zst\nLicence: Redistributable (LICENCE.amdgpu)\n",
        encoding="utf-8",
    )

    spec = {
        "gpu": [
            ("amdgpu/gc_11_0_0_me.bin.zst", b"zstd-amdgpu-blob", "licenses/LICENCE.amdgpu"),
            ("i915/adlp_dmc.bin.zst", b"zstd-i915-blob", "licenses/LICENCE.i915"),
        ],
        "wifi": [
            ("iwlwifi-ty-a0-gf-a0-89.ucode.zst", b"zstd-iwlwifi-blob", "licenses/LICENCE.iwlwifi_firmware"),
        ],
        "bluetooth": [
            ("intel/ibt-0040-0041.sfi.zst", b"zstd-ibt-blob", "licenses/LICENCE.ibt_firmware"),
        ],
        "sof_audio": [
            ("intel/sof/sof-adl.ri.zst", b"zstd-sof-blob", "licenses/LICENCE.sof"),
        ],
    }

    categories: dict[str, list[dict[str, object]]] = {}
    for cat, items in spec.items():
        cat_entries: list[dict[str, object]] = []
        for rel_path, payload, lic_rel in items:
            blob_path = lib_fw / rel_path
            blob_path.parent.mkdir(parents=True, exist_ok=True)
            blob_path.write_bytes(payload)

            lic_path = fw / lic_rel
            lic_path.parent.mkdir(parents=True, exist_ok=True)
            if not lic_path.exists():
                lic_path.write_text(f"Redistributable firmware license for {lic_path.name}\n", encoding="utf-8")

            cat_entries.append(
                {
                    "path": rel_path,
                    "sha256": _sha256_bytes(payload),
                    "license_file": lic_rel,
                    "redistributable": True,
                }
            )
        categories[cat] = cat_entries

    manifest = {
        "schema": "wcos-firmware-bundle-v1",
        "offline_only": True,
        "telemetry_enabled": False,
        "upstream_tag": "20261201",
        "whence_file": "WHENCE",
        "categories": categories,
    }
    (fw / "FIRMWARE_MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return fw


def _make_fake_modules_stage(base: Path, kver: str = "7.3.9-wcos") -> Path:
    stage = base / "modules-stage"
    kdir = stage / "lib" / "modules" / kver
    (kdir / "kernel" / "drivers" / "gpu" / "drm" / "amd").mkdir(parents=True, exist_ok=True)
    (kdir / "modules.dep").write_text("kernel/drivers/gpu/drm/amd/amdgpu.ko.zst:\n", encoding="utf-8")
    (kdir / "kernel" / "drivers" / "gpu" / "drm" / "amd" / "amdgpu.ko.zst").write_bytes(b"fake-zst-amdgpu")
    return stage


class TestBuildImageFirmwareStaging(unittest.TestCase):
    def test_dry_run_stage_firmware_only_and_live_iso_dry_run(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fw-happy-") as td:
            root = Path(td)
            fw = _make_valid_firmware_bundle(root)
            mods = _make_fake_modules_stage(root)
            env = _env_with_fake_kernel(root)

            # 1. --dry-run reports firmware bundle metadata cleanly.
            dry = subprocess.run(
                ["bash", str(BUILD_IMAGE), "--dry-run", "--with-firmware-dir", str(fw)],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(dry.returncode, 0, msg=dry.stdout + dry.stderr)
            self.assertIn("BUILD-IMAGE-DRY-RUN:", dry.stdout)
            self.assertIn(f"firmware_dir={fw}", dry.stdout)
            self.assertIn("VERIFY-FIRMWARE: tag=20261201 blobs=5 gpu=2 wifi=1 bluetooth=1 sof_audio=1 licenses=5", dry.stdout)
            self.assertIn("firmware_dest=/usr/lib/firmware", dry.stdout)
            self.assertIn("firmware_licenses_dest=/usr/share/licenses/wcos-firmware", dry.stdout)

            # 2. --stage-firmware-only + --stage-hardware-modules-only into one rootfs.
            rootfs = root / "rootfs"
            rootfs.mkdir()
            st_mod = subprocess.run(
                [
                    "bash",
                    str(BUILD_IMAGE),
                    "--with-hardware-modules-dir",
                    str(mods),
                    "--stage-hardware-modules-only",
                    str(rootfs),
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(st_mod.returncode, 0, msg=st_mod.stdout + st_mod.stderr)

            st_fw = subprocess.run(
                [
                    "bash",
                    str(BUILD_IMAGE),
                    "--with-firmware-dir",
                    str(fw),
                    "--stage-firmware-only",
                    str(rootfs),
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(st_fw.returncode, 0, msg=st_fw.stdout + st_fw.stderr)
            self.assertIn("STAGE-FIRMWARE: tag=20261201 blobs=5 gpu=2 wifi=1 bluetooth=1 sof_audio=1 licenses=5", st_fw.stdout)

            # Verify staged blobs, licenses, WHENCE, manifest, and 0644 modes.
            for rel in (
                "usr/lib/firmware/amdgpu/gc_11_0_0_me.bin.zst",
                "usr/lib/firmware/i915/adlp_dmc.bin.zst",
                "usr/lib/firmware/iwlwifi-ty-a0-gf-a0-89.ucode.zst",
                "usr/lib/firmware/intel/ibt-0040-0041.sfi.zst",
                "usr/lib/firmware/intel/sof/sof-adl.ri.zst",
                "usr/share/licenses/wcos-firmware/WHENCE",
                "usr/share/licenses/wcos-firmware/FIRMWARE_MANIFEST.json",
                "usr/share/licenses/wcos-firmware/licenses/LICENCE.amdgpu",
                "usr/share/licenses/wcos-firmware/licenses/LICENCE.sof",
            ):
                dst = rootfs / rel
                self.assertTrue(dst.is_file(), f"missing staged file {rel}")
                self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o644)

            # 3. Combined rootfs (modules + udev + firmware + licenses) passes Live ISO --dry-run.
            fake_k = root / "bzImage-wcos"
            fake_i = root / "initramfs.cpio.gz"
            fake_e = root / "systemd-bootx64.efi"
            for f in (fake_k, fake_i, fake_e):
                f.write_bytes(b"wcos-test-artifact")
            iso_res = subprocess.run(
                [
                    "bash",
                    str(MAKE_LIVE_ISO),
                    "--dry-run",
                    "--kernel",
                    str(fake_k),
                    "--initramfs",
                    str(fake_i),
                    "--efi-boot",
                    str(fake_e),
                    "--rootfs-dir",
                    str(rootfs),
                    "--out-dir",
                    str(root / "iso-out"),
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(iso_res.returncode, 0, msg=iso_res.stdout + iso_res.stderr)

    def test_rejects_symlinks_and_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fw-sec-") as td:
            root = Path(td)
            env = _env_with_fake_kernel(root)

            # 1. Symlinked firmware dir refused.
            fw = _make_valid_firmware_bundle(root)
            fw_link = root / "fw-link"
            fw_link.symlink_to(fw)
            r1 = subprocess.run(
                ["bash", str(BUILD_IMAGE), "--dry-run", "--with-firmware-dir", str(fw_link)],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r1.returncode, 2)
            self.assertIn("symlink", r1.stderr.lower())

            # 2. Symlinked blob inside lib/firmware refused.
            outside = root / "outside.bin.zst"
            outside.write_bytes(b"escaped")
            (fw / "lib/firmware/amdgpu/escape.bin.zst").symlink_to(outside)
            r2 = subprocess.run(
                ["bash", str(BUILD_IMAGE), "--dry-run", "--with-firmware-dir", str(fw)],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r2.returncode, 2)
            self.assertIn("symlink", r2.stderr.lower())
            (fw / "lib/firmware/amdgpu/escape.bin.zst").unlink()

            # 3. Symlinked rootfs & /dev rootfs refused.
            real_rootfs = root / "real-rootfs"
            real_rootfs.mkdir()
            link_rootfs = root / "link-rootfs"
            link_rootfs.symlink_to(real_rootfs)
            for bad_dst in (str(link_rootfs), "/dev/shm"):
                r3 = subprocess.run(
                    [
                        "bash",
                        str(BUILD_IMAGE),
                        "--with-firmware-dir",
                        str(fw),
                        "--stage-firmware-only",
                        bad_dst,
                    ],
                    cwd=REPO_ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(r3.returncode, 2, msg=f"expected exit 2 for {bad_dst}: {r3.stderr}")

            # 4. Path traversal in manifest path, license_file, and whence_file refused.
            mpath = fw / "FIRMWARE_MANIFEST.json"
            base_manifest = json.loads(mpath.read_text(encoding="utf-8"))

            for mut_name, mut_fn in (
                ("blob-traversal", lambda m: m["categories"]["wifi"][0].__setitem__("path", "../escape.zst")),
                ("license-traversal", lambda m: m["categories"]["gpu"][0].__setitem__("license_file", "../../etc/passwd")),
                ("whence-traversal", lambda m: m.__setitem__("whence_file", "../WHENCE")),
            ):
                m = json.loads(json.dumps(base_manifest))
                mut_fn(m)
                mpath.write_text(json.dumps(m), encoding="utf-8")
                rm = subprocess.run(
                    [sys.executable, str(STAGE_FIRMWARE), "verify", "--firmware-dir", str(fw)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(rm.returncode, 2, msg=f"{mut_name} should fail: {rm.stdout} {rm.stderr}")
                self.assertIn("traversal", rm.stderr.lower())

    def test_rejects_non_redistributable_bad_sha_uncompressed_orphan_and_missing_category(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fw-fail-") as td:
            root = Path(td)
            env = _env_with_fake_kernel(root)

            # --stage-firmware-only without --with-firmware-dir -> exit 2
            r_nodir = subprocess.run(
                ["bash", str(BUILD_IMAGE), "--stage-firmware-only", str(root)],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_nodir.returncode, 2)

            def fresh_bundle() -> tuple[Path, Path, dict]:
                sub = Path(tempfile.mkdtemp(dir=root))
                fw = _make_valid_firmware_bundle(sub)
                mp = fw / "FIRMWARE_MANIFEST.json"
                return fw, mp, json.loads(mp.read_text(encoding="utf-8"))

            # 1. redistributable: false
            fw, mp, m = fresh_bundle()
            m["categories"]["gpu"][0]["redistributable"] = False
            mp.write_text(json.dumps(m), encoding="utf-8")
            r = subprocess.run([sys.executable, str(STAGE_FIRMWARE), "verify", "--firmware-dir", str(fw)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)
            self.assertIn("redistributable", r.stderr)

            # 2. missing license file
            fw, mp, m = fresh_bundle()
            (fw / "licenses/LICENCE.sof").unlink()
            r = subprocess.run([sys.executable, str(STAGE_FIRMWARE), "verify", "--firmware-dir", str(fw)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)
            self.assertIn("license_file", r.stderr)

            # 3. SHA-256 mismatch
            fw, mp, m = fresh_bundle()
            (fw / "lib/firmware/intel/sof/sof-adl.ri.zst").write_bytes(b"corrupted-sof")
            r = subprocess.run([sys.executable, str(STAGE_FIRMWARE), "verify", "--firmware-dir", str(fw)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)
            self.assertIn("sha256 mismatch", r.stderr)

            # 4. Uncompressed blob (.bin instead of .zst)
            fw, mp, m = fresh_bundle()
            raw_blob = fw / "lib/firmware/amdgpu/raw.bin"
            raw_blob.write_bytes(b"raw-uncompressed")
            m["categories"]["gpu"].append(
                {
                    "path": "amdgpu/raw.bin",
                    "sha256": _sha256_bytes(b"raw-uncompressed"),
                    "license_file": "licenses/LICENCE.amdgpu",
                    "redistributable": True,
                }
            )
            mp.write_text(json.dumps(m), encoding="utf-8")
            r = subprocess.run([sys.executable, str(STAGE_FIRMWARE), "verify", "--firmware-dir", str(fw)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)
            self.assertIn(".zst", r.stderr)

            # 5. Unlisted orphan file in lib/firmware
            fw, mp, m = fresh_bundle()
            (fw / "lib/firmware/amdgpu/unlisted.bin.zst").write_bytes(b"mystery-blob")
            r = subprocess.run([sys.executable, str(STAGE_FIRMWARE), "verify", "--firmware-dir", str(fw)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)
            self.assertIn("unlisted firmware blobs", r.stderr)

            # 6. Missing required category (sof_audio empty)
            fw, mp, m = fresh_bundle()
            m["categories"]["sof_audio"] = []
            mp.write_text(json.dumps(m), encoding="utf-8")
            r = subprocess.run([sys.executable, str(STAGE_FIRMWARE), "verify", "--firmware-dir", str(fw)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)
            self.assertIn("sof_audio", r.stderr)

    def test_spdx_bash_syntax_and_zero_network_ast(self) -> None:
        syn = subprocess.run(["bash", "-n", str(BUILD_IMAGE)], capture_output=True, text=True)
        self.assertEqual(syn.returncode, 0, msg=syn.stderr)

        for py_path in (STAGE_FIRMWARE, Path(__file__)):
            src = py_path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]))
            tree = ast.parse(src, filename=py_path.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
