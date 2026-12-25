#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for end-to-end offline --with-firmware-dir handoff
and path/dry-run determinism parity across stage_firmware.py, build-image.sh,
and installer/make_live_iso.sh (zero network, zero sudo, zero QEMU).
"""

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
STAGE_FIRMWARE = REPO_ROOT / "kernel/systemd-image/stage_firmware.py"
BUILD_IMAGE = REPO_ROOT / "kernel/systemd-image/build-image.sh"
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


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _tree_digest(root: Path) -> dict[str, tuple[str, int]]:
    out: dict[str, tuple[str, int]] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            out[rel] = (_sha256_file(p), stat.S_IMODE(p.stat().st_mode))
    return out


def _env_with_fake_kernel(base: Path) -> dict[str, str]:
    k = base / "fake-bzImage-wcos"
    if not k.exists():
        k.write_bytes(b"fake-kernel-image")
    env = os.environ.copy()
    env["KERNEL"] = str(k)
    env.pop("WCOS_FIRMWARE_DIR", None)
    env.pop("WCOS_HARDWARE_MODULES_DIR", None)
    return env


def _make_firmware_bundle(base: Path) -> Path:
    fw = base / "fw-bundle"
    lib_fw = fw / "lib" / "firmware"
    (fw / "licenses").mkdir(parents=True, exist_ok=True)
    (fw / "WHENCE").write_text(
        "Driver: amdgpu\nFile: amdgpu/gc_11_0_0_me.bin.zst\nLicence: Redistributable\n",
        encoding="utf-8",
    )

    spec = {
        "gpu": [
            ("amdgpu/gc_11_0_0_me.bin.zst", b"zst-amdgpu-v1", "licenses/LICENCE.amdgpu"),
            ("i915/adlp_dmc.bin.zst", b"zst-i915-v1", "licenses/LICENCE.i915"),
        ],
        "wifi": [
            ("iwlwifi-ty-a0-gf-a0-89.ucode.zst", b"zst-iwlwifi-v1", "licenses/LICENCE.iwlwifi"),
        ],
        "bluetooth": [
            ("intel/ibt-0040-0041.sfi.zst", b"zst-ibt-v1", "licenses/LICENCE.ibt"),
        ],
        "sof_audio": [
            ("intel/sof/sof-adl.ri.zst", b"zst-sof-v1", "licenses/LICENCE.sof"),
        ],
    }

    categories: dict[str, list[dict[str, object]]] = {}
    for cat, entries in spec.items():
        cat_list: list[dict[str, object]] = []
        for rel, data, lic_rel in entries:
            bp = lib_fw / rel
            bp.parent.mkdir(parents=True, exist_ok=True)
            bp.write_bytes(data)
            lp = fw / lic_rel
            lp.parent.mkdir(parents=True, exist_ok=True)
            if not lp.exists():
                lp.write_text(f"Redistributable license: {lp.name}\n", encoding="utf-8")
            cat_list.append(
                {
                    "path": rel,
                    "sha256": _sha256_bytes(data),
                    "license_file": lic_rel,
                    "redistributable": True,
                }
            )
        categories[cat] = cat_list

    manifest = {
        "schema": "wcos-firmware-bundle-v1",
        "offline_only": True,
        "telemetry_enabled": False,
        "upstream_tag": "20261224",
        "whence_file": "WHENCE",
        "categories": categories,
    }
    (fw / "FIRMWARE_MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return fw


def _make_modules_bundle(base: Path, kver: str = "7.3.9-wcos") -> Path:
    mods = base / "mods-bundle"
    kdir = mods / "lib" / "modules" / kver
    (kdir / "kernel" / "drivers" / "gpu" / "drm" / "amd").mkdir(parents=True, exist_ok=True)
    (kdir / "modules.dep").write_text("kernel/drivers/gpu/drm/amd/amdgpu.ko.zst:\n", encoding="utf-8")
    (kdir / "kernel" / "drivers" / "gpu" / "drm" / "amd" / "amdgpu.ko.zst").write_bytes(b"zst-amdgpu-ko")
    return mods


class TestFirmwareHandoffLiveIsoParityContract(unittest.TestCase):
    def test_stage_firmware_and_build_image_path_and_cli_parity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fw-parity-") as td:
            root = Path(td)
            fw = _make_firmware_bundle(root)
            env = _env_with_fake_kernel(root)

            # 1. Direct stage_firmware.py verify --json matches build-image.sh --dry-run (flag, =flag, and env var).
            ver = subprocess.run(
                [sys.executable, str(STAGE_FIRMWARE), "verify", "--firmware-dir", str(fw), "--json"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(ver.returncode, 0, msg=ver.stderr)
            meta = json.loads(ver.stdout)
            self.assertEqual(meta["schema"], "wcos-firmware-bundle-v1")
            self.assertEqual(meta["upstream_tag"], "20261224")
            self.assertEqual(meta["blob_count"], 5)
            self.assertEqual(meta["license_count"], 5)
            self.assertEqual(meta["category_counts"], {"gpu": 2, "wifi": 1, "bluetooth": 1, "sof_audio": 1})

            expected_summary = "VERIFY-FIRMWARE: tag=20261224 blobs=5 gpu=2 wifi=1 bluetooth=1 sof_audio=1 licenses=5"

            dry_flag = subprocess.run(
                ["bash", str(BUILD_IMAGE), "--dry-run", "--with-firmware-dir", str(fw)],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            dry_eq = subprocess.run(
                ["bash", str(BUILD_IMAGE), "--dry-run", f"--with-firmware-dir={fw}"],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            env_fw = dict(env)
            env_fw["WCOS_FIRMWARE_DIR"] = str(fw)
            dry_env = subprocess.run(
                ["bash", str(BUILD_IMAGE), "--dry-run"],
                cwd=REPO_ROOT,
                env=env_fw,
                capture_output=True,
                text=True,
            )
            for label, res in (("flag", dry_flag), ("eq-flag", dry_eq), ("env", dry_env)):
                self.assertEqual(res.returncode, 0, msg=f"{label}: {res.stdout}\n{res.stderr}")
                self.assertIn(f"firmware_dir={fw}", res.stdout)
                self.assertIn(f"firmware_summary={expected_summary}", res.stdout)
                self.assertIn("firmware_dest=/usr/lib/firmware", res.stdout)
                self.assertIn("firmware_licenses_dest=/usr/share/licenses/wcos-firmware", res.stdout)

            # All three dry-run invocation forms emit identical stdout.
            self.assertEqual(dry_flag.stdout, dry_eq.stdout)
            self.assertEqual(dry_flag.stdout, dry_env.stdout)

            # 2. Staged rootfs files match source bundle digests byte-for-byte.
            rootfs = root / "rootfs"
            rootfs.mkdir()
            stg = subprocess.run(
                ["bash", str(BUILD_IMAGE), f"--with-firmware-dir={fw}", f"--stage-firmware-only={rootfs}"],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(stg.returncode, 0, msg=stg.stdout + stg.stderr)
            self.assertIn("STAGE-FIRMWARE: tag=20261224 blobs=5 gpu=2 wifi=1 bluetooth=1 sof_audio=1 licenses=5", stg.stdout)

            for rel in meta["blobs"]:
                self.assertEqual(
                    _sha256_file(fw / "lib" / "firmware" / rel),
                    _sha256_file(rootfs / "usr" / "lib" / "firmware" / rel),
                )
            for lic_rel in ["FIRMWARE_MANIFEST.json", meta["whence_file"], *meta["license_files"]]:
                self.assertEqual(
                    _sha256_file(fw / lic_rel),
                    _sha256_file(rootfs / "usr" / "share" / "licenses" / "wcos-firmware" / lic_rel),
                )

    def test_end_to_end_handoff_and_dry_run_determinism_with_make_live_iso(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fw-e2e-det-") as td:
            root = Path(td)
            fw = _make_firmware_bundle(root)
            mods = _make_modules_bundle(root)
            env = _env_with_fake_kernel(root)

            fake_k = root / "bzImage-wcos"
            fake_i = root / "initramfs.cpio.gz"
            fake_e = root / "systemd-bootx64.efi"
            fake_k.write_bytes(b"deterministic-kernel-bytes")
            fake_i.write_bytes(b"deterministic-initramfs-bytes")
            fake_e.write_bytes(b"deterministic-efi-bytes")

            run_trees: list[dict[str, tuple[str, int]]] = []
            run_manifests: list[str] = []
            run_loader_trees: list[dict[str, tuple[str, int]]] = []

            for idx in (1, 2):
                rootfs = root / f"rootfs-{idx}"
                stage = root / f"iso-stage-{idx}"
                out = root / f"iso-out-{idx}"
                rootfs.mkdir()

                r_mod = subprocess.run(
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
                self.assertEqual(r_mod.returncode, 0, msg=r_mod.stdout + r_mod.stderr)

                r_fw = subprocess.run(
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
                self.assertEqual(r_fw.returncode, 0, msg=r_fw.stdout + r_fw.stderr)

                r_iso = subprocess.run(
                    [
                        "bash",
                        str(MAKE_LIVE_ISO),
                        "--dry-run",
                        "--version",
                        "0.1.0-p7drv-det",
                        "--kernel",
                        str(fake_k),
                        "--initramfs",
                        str(fake_i),
                        "--efi-boot",
                        str(fake_e),
                        "--rootfs-dir",
                        str(rootfs),
                        "--stage-dir",
                        str(stage),
                        "--out-dir",
                        str(out),
                    ],
                    cwd=REPO_ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(r_iso.returncode, 0, msg=r_iso.stdout + r_iso.stderr)

                run_trees.append(_tree_digest(rootfs))
                manifest_text = (stage / "iso-root/live/WCOS_LIVE_MANIFEST.json").read_text(encoding="utf-8")
                manifest_doc = json.loads(manifest_text)
                self.assertEqual(manifest_doc["schema"], "wcos-live-iso-manifest-v1")
                self.assertIs(manifest_doc["offline_only"], True)
                self.assertIs(manifest_doc["hybrid_gpt_uefi"], True)
                self.assertNotIn(str(root), manifest_text)
                run_manifests.append(manifest_text)
                run_loader_trees.append(_tree_digest(stage / "esp-stage/loader"))

            # Strict determinism across independent runs.
            self.assertEqual(run_trees[0], run_trees[1])
            self.assertEqual(run_manifests[0], run_manifests[1])
            self.assertEqual(run_loader_trees[0], run_loader_trees[1])

            # Symlinked --rootfs-dir is also refused by make_live_iso.sh (fail-closed parity).
            link_rootfs = root / "rootfs-symlink"
            link_rootfs.symlink_to(root / "rootfs-1")
            r_bad = subprocess.run(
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
                    str(link_rootfs),
                    "--out-dir",
                    str(root / "iso-out-bad"),
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_bad.returncode, 0)
            self.assertTrue(
                "symlink target refused" in r_bad.stderr or "rootfs dir invalid" in r_bad.stderr,
                r_bad.stderr,
            )

    def test_restaging_idempotency(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fw-idem-") as td:
            root = Path(td)
            fw = _make_firmware_bundle(root)
            env = _env_with_fake_kernel(root)
            rootfs = root / "rootfs"
            rootfs.mkdir()

            cmd = ["bash", str(BUILD_IMAGE), "--with-firmware-dir", str(fw), "--stage-firmware-only", str(rootfs)]
            first = subprocess.run(cmd, cwd=REPO_ROOT, env=env, capture_output=True, text=True)
            self.assertEqual(first.returncode, 0, msg=first.stdout + first.stderr)
            snap1 = _tree_digest(rootfs)

            second = subprocess.run(cmd, cwd=REPO_ROOT, env=env, capture_output=True, text=True)
            self.assertEqual(second.returncode, 0, msg=second.stdout + second.stderr)
            snap2 = _tree_digest(rootfs)

            self.assertEqual(first.stdout, second.stdout)
            self.assertEqual(snap1, snap2)

    def test_spdx_bash_syntax_and_zero_network_ast(self) -> None:
        for sh_path in (BUILD_IMAGE, MAKE_LIVE_ISO):
            syn = subprocess.run(["bash", "-n", str(sh_path)], capture_output=True, text=True)
            self.assertEqual(syn.returncode, 0, msg=f"{sh_path}: {syn.stderr}")
            head = "\n".join(sh_path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head)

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
