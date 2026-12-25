#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560.
"""Host-only strict boundary-parity contract tests for four kernel/systemd-image modules.

Covers:
  - kernel/systemd-image/build_manifest.py
  - kernel/systemd-image/gpu_timing_probe.py
  - kernel/systemd-image/set_status_gids.py
  - kernel/systemd-image/stage_firmware.py
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SYSIMG_DIR = REPO / "kernel" / "systemd-image"


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


bm = _load("wcos_strict_build_manifest", SYSIMG_DIR / "build_manifest.py")
gp = _load("wcos_strict_gpu_timing_probe", SYSIMG_DIR / "gpu_timing_probe.py")
sg = _load("wcos_strict_set_status_gids", SYSIMG_DIR / "set_status_gids.py")
fw = _load("wcos_strict_stage_firmware", SYSIMG_DIR / "stage_firmware.py")


class TestSystemdImageStrictParityContract(unittest.TestCase):
    def test_source_parity_tokens_and_offline_hygiene(self) -> None:
        for fname in (
            "build_manifest.py",
            "gpu_timing_probe.py",
            "set_status_gids.py",
            "stage_firmware.py",
        ):
            src = (SYSIMG_DIR / fname).read_text(encoding="utf-8")
            self.assertIn("O_NOCTTY", src, f"{fname} missing O_NOCTTY")
            self.assertIn("O_NONBLOCK", src, f"{fname} missing O_NONBLOCK")
            self.assertIn("O_NOFOLLOW", src, f"{fname} missing O_NOFOLLOW")
            self.assertIn("O_CLOEXEC", src, f"{fname} missing O_CLOEXEC")
            self.assertIn("allow_nan=False", src, f"{fname} missing allow_nan=False")
            self.assertIn("0x20", src, f"{fname} missing control-char guard")
            self.assertIn("0x7F", src, f"{fname} missing DEL control-char guard")
            for forbidden in ("urllib", "http.client", "requests", "socket"):
                self.assertNotIn(f"import {forbidden}", src, f"{fname} imports network module {forbidden}")

    def test_build_manifest_strict_parity(self) -> None:
        for bad in ("   ", "bad\npath", "bad\rpath", "bad\x1bpath", "bad\x7fpath"):
            with self.assertRaises(bm.ManifestError):
                bm._assert_safe_host_path(pathlib.Path(bad), "test")

        for bad_name in ("pkg\nname", "pkg\x7fname", "../escape"):
            with self.assertRaises(bm.ManifestError):
                bm._validate_source_name(bad_name, "test")

        with self.assertRaises(ValueError):
            bm.serialize_manifest({"bad": float("nan")})

        with self.assertRaises(bm.ManifestError):
            bm._strict_json_loads('{"a": 1, "a": 2}', "dup.json")
        with self.assertRaises(bm.ManifestError):
            bm._strict_json_loads('{"a": NaN}', "nan.json")

        with tempfile.TemporaryDirectory() as td:
            fifo = pathlib.Path(td) / "pipe.json"
            os.mkfifo(fifo)
            with self.assertRaises(bm.ManifestError):
                bm._assert_safe_host_path(fifo, "fifo")
            proc = subprocess.run(
                [sys.executable, str(SYSIMG_DIR / "build_manifest.py"), "--rootfs", "", "--output", str(pathlib.Path(td) / "m.json")],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 2)

    def test_gpu_timing_probe_strict_parity(self) -> None:
        for bad in ("", "  ", "/tmp/card\n0", "/tmp/card\x1b0", "/tmp/card\x7f0"):
            with self.assertRaises(ValueError):
                gp._validate_no_traversal_or_symlink(bad, "card_path")

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            real_dir = td_path / "real"
            real_dir.mkdir()
            deep = real_dir / "nested"
            deep.mkdir()
            sym = td_path / "sym"
            sym.symlink_to(real_dir)
            with self.assertRaises(ValueError):
                gp._validate_no_traversal_or_symlink(str(sym / "nested" / "card0"), "card_path")

            fifo = td_path / "clocksource.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                gp._validate_no_traversal_or_symlink(str(fifo), "clocksource_path")

            proc = subprocess.run(
                [sys.executable, str(SYSIMG_DIR / "gpu_timing_probe.py"), "--driver", "bad\ndriver"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)

            proc2 = subprocess.run(
                [sys.executable, str(SYSIMG_DIR / "gpu_timing_probe.py"), "--card", "/dev/dri/card\x7f0"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc2.returncode, 2)

    def test_set_status_gids_strict_parity(self) -> None:
        for bad in ("   ", "/tmp/root\n1", "/tmp/root\x1b1", "/tmp/root\x7f1"):
            with self.assertRaises(ValueError):
                sg._assert_safe_path(pathlib.Path(bad), "rootfs")

        with tempfile.TemporaryDirectory() as td:
            fifo = pathlib.Path(td) / "group.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                sg._assert_safe_path(fifo, "group")

            proc = subprocess.run(
                [sys.executable, str(SYSIMG_DIR / "set_status_gids.py"), "/tmp/bad\nrootfs"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            proc_empty = subprocess.run(
                [sys.executable, str(SYSIMG_DIR / "set_status_gids.py"), ""],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_empty.returncode, 1)

    def test_stage_firmware_strict_parity(self) -> None:
        for bad in ("   ", "/tmp/fw\n1", "/tmp/fw\x1b1", "/tmp/fw\x7f1"):
            with self.assertRaises(fw.FirmwareContractError):
                fw._check_safe_root(pathlib.Path(bad), "bundle_root")

        for bad_rel in ("blob\n.bin", "blob\x7f.bin", "a/../b.bin"):
            with self.assertRaises(fw.FirmwareContractError):
                fw._validate_relpath(bad_rel, "blob")

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            fifo = td_path / "fw.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(fw.FirmwareContractError):
                fw._sha256_file(fifo)

            reg_src = td_path / "blob.bin"
            reg_src.write_bytes(b"wcos-fw-parity-test")
            self.assertEqual(fw._sha256_file(reg_src), hashlib.sha256(b"wcos-fw-parity-test").hexdigest())

            reg_dst = td_path / "copied.bin"
            fw._copy_file_atomic(reg_src, reg_dst, mode=0o644)
            self.assertEqual(reg_dst.read_bytes(), b"wcos-fw-parity-test")

            with self.assertRaises(fw.FirmwareContractError):
                fw._copy_file_atomic(fifo, td_path / "from_fifo.bin", mode=0o644)

            bundle = td_path / "bundle"
            lib_fw = bundle / "lib" / "firmware"
            lic_dir = bundle / "licenses"
            lic_dir.mkdir(parents=True)
            (bundle / "WHENCE").write_text("Driver: test\n", encoding="utf-8")
            categories = {}
            for cat, rel, payload, lic_rel in (
                ("gpu", "amdgpu/gc_test.bin.zst", b"gpu-blob", "licenses/LICENCE.amdgpu"),
                ("wifi", "iwlwifi-test.ucode.zst", b"wifi-blob", "licenses/LICENCE.iwlwifi"),
                ("bluetooth", "intel/ibt-test.sfi.zst", b"bt-blob", "licenses/LICENCE.ibt"),
                ("sof_audio", "intel/sof/sof-test.ri.zst", b"sof-blob", "licenses/LICENCE.sof"),
            ):
                bp = lib_fw / rel
                bp.parent.mkdir(parents=True, exist_ok=True)
                bp.write_bytes(payload)
                lp = bundle / lic_rel
                lp.parent.mkdir(parents=True, exist_ok=True)
                lp.write_text("Redistributable test license\n", encoding="utf-8")
                categories[cat] = [{
                    "path": rel,
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "license_file": lic_rel,
                    "redistributable": True,
                }]
            manifest = {
                "schema": "wcos-firmware-bundle-v1",
                "offline_only": True,
                "telemetry_enabled": False,
                "upstream_tag": "20261225",
                "whence_file": "WHENCE",
                "categories": categories,
            }
            (bundle / "FIRMWARE_MANIFEST.json").write_text(
                json.dumps(manifest, sort_keys=True, allow_nan=False),
                encoding="utf-8",
            )
            summary = fw.verify_firmware_bundle(bundle)
            self.assertEqual(summary["blob_count"], 4)

            rootfs = td_path / "rootfs"
            rootfs.mkdir()
            staged = fw.stage_firmware_bundle(bundle, rootfs)
            self.assertEqual(staged["blob_count"], 4)
            self.assertEqual((rootfs / "usr/lib/firmware/iwlwifi-test.ucode.zst").read_bytes(), b"wifi-blob")

            proc = subprocess.run(
                [sys.executable, str(SYSIMG_DIR / "stage_firmware.py"), "--verify", "/tmp/bad\nfw"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            proc_empty = subprocess.run(
                [sys.executable, str(SYSIMG_DIR / "stage_firmware.py"), "--verify", ""],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_empty.returncode, 2)


if __name__ == "__main__":
    unittest.main()
