#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative contract test for:
  - kernel/systemd-image/build_manifest.py
  - kernel/systemd-image/stage_firmware.py
  - kernel/systemd-image/wcos-hwcheck.py
  - kernel/systemd-image/wcos_ab_rollback.py
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parents[2]
SYSIMG_DIR = REPO_ROOT / "kernel" / "systemd-image"
BUILD_MANIFEST = SYSIMG_DIR / "build_manifest.py"
STAGE_FIRMWARE = SYSIMG_DIR / "stage_firmware.py"
WCOS_HWCHECK = SYSIMG_DIR / "wcos-hwcheck.py"
WCOS_AB_ROLLBACK = SYSIMG_DIR / "wcos_ab_rollback.py"


def _load_mod(path: Path, name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
        "LANG": "C",
    }
    return subprocess.run(
        [sys.executable, str(script), *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


class TestManifestFirmwareHwcheckAndAbRollbackContract(unittest.TestCase):
    def setUp(self) -> None:
        self.assertNotEqual(os.geteuid(), 0, "Contract test must run non-root")

    def test_pii_scrubbing_includes_root_and_windows_paths_across_all_four(self) -> None:
        mods = [
            _load_mod(BUILD_MANIFEST, "_wcos_bm_mod"),
            _load_mod(STAGE_FIRMWARE, "_wcos_sf_mod"),
            _load_mod(WCOS_HWCHECK, "_wcos_hw_mod"),
            _load_mod(WCOS_AB_ROLLBACK, "_wcos_ab_mod"),
        ]
        samples = [
            ("/root/secret_token/file.json", "secret_token"),
            ("/ROOT/SecretDir/file.json", "SecretDir"),
            ("/home/" + "alice/project/file.json", "alice"),
            ("/Users/BobSmith/Desktop/file.json", "BobSmith"),
            ("C:" + "\\Users\\CarolDoe\\file.json", "CarolDoe"),
            ("D:/users/DaveLee/file.json", "DaveLee"),
        ]
        for mod in mods:
            for raw, secret in samples:
                scrubbed = mod._redact_user_path(raw)
                self.assertNotIn(secret, scrubbed, f"{mod.__name__} failed to scrub {raw!r} -> {scrubbed!r}")
                self.assertIn("[REDACTED]", scrubbed)

    def test_build_manifest_fail_closed_and_scrubbed(self) -> None:
        bm = _load_mod(BUILD_MANIFEST, "_wcos_bm_api")
        with tempfile.TemporaryDirectory(prefix="wcos-bm-neg-") as td:
            root = Path(td)
            plain = root / "plain.txt"
            plain.write_text("x", encoding="utf-8")
            sym = root / "sym.json"
            sym.symlink_to(plain)
            fifo = root / "p.fifo"
            os.mkfifo(fifo)
            dup_json = root / "dup.json"
            dup_json.write_text('{"schema_version": 1, "schema_version": 1}', encoding="utf-8")
            nan_json = root / "nan.json"
            nan_json.write_text('{"schema_version": NaN}', encoding="utf-8")
            big_og = root / "open-gate.json"
            big_og.write_bytes(b"{" + b" " * 70000 + b'"enabled": true}')

            # CLI fail-closed
            self.assertEqual(_run_py(BUILD_MANIFEST, "--rootfs", "", "--output", str(root / "o.json")).returncode, 2)
            self.assertEqual(_run_py(BUILD_MANIFEST, "--rootfs", str(plain / "r"), "--output", str(root / "o.json")).returncode, 1)
            self.assertEqual(_run_py(BUILD_MANIFEST, "--verify", str(dup_json), "--rootfs", str(root)).returncode, 1)
            self.assertEqual(_run_py(BUILD_MANIFEST, "--verify", str(nan_json), "--rootfs", str(root)).returncode, 1)
            self.assertEqual(_run_py(BUILD_MANIFEST, "--verify", str(sym), "--rootfs", str(root)).returncode, 1)
            self.assertEqual(_run_py(BUILD_MANIFEST, "--verify", str(fifo), "--rootfs", str(root)).returncode, 1)

            # Direct API: oversized open-gate.json + scrubbed /root error
            with self.assertRaises(bm.ManifestError):
                bm._parse_open_gate_enabled(big_og)
            with self.assertRaises(bm.ManifestError) as cm:
                bm._assert_safe_host_path(Path("/root/alice_secret/../evil"), "pins")
            self.assertNotIn("alice_secret", str(cm.exception))

    def test_stage_firmware_fail_closed_and_scrubbed(self) -> None:
        sf = _load_mod(STAGE_FIRMWARE, "_wcos_sf_api")
        with tempfile.TemporaryDirectory(prefix="wcos-sf-neg-") as td:
            root = Path(td)
            plain = root / "plain.txt"
            plain.write_text("x", encoding="utf-8")
            sym = root / "sym_dir"
            sym.symlink_to(root)
            fifo = root / "p.fifo"
            os.mkfifo(fifo)

            for bad in (str(plain), str(plain / "sub"), str(sym), str(fifo), "/proc/self", ""):
                r = _run_py(STAGE_FIRMWARE, "verify", "--firmware-dir", bad)
                self.assertEqual(r.returncode, 2, bad)

            with self.assertRaises(sf.FirmwareContractError) as cm:
                sf._check_safe_root(Path("/root/alice_secret/../evil"), "firmware")
            self.assertNotIn("alice_secret", str(cm.exception))

    def test_wcos_hwcheck_and_ab_rollback_fail_closed_and_scrubbed(self) -> None:
        hw = _load_mod(WCOS_HWCHECK, "_wcos_hw_api")
        ab = _load_mod(WCOS_AB_ROLLBACK, "_wcos_ab_api")
        with tempfile.TemporaryDirectory(prefix="wcos-hw-ab-neg-") as td:
            root = Path(td)
            plain = root / "plain.txt"
            plain.write_text("x", encoding="utf-8")
            sym = root / "sym_dir"
            sym.symlink_to(root)
            fifo = root / "p.fifo"
            os.mkfifo(fifo)

            # wcos-hwcheck rejects regular file for --sysfs/--proc/--dev, non-dir ancestor, symlink, FIFO, NaN
            for args in (
                ("--sysfs", str(plain)),
                ("--proc", str(plain)),
                ("--dev", str(plain)),
                ("--sysfs", str(plain / "sub")),
                ("--sysfs", str(sym)),
                ("--sysfs", str(fifo)),
                ("--min-ram-mib", "-1"),
                ("--min-disk-gib", "nan"),
                ("--disk-total-gib", "inf"),
            ):
                self.assertEqual(_run_py(WCOS_HWCHECK, *args).returncode, 2, args)

            hw_scrub = _run_py(WCOS_HWCHECK, "--sysfs", "/root/alice_secret/../sys")
            self.assertEqual(hw_scrub.returncode, 2)
            self.assertNotIn("alice_secret", hw_scrub.stderr)
            with self.assertRaises(ValueError) as cm_hw:
                hw._assert_safe_probe_root(Path("/root/alice_secret/../sys"), "sysfs")
            self.assertNotIn("alice_secret", str(cm_hw.exception))

            # wcos_ab_rollback rejects regular-file --esp-dir, non-dir ancestor, symlink, FIFO, /proc, empty
            for args in (
                ("--esp-dir", str(plain), "status"),
                ("--esp-dir", str(plain / "esp"), "status"),
                ("--esp-dir", str(sym), "status"),
                ("--esp-dir", str(fifo), "status"),
                ("--esp-dir", "/proc/self", "status"),
                ("--esp-dir", "", "status"),
                ("--state-file", str(plain / "st.json"), "status"),
                ("--state-file", str(fifo), "status"),
            ):
                self.assertEqual(_run_py(WCOS_AB_ROLLBACK, *args).returncode, 2, args)

            ab_scrub = _run_py(WCOS_AB_ROLLBACK, "--esp-dir", "/root/alice_secret/../efi", "status")
            self.assertEqual(ab_scrub.returncode, 2)
            self.assertNotIn("alice_secret", ab_scrub.stderr)
            with self.assertRaises(ValueError) as cm_ab:
                ab._assert_safe_path(Path("/root/alice_secret/../efi"), "esp_dir")
            self.assertNotIn("alice_secret", str(cm_ab.exception))


if __name__ == "__main__":
    unittest.main()
