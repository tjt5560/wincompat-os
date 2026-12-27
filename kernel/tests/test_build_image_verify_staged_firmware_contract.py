# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for verifying staged firmware before packaging an image."""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
HERE = ROOT / "kernel/systemd-image"
BUILD = HERE / "build-image.sh"
BEGIN = "# BEGIN staged firmware verification\n"
END = "# END staged firmware verification\n"


def load_fixtures():
    path = HERE / "tests/test_build_image_firmware_staging.py"
    spec = importlib.util.spec_from_file_location("build_verify_firmware_fixtures", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


fixtures = load_fixtures()


class BuildImageVerifyStagedFirmwareContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-build-verify-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.bundle = fixtures._make_valid_firmware_bundle(self.base)
        self.rootfs = self.base / "root fs"
        self.rootfs.mkdir()
        self.packaged = self.base / "packaged"
        self.sudo_log = self.base / "sudo.log"
        staged = subprocess.run(
            [sys.executable, str(HERE / "stage_firmware.py"), "stage",
             "--firmware-dir", str(self.bundle), "--rootfs", str(self.rootfs)],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(staged.returncode, 0, staged.stdout + staged.stderr)
        self.fw = self.rootfs / "usr/lib/firmware/amdgpu/gc_11_0_0_me.bin.zst"

    def run_gate(self, firmware=True):
        source = BUILD.read_text(encoding="utf-8")
        self.assertEqual(source.count(BEGIN), 1)
        self.assertEqual(source.count(END), 1)
        block = source.split(BEGIN, 1)[1].split(END, 1)[0]
        script = (
            "set -euo pipefail\n"
            'sudo() { printf "%s\\n" "$*" >> "$SUDO_LOG"; "$@"; }\n'
            + block
            + '\nprintf packaged > "$PACKAGED"\n'
        )
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env.update(
            HERE=str(HERE),
            DIR=str(self.rootfs),
            FIRMWARE_DIR=str(self.bundle) if firmware else "",
            PACKAGED=str(self.packaged),
            SUDO_LOG=str(self.sudo_log),
        )
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                              timeout=30, env=env)

    def assert_stopped(self, result):
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertFalse(self.packaged.exists())
        self.assertIn("staged firmware verification failed", result.stderr)

    def test_verification_follows_all_rootfs_staging_and_precedes_root_packaging(self):
        source = BUILD.read_text(encoding="utf-8")
        gate = source.index(BEGIN)
        for earlier in (
            'stage_firmware.py" stage --firmware-dir "$FIRMWARE_DIR" --rootfs "$DIR"',
            "sudo rm -f \"$DIR/etc/machine-id\"",
            '"$WINE_TPL" "$DIR"',
            'sudo install -d -m 0555 "$DIR/var/wcos-data"',
        ):
            self.assertLess(source.index(earlier), gate, earlier)
        for later in (
            'sudo mkfs.ext4 -q -F -m 1 -L "$ROOT_LABEL" -d "$DIR" "$ROOT_PART"',
            'sudo mkfs.ext4 -q -F -L "$ROOT_LABEL" -d "$DIR" "$ROOT_PART"',
            'sudo rm -f "$ROOT_PART"',
            'rm -f "$IMG"',
        ):
            self.assertLess(gate, source.index(later), later)
        subprocess.run(["bash", "-n", str(BUILD)], check=True)

    def test_matching_firmware_continues_to_packaging(self):
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(self.packaged.exists())
        self.assertIn("VERIFY-STAGED-FIRMWARE: status=pass", result.stdout)

    def test_unrelated_firmware_and_standard_lib_link_allow_packaging(self):
        (self.rootfs / "lib").symlink_to("usr/lib")
        (self.rootfs / "usr/lib/firmware/extra.bin").write_bytes(b"unrelated")
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(self.packaged.exists())
        self.assertIn("unrelated_firmware_files", result.stdout)

    def test_missing_changed_and_symlinked_files_stop_build(self):
        paths = [
            self.fw,
            self.rootfs / "usr/share/licenses/wcos-firmware/WHENCE",
            self.rootfs / "usr/share/licenses/wcos-firmware/FIRMWARE_MANIFEST.json",
            self.rootfs / "usr/share/licenses/wcos-firmware/licenses/LICENCE.amdgpu",
        ]
        for path in paths:
            original = path.read_bytes()
            for change in ("missing", "changed", "symlink"):
                with self.subTest(path=str(path.relative_to(self.rootfs)), change=change):
                    path.unlink()
                    if change == "changed":
                        path.write_bytes(original + b"changed")
                    elif change == "symlink":
                        saved = self.base / "saved"
                        saved.write_bytes(original)
                        path.symlink_to(saved)
                    try:
                        self.assert_stopped(self.run_gate())
                    finally:
                        if path.exists() or path.is_symlink():
                            path.unlink()
                        path.write_bytes(original)

    def test_invalid_original_bundle_stops_build(self):
        (self.bundle / "FIRMWARE_MANIFEST.json").write_text("invalid", encoding="utf-8")
        self.assert_stopped(self.run_gate())

    def test_build_without_firmware_bundle_skips_verification(self):
        self.fw.unlink()
        result = self.run_gate(firmware=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(self.packaged.exists())
        self.assertFalse(self.sudo_log.exists())
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")


if __name__ == "__main__":
    unittest.main()
