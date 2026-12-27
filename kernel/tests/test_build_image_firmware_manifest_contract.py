# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for firmware records created by the desktop image build."""
from __future__ import annotations

import hashlib
import importlib.util
import json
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


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


fixtures = load("build_firmware_manifest_fixtures", HERE / "tests/test_build_image_firmware_staging.py")
manifest_fixtures = load("build_firmware_manifest_root_fixtures", HERE / "tests/test_build_manifest.py")


class BuildImageFirmwareManifestContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-build-firmware-manifest-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.root = self.tmp / "root fs"
        self.root.mkdir()
        manifest_fixtures._make_fake_rootfs(self.root)
        self.bundle = fixtures._make_valid_firmware_bundle(self.tmp)
        result = subprocess.run(
            [sys.executable, str(HERE / "stage_firmware.py"), "stage",
             "--firmware-dir", str(self.bundle), "--rootfs", str(self.root)],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.image = self.tmp / "image.img"
        self.image.write_bytes(b"synthetic image")
        self.kernel = self.tmp / "kernel"
        self.kernel.write_bytes(b"synthetic kernel")
        self.manifest = Path(str(self.image) + ".manifest.json")
        self.log = self.tmp / "calls.jsonl"
        self.done = self.tmp / "done"

    def run_build_section(self, *, desktop=True, firmware=True, change_after_create=None):
        source = BUILD.read_text(encoding="utf-8")
        start = source.index('if [ "$WCOS_DESKTOP" = 1 ]; then\n  sudo chroot "$DIR" dpkg-query')
        end = source.index('if [ "${KEEP_ROOTFS:-1}" != 1 ]; then sudo rm -rf "$DIR"; fi', start)
        block = source[start:end]
        wrapper = self.tmp / "record.py"
        wrapper.write_text(
            "import json, os, subprocess, sys\n"
            "args = sys.argv[1:]\n"
            "with open(os.environ['CALL_LOG'], 'a') as f:\n"
            "    f.write(json.dumps(args) + '\\n')\n"
            "rc = subprocess.call([sys.executable] + args)\n"
            "change = os.environ.get('CHANGE_AFTER_CREATE')\n"
            "if rc == 0 and change and '--output' in args:\n"
            "    with open(change, 'ab') as f:\n"
            "        f.write(b'changed')\n"
            "sys.exit(rc)\n",
            encoding="utf-8",
        )
        script = (
            "set -euo pipefail\n"
            "sudo() {\n"
            '  case "$1" in\n'
            "    chroot) printf 'synthetic-package\\t1\\n' ;;\n"
            "    chown) return 0 ;;\n"
            '    python3) shift; "$TEST_PYTHON" "$TEST_WRAPPER" "$@" ;;\n'
            "    *) return 99 ;;\n"
            "  esac\n"
            "}\n"
            + block
            + '\nprintf done > "$DONE"\n'
        )
        env = dict(os.environ)
        for key in ("PYTHONPATH", "WCOS_SHELL_BIN", "WCOS_EXPLORER_BIN", "CHANGE_AFTER_CREATE"):
            env.pop(key, None)
        env.update(
            HERE=str(HERE), ROOT=str(self.tmp), DIR=str(self.root),
            IMG=str(self.image), KERNEL=str(self.kernel),
            WCOS_DESKTOP="1" if desktop else "0", WCOS_WINE="0", WCOS_DATA="0",
            ROOT_LABEL="WCOS-TEST-ONLY",
            FIRMWARE_DIR=str(self.bundle) if firmware else "",
            CALL_LOG=str(self.log), TEST_PYTHON=sys.executable,
            TEST_WRAPPER=str(wrapper), DONE=str(self.done),
        )
        if change_after_create is not None:
            env["CHANGE_AFTER_CREATE"] = str(change_after_create)
        return subprocess.run(["bash", "-c", script], env=env, capture_output=True,
                              text=True, timeout=30)

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def assert_ok(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(self.done.exists())

    def test_desktop_firmware_build_records_and_verifies_firmware(self):
        self.assert_ok(self.run_build_section())
        calls = self.calls()
        self.assertEqual(len(calls), 2)
        self.assertIn("--include-firmware", calls[0])
        self.assertIn("--verify", calls[1])
        self.assertNotIn("--include-firmware", calls[1])
        files = json.loads(self.manifest.read_text())["firmware"]["files"]
        expected = {}
        for path in (self.bundle / "lib/firmware").rglob("*"):
            if path.is_file():
                expected["/usr/lib/firmware/" + path.relative_to(self.bundle / "lib/firmware").as_posix()] = path
        for path in [self.bundle / "WHENCE", self.bundle / "FIRMWARE_MANIFEST.json",
                     *(self.bundle / "licenses").iterdir()]:
            expected["/usr/share/licenses/wcos-firmware/" + path.relative_to(self.bundle).as_posix()] = path
        self.assertEqual(set(files), set(expected))
        for guest, path in expected.items():
            data = path.read_bytes()
            self.assertEqual(files[guest], {
                "sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data),
            })

    def test_desktop_build_without_firmware_keeps_default_manifest(self):
        (self.root / "usr/share/licenses/wcos-firmware/FIRMWARE_MANIFEST.json").unlink()
        self.assert_ok(self.run_build_section(firmware=False))
        self.assertEqual(len(self.calls()), 2)
        for call in self.calls():
            self.assertNotIn("--include-firmware", call)
        self.assertEqual(self.calls()[0][-2:], ["--output", str(self.manifest)])
        self.assertNotIn("firmware", json.loads(self.manifest.read_text()))

    def test_non_desktop_builds_do_not_create_manifests(self):
        for firmware in (False, True):
            with self.subTest(firmware=firmware):
                self.assert_ok(self.run_build_section(desktop=False, firmware=firmware))
                self.assertEqual(self.calls(), [])
                self.assertFalse(self.manifest.exists())

    def test_invalid_firmware_stops_manifest_creation(self):
        path = self.root / "usr/lib/firmware/amdgpu/gc_11_0_0_me.bin.zst"
        path.write_bytes(b"changed")
        result = self.run_build_section()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.manifest.exists())
        self.assertFalse(self.done.exists())
        self.assertEqual(len(self.calls()), 1)

    def test_change_before_verification_stops_build(self):
        paths = [
            self.root / "usr/lib/firmware/amdgpu/gc_11_0_0_me.bin.zst",
            self.root / "usr/share/licenses/wcos-firmware/WHENCE",
        ]
        for path in paths:
            with self.subTest(path=path.name):
                original = path.read_bytes()
                try:
                    result = self.run_build_section(change_after_create=path)
                    self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertFalse(self.done.exists())
                    self.assertIn("sha256 mismatch", result.stderr)
                finally:
                    path.write_bytes(original)

    def test_build_script_syntax(self):
        subprocess.run(["bash", "-n", str(BUILD)], check=True)


if __name__ == "__main__":
    unittest.main()
