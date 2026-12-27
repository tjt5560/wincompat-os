# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for optional firmware records in build manifests."""
from __future__ import annotations

import copy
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


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


bm = load("firmware_contract_build_manifest", HERE / "build_manifest.py")
fw = load("firmware_contract_fixtures", HERE / "tests/test_build_image_firmware_staging.py")
base = load("firmware_contract_manifest_fixtures", HERE / "tests/test_build_manifest.py")


class BuildManifestFirmwareContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-manifest-firmware-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.root = self.tmp / "rootfs"
        self.root.mkdir()
        base._make_fake_rootfs(self.root)
        self.bundle = fw._make_valid_firmware_bundle(self.tmp)
        staged = subprocess.run(
            [sys.executable, str(HERE / "stage_firmware.py"), "stage",
             "--firmware-dir", str(self.bundle), "--rootfs", str(self.root)],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(staged.returncode, 0, staged.stdout + staged.stderr)
        self.out = self.tmp / "build.json"
        self.expected = {}
        for path in (self.bundle / "lib/firmware").rglob("*"):
            if path.is_file():
                self.expected["/usr/lib/firmware/" + path.relative_to(self.bundle / "lib/firmware").as_posix()] = path
        for path in [self.bundle / "WHENCE", self.bundle / "FIRMWARE_MANIFEST.json",
                     *(self.bundle / "licenses").iterdir()]:
            self.expected["/usr/share/licenses/wcos-firmware/" + path.relative_to(self.bundle).as_posix()] = path

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, str(HERE / "build_manifest.py"), "--rootfs", str(self.root), *map(str, args)],
            capture_output=True, text=True, timeout=30,
        )

    def create(self, include=True, desktop=False):
        args = ["--output", self.out, "--wcos-desktop", "1" if desktop else "0"]
        if include:
            args.append("--include-firmware")
        return self.cli(*args)

    def verify(self):
        return self.cli("--verify", self.out)

    def assert_ok(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def assert_fail(self, result):
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def target(self, guest):
        return self.root / guest.lstrip("/")

    def test_records_only_bundle_files_with_hashes_and_sizes(self):
        extra = self.root / "usr/lib/firmware/unrelated.bin"
        extra.write_bytes(b"unrelated")
        (self.root / "lib").symlink_to("usr/lib")
        for desktop in (False, True):
            with self.subTest(desktop=desktop):
                self.assert_ok(self.create(desktop=desktop))
                doc = json.loads(self.out.read_text())
                files = doc["firmware"]["files"]
                self.assertEqual(set(files), set(self.expected))
                for guest, source in self.expected.items():
                    data = source.read_bytes()
                    self.assertEqual(files[guest], {
                        "sha256": hashlib.sha256(data).hexdigest(),
                        "size_bytes": len(data),
                    })
                self.assert_ok(self.verify())
                default = bm.build_manifest(self.root, wcos_desktop=desktop)
                without = dict(doc)
                del without["firmware"]
                self.assertEqual(without, default)

    def test_missing_changed_and_symlinked_recorded_files_fail_verification(self):
        self.assert_ok(self.create())
        for guest in sorted(self.expected):
            path = self.target(guest)
            original = path.read_bytes()
            for change in ("missing", "changed", "symlink", "dangling"):
                with self.subTest(path=guest, change=change):
                    path.unlink()
                    saved = self.tmp / "saved"
                    saved.write_bytes(original)
                    if change == "changed":
                        path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
                    elif change == "symlink":
                        path.symlink_to(saved)
                    elif change == "dangling":
                        path.symlink_to(self.tmp / "absent")
                    try:
                        result = self.verify()
                        self.assert_fail(result)
                        self.assertIn(guest, result.stderr)
                    finally:
                        if os.path.lexists(path):
                            path.unlink()
                        path.write_bytes(original)
        self.assert_ok(self.verify())

    def test_symlinked_parent_directories_fail(self):
        self.assert_ok(self.create())
        for rel in ("usr/lib/firmware", "usr/lib/firmware/amdgpu",
                    "usr/share/licenses/wcos-firmware", "usr/share/licenses/wcos-firmware/licenses"):
            with self.subTest(directory=rel):
                path = self.root / rel
                moved = self.tmp / "moved"
                path.rename(moved)
                path.symlink_to(moved, target_is_directory=True)
                try:
                    self.assert_fail(self.verify())
                    rejected = self.tmp / "rejected.json"
                    self.assert_fail(self.cli("--output", rejected, "--wcos-desktop", "0", "--include-firmware"))
                    self.assertFalse(rejected.exists())
                finally:
                    path.unlink()
                    moved.rename(path)

    def test_default_manifests_ignore_firmware_changes(self):
        self.assert_ok(self.create(include=False))
        doc = json.loads(self.out.read_text())
        self.assertEqual(set(doc), {"components", "schema_version", "variant"})
        for guest in self.expected:
            self.target(guest).unlink()
        self.assert_ok(self.verify())
        self.assert_ok(self.create(include=False))
        self.assertEqual(json.loads(self.out.read_text()), doc)

    def test_creation_fails_without_valid_staged_firmware(self):
        path = self.root / "usr/lib/firmware/amdgpu/gc_11_0_0_me.bin.zst"
        original = path.read_bytes()
        path.write_bytes(b"different")
        self.assert_fail(self.create())
        self.assertFalse(self.out.exists())
        path.unlink()
        self.assert_fail(self.create())
        self.assertFalse(self.out.exists())
        path.write_bytes(original)
        (self.root / "usr/share/licenses/wcos-firmware/FIRMWARE_MANIFEST.json").unlink()
        self.assert_fail(self.create())
        self.assertFalse(self.out.exists())

    def test_custom_whence_and_shared_license_are_recorded(self):
        bundle = self.bundle
        doc = json.loads((bundle / "FIRMWARE_MANIFEST.json").read_text())
        (bundle / "docs").mkdir()
        (bundle / "WHENCE").rename(bundle / "docs/WHENCE")
        doc["whence_file"] = "docs/WHENCE"
        for entries in doc["categories"].values():
            for entry in entries:
                entry["license_file"] = "licenses/LICENCE.amdgpu"
        (bundle / "FIRMWARE_MANIFEST.json").write_text(json.dumps(doc))
        root = self.tmp / "custom-root"
        root.mkdir()
        base._make_fake_rootfs(root)
        staged = subprocess.run(
            [sys.executable, str(HERE / "stage_firmware.py"), "stage",
             "--firmware-dir", str(bundle), "--rootfs", str(root)],
            capture_output=True, text=True, timeout=30,
        )
        self.assert_ok(staged)
        self.root = root
        self.assert_ok(self.create())
        files = json.loads(self.out.read_text())["firmware"]["files"]
        docs = {p for p in files if p.startswith("/usr/share/licenses/wcos-firmware/")}
        self.assertEqual(docs, {
            "/usr/share/licenses/wcos-firmware/FIRMWARE_MANIFEST.json",
            "/usr/share/licenses/wcos-firmware/docs/WHENCE",
            "/usr/share/licenses/wcos-firmware/licenses/LICENCE.amdgpu",
        })
        self.assert_ok(self.verify())

    def test_malformed_or_incomplete_firmware_records_fail(self):
        self.assert_ok(self.create())
        original = json.loads(self.out.read_text())
        guest = "/usr/lib/firmware/amdgpu/gc_11_0_0_me.bin.zst"

        def mutate(fn):
            doc = copy.deepcopy(original)
            fn(doc)
            return doc

        cases = [
            mutate(lambda d: d.update(firmware=None)),
            mutate(lambda d: d["firmware"].update(version=2)),
            mutate(lambda d: d["firmware"]["files"].pop(guest)),
            mutate(lambda d: d["firmware"]["files"][guest].update(size_bytes=True)),
            mutate(lambda d: d["firmware"]["files"][guest].update(size_bytes=999)),
            mutate(lambda d: d["firmware"]["files"].update(
                {"/usr/lib/firmware/../../outside": d["firmware"]["files"][guest]})),
        ]
        for index, doc in enumerate(cases):
            with self.subTest(case=index):
                self.out.write_text(json.dumps(doc))
                self.assert_fail(self.verify())

    def test_include_firmware_is_only_for_manifest_creation(self):
        self.assert_ok(self.create())
        self.assert_ok(self.verify())
        result = self.cli("--verify", self.out, "--include-firmware")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
