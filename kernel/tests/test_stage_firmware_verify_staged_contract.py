# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for read-only verification of staged synthetic firmware."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "kernel/systemd-image/stage_firmware.py"
FW = "usr/lib/firmware"
LIC = "usr/share/licenses/wcos-firmware"


class VerifyStagedFirmwareContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-verify-staged-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.bundle = self.base / "bundle"
        self.rootfs = self.base / "rootfs"
        self.rootfs.mkdir()
        (self.bundle / "licenses").mkdir(parents=True)
        categories = {}
        for cat in ("gpu", "wifi", "bluetooth", "sof_audio", "ethernet"):
            rel = f"synthetic/{cat}.bin.zst"
            data = f"synthetic firmware {cat}".encode()
            path = self.bundle / "lib/firmware" / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            lic = f"licenses/LICENCE.{cat}"
            (self.bundle / lic).write_text(f"Synthetic redistributable licence for {cat}.\n")
            categories[cat] = [{
                "path": rel,
                "sha256": hashlib.sha256(data).hexdigest(),
                "license_file": lic,
                "redistributable": True,
            }]
        (self.bundle / "docs").mkdir()
        (self.bundle / "docs/WHENCE").write_text("Synthetic firmware sources.\n")
        manifest = {
            "schema": "wcos-firmware-bundle-v1",
            "offline_only": True,
            "telemetry_enabled": False,
            "upstream_tag": "synthetic-1",
            "whence_file": "docs/WHENCE",
            "categories": categories,
        }
        (self.bundle / "FIRMWARE_MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n")
        staged = self.cli("stage")
        self.assertEqual(staged.returncode, 0, staged.stdout + staged.stderr)
        self.files = [
            f"{FW}/synthetic/gpu.bin.zst",
            f"{LIC}/licenses/LICENCE.gpu",
            f"{LIC}/docs/WHENCE",
            f"{LIC}/FIRMWARE_MANIFEST.json",
        ]

    def cli(self, command="verify-staged", *extra, bundle=None, rootfs=None, json_output=True):
        args = [
            sys.executable, "-W", "error::ResourceWarning", str(CLI), command,
            "--firmware-dir", str(self.bundle if bundle is None else bundle),
            "--rootfs", str(self.rootfs if rootfs is None else rootfs),
            *extra,
        ]
        if json_output:
            args.append("--json")
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        return subprocess.run(args, capture_output=True, text=True, timeout=30, env=env)

    def snapshot(self):
        result = {}
        for base in (self.bundle, self.rootfs):
            for path in [base, *sorted(base.rglob("*"))]:
                st = path.lstat()
                if stat.S_ISLNK(st.st_mode):
                    data = os.readlink(path)
                elif stat.S_ISREG(st.st_mode):
                    data = path.read_bytes()
                else:
                    data = None
                result[str(path.relative_to(self.base))] = (st.st_mode, st.st_mtime_ns, data)
        return result

    def failure(self, kind, path):
        result = self.cli()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        doc = json.loads(result.stdout)
        self.assertEqual(doc["status"], "fail")
        self.assertIn(path, doc[kind])
        return doc

    def test_matching_staged_firmware_passes_without_writing(self):
        before = self.snapshot()
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        doc = json.loads(result.stdout)
        self.assertEqual(doc["status"], "pass")
        self.assertEqual(doc["verified_count"], 12)
        self.assertEqual(doc["expected_count"], 12)
        for key in ("missing", "changed", "symlinks", "invalid",
                    "unrelated_firmware_files", "unrelated_license_files"):
            self.assertEqual(doc[key], [])
        text = self.cli(json_output=False)
        self.assertEqual(text.returncode, 0, text.stderr)
        self.assertIn("status=pass", text.stdout)
        self.assertEqual(before, self.snapshot())

    def test_read_only_directories_can_be_verified(self):
        dirs = [p for base in (self.bundle, self.rootfs) for p in [base, *base.rglob("*")] if p.is_dir()]
        try:
            for p in dirs:
                p.chmod(0o555)
            result = self.cli()
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        finally:
            for p in dirs:
                p.chmod(0o755)

    def test_missing_files_fail(self):
        for rel in self.files:
            with self.subTest(path=rel):
                path = self.rootfs / rel
                data = path.read_bytes()
                path.unlink()
                try:
                    self.failure("missing", rel)
                    self.assertFalse(path.exists())
                finally:
                    path.write_bytes(data)

    def test_missing_firmware_directory_is_not_created(self):
        shutil.rmtree(self.rootfs / FW)
        self.failure("missing", FW)
        self.assertFalse((self.rootfs / FW).exists())

    def test_changed_files_fail(self):
        for rel in self.files:
            path = self.rootfs / rel
            original = path.read_bytes()
            for data in (bytes([original[0] ^ 1]) + original[1:], original + b"\n", original[:-1]):
                with self.subTest(path=rel, length=len(data)):
                    path.write_bytes(data)
                    try:
                        self.failure("changed", rel)
                    finally:
                        path.write_bytes(original)

    def test_original_bundle_must_verify(self):
        for rel in ("lib/firmware/synthetic/gpu.bin.zst", "licenses/LICENCE.gpu",
                    "docs/WHENCE", "FIRMWARE_MANIFEST.json"):
            with self.subTest(path=rel):
                path = self.bundle / rel
                data = path.read_bytes()
                path.unlink()
                try:
                    result = self.cli()
                    self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("error:", result.stderr)
                finally:
                    path.write_bytes(data)

        # Identical changes on both sides still fail because the original manifest no longer matches.
        (self.bundle / "lib/firmware/synthetic/gpu.bin.zst").write_bytes(b"tampered")
        (self.rootfs / FW / "synthetic/gpu.bin.zst").write_bytes(b"tampered")
        result = self.cli()
        self.assertEqual(result.returncode, 2)
        self.assertIn("sha256 mismatch", result.stderr)

    def test_symlinks_in_staged_firmware_and_licenses_fail(self):
        for rel in self.files:
            with self.subTest(path=rel):
                path = self.rootfs / rel
                saved = self.base / "saved"
                path.rename(saved)
                path.symlink_to(saved)
                try:
                    self.failure("symlinks", rel)
                finally:
                    path.unlink()
                    saved.rename(path)

        for rel in ("usr", "usr/lib", FW, f"{FW}/synthetic", "usr/share",
                    "usr/share/licenses", LIC, f"{LIC}/licenses"):
            with self.subTest(directory=rel):
                path = self.rootfs / rel
                saved = self.base / "saved-dir"
                path.rename(saved)
                path.symlink_to(saved, target_is_directory=True)
                try:
                    self.failure("symlinks", rel)
                finally:
                    path.unlink()
                    saved.rename(path)

        for rel in (f"{FW}/extra-link", f"{LIC}/extra-link"):
            with self.subTest(extra=rel):
                path = self.rootfs / rel
                path.symlink_to(self.base / "does-not-exist")
                try:
                    self.failure("symlinks", rel)
                finally:
                    path.unlink()

    def test_symlink_roots_and_original_bundle_fail(self):
        for name, target in (("bundle", self.bundle), ("rootfs", self.rootfs)):
            link = self.base / f"{name}-link"
            link.symlink_to(target, target_is_directory=True)
            result = self.cli(**{name: link})
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("symlink", result.stderr)

        path = self.bundle / "docs/WHENCE"
        saved = self.base / "saved-whence"
        path.rename(saved)
        path.symlink_to(saved)
        result = self.cli()
        self.assertEqual(result.returncode, 2)
        self.assertIn("symlink", result.stderr)

    def test_unrelated_firmware_is_reported_separately(self):
        extra = self.rootfs / FW / "other/extra.bin.zst"
        extra.parent.mkdir()
        extra.write_bytes(b"other firmware")
        extra_license = self.rootfs / LIC / "OTHER"
        extra_license.write_text("Other licence.\n")
        # Normal root filesystems contain symlinks outside the firmware directories.
        (self.rootfs / "lib").symlink_to("usr/lib")
        (self.rootfs / "unrelated.txt").write_text("keep\n")
        before = self.snapshot()
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        doc = json.loads(result.stdout)
        self.assertEqual(doc["status"], "pass")
        self.assertEqual(doc["unrelated_firmware_files"], [f"{FW}/other/extra.bin.zst"])
        self.assertEqual(doc["unrelated_license_files"], [f"{LIC}/OTHER"])
        text = self.cli(json_output=False)
        self.assertEqual(text.returncode, 0, text.stderr)
        self.assertIn(f"unrelated_firmware_files: \"{FW}/other/extra.bin.zst\"", text.stdout)
        self.assertEqual(before, self.snapshot())

    def test_non_regular_files_fail(self):
        path = self.rootfs / self.files[0]
        path.unlink()
        path.mkdir()
        self.failure("invalid", self.files[0])
        path.rmdir()
        os.mkfifo(path)
        self.failure("invalid", self.files[0])

    def test_multiple_failures_are_reported_in_text(self):
        (self.rootfs / self.files[0]).unlink()
        (self.rootfs / self.files[1]).write_bytes(b"changed")
        result = self.cli(json_output=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("missing:", result.stderr)
        self.assertIn("changed:", result.stderr)


if __name__ == "__main__":
    unittest.main()
