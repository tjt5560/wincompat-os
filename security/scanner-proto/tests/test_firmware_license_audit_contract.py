#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for reviewing synthetic staged firmware licenses."""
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

sys.dont_write_bytecode = True
PROTO = Path(__file__).resolve().parents[1]
REPO = PROTO.parents[1]
CHECK = PROTO / "firmware_license_audit.py"
STAGE = REPO / "kernel/systemd-image/stage_firmware.py"
FW = "usr/lib/firmware"
LIC = "usr/share/licenses/wcos-firmware"
CATS = ("gpu", "wifi", "bluetooth", "sof_audio", "ethernet")


def sha(data):
    return hashlib.sha256(data).hexdigest()


class FirmwareLicenseAudit(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-firmware-audit-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.bundle = self.base / "bundle"
        self.root = self.base / "root"
        self.root.mkdir()
        self.cwd = self.base / "cwd"
        self.cwd.mkdir()
        categories = {}
        for cat in CATS:
            data = f"synthetic firmware {cat}".encode()
            rel = f"synthetic/{cat}.bin.zst"
            self.put(self.bundle / "lib/firmware" / rel, data)
            lic = "licenses/LICENCE.shared" if cat in ("gpu", "wifi") else f"licenses/LICENCE.{cat}"
            self.put(self.bundle / lic, f"Synthetic redistributable licence {lic}.\n".encode())
            categories[cat] = [{
                "path": rel,
                "sha256": sha(data),
                "license_file": lic,
                "redistributable": True,
            }]
        self.put(self.bundle / "docs/WHENCE", b"Synthetic firmware sources.\n")
        self.manifest = {
            "schema": "wcos-firmware-bundle-v1",
            "offline_only": True,
            "telemetry_enabled": False,
            "upstream_tag": "synthetic-1",
            "whence_file": "docs/WHENCE",
            "categories": categories,
        }
        self.put(self.bundle / "FIRMWARE_MANIFEST.json", json.dumps(self.manifest).encode())
        staged = self.run_cmd([STAGE, "stage", "--firmware-dir", self.bundle, "--rootfs", self.root])
        self.assertEqual(staged.returncode, 0, staged.stdout + staged.stderr)
        shutil.rmtree(self.bundle)
        (self.root / "lib").symlink_to("usr/lib", target_is_directory=True)

    @staticmethod
    def put(path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def run_cmd(self, args):
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env["HOME"] = str(self.base / "no-home")
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, "-W", "error::ResourceWarning", *map(str, args)],
            capture_output=True, text=True, timeout=30, env=env, cwd=self.cwd,
        )

    def audit(self, code=0, root=None):
        result = self.run_cmd([CHECK, self.root if root is None else root])
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        doc = json.loads(result.stdout)
        self.assertEqual(doc["review_status"], "pending_human_review")
        self.assertIs(doc["redistribution_approved"], False)
        self.assertIs(doc["host_only"], True)
        return doc

    def codes(self, doc):
        return {issue["code"] for issue in doc["issues"]}

    def save(self):
        (self.root / LIC / "FIRMWARE_MANIFEST.json").write_text(json.dumps(self.manifest))

    def gpu(self):
        return self.manifest["categories"]["gpu"][0]

    def snapshot(self):
        result = {}
        for path in [self.root, *sorted(self.root.rglob("*"))]:
            st = path.lstat()
            if stat.S_ISLNK(st.st_mode):
                data = os.readlink(path)
            elif stat.S_ISREG(st.st_mode):
                data = path.read_bytes()
            else:
                data = None
            result[str(path.relative_to(self.root))] = (st.st_mode, st.st_mtime_ns, data)
        return result

    def test_inventory_from_staged_root_without_bundle_is_read_only(self):
        self.assertFalse(self.bundle.exists())
        before = self.snapshot()
        doc = self.audit()
        self.assertEqual(doc["result"], "pass")
        self.assertEqual(doc["issues"], [])
        self.assertEqual(doc["unlisted_firmware"], [])
        self.assertEqual(doc["upstream_tag"], "synthetic-1")
        self.assertEqual({item["category"] for item in doc["firmware"]}, set(CATS))
        for item in doc["firmware"]:
            cat = item["category"]
            entry = self.manifest["categories"][cat][0]
            self.assertEqual(item["path"], f"{FW}/{entry['path']}")
            self.assertEqual(item["sha256"], entry["sha256"])
            for key, rel in (("license", entry["license_file"]), ("whence", "docs/WHENCE")):
                data = (self.root / LIC / rel).read_bytes()
                self.assertEqual(item[key], {"path": f"{LIC}/{rel}", "sha256": sha(data), "size": len(data)})
        manifest = (self.root / LIC / "FIRMWARE_MANIFEST.json").read_bytes()
        self.assertEqual(doc["manifest"]["sha256"], sha(manifest))
        self.assertEqual(before, self.snapshot())
        self.assertEqual(list(self.cwd.iterdir()), [])

    def test_missing_and_empty_licenses_fail(self):
        license_path = self.root / LIC / "licenses/LICENCE.shared"
        original = license_path.read_bytes()
        for content in (b"", b" \n\t"):
            with self.subTest(content=content):
                license_path.write_bytes(content)
                self.assertIn("empty_license", self.codes(self.audit(1)))
        license_path.unlink()
        self.assertIn("missing_license", self.codes(self.audit(1)))
        license_path.write_bytes(original)
        del self.gpu()["license_file"]
        self.save()
        self.assertIn("missing_license", self.codes(self.audit(1)))
        self.gpu()["license_file"] = "docs/WHENCE"
        self.save()
        self.assertIn("invalid_license", self.codes(self.audit(1)))
        self.gpu()["license_file"] = "licenses/LICENCE.shared"
        self.save()
        (self.root / LIC / "docs/WHENCE").unlink()
        self.assertIn("missing_whence", self.codes(self.audit(1)))

    def test_non_redistributable_entries_fail(self):
        for value in (False, None, "true", 1):
            with self.subTest(value=value):
                self.gpu()["redistributable"] = value
                self.save()
                self.assertIn("not_redistributable", self.codes(self.audit(1)))
        del self.gpu()["redistributable"]
        self.save()
        self.assertIn("not_redistributable", self.codes(self.audit(1)))

    def test_changed_and_missing_firmware_fail(self):
        path = self.root / FW / "synthetic/gpu.bin.zst"
        path.write_bytes(b"changed synthetic firmware")
        doc = self.audit(1)
        self.assertIn("hash_mismatch", self.codes(doc))
        item = next(i for i in doc["firmware"] if i["category"] == "gpu")
        self.assertEqual(item["sha256"], sha(b"changed synthetic firmware"))
        path.unlink()
        self.assertIn("missing_file", self.codes(self.audit(1)))

    def test_symlinks_fail(self):
        outside = self.base / "outside"
        outside.write_bytes(b"outside synthetic content")
        for rel in (
            f"{FW}/synthetic/gpu.bin.zst",
            f"{LIC}/licenses/LICENCE.shared",
            f"{LIC}/docs/WHENCE",
            f"{LIC}/FIRMWARE_MANIFEST.json",
        ):
            with self.subTest(rel=rel):
                path = self.root / rel
                original = path.read_bytes()
                path.unlink()
                path.symlink_to(outside)
                try:
                    self.assertIn("symlink", self.codes(self.audit(1)))
                finally:
                    path.unlink()
                    path.write_bytes(original)
        extra = self.root / FW / "extra-link"
        extra.symlink_to(self.base / "missing")
        self.assertIn("symlink", self.codes(self.audit(1)))
        extra.unlink()
        directory = self.root / FW / "synthetic"
        moved = self.base / "moved"
        directory.rename(moved)
        directory.symlink_to(moved, target_is_directory=True)
        try:
            self.assertIn("symlink", self.codes(self.audit(1)))
        finally:
            directory.unlink()
            moved.rename(directory)
        self.audit()

    def test_unsafe_manifest_paths_fail(self):
        for field in ("path", "license_file", "whence_file"):
            target = self.manifest if field == "whence_file" else self.gpu()
            original = target[field]
            for value in ("../outside", "/etc/passwd", "a/../../outside", "a\\b", "%2e%2e/outside", "a//b"):
                with self.subTest(field=field, value=value):
                    target[field] = value
                    self.save()
                    self.assertIn("unsafe_path", self.codes(self.audit(1)))
            target[field] = original
        self.save()
        self.audit()

    def test_unlisted_firmware_is_reported_for_review(self):
        extra = f"{FW}/synthetic/extra.bin.zst"
        self.put(self.root / extra, b"unlisted synthetic firmware")
        legacy = self.root / "lib"
        legacy.unlink()
        self.put(self.root / "lib/firmware/legacy.bin", b"legacy synthetic firmware")
        self.put(self.root / LIC / "licenses/unused.txt", b"unused synthetic license")
        before = self.snapshot()
        doc = self.audit()
        self.assertEqual(doc["result"], "needs_review")
        self.assertEqual(
            [item["path"] for item in doc["unlisted_firmware"]],
            ["lib/firmware/legacy.bin", extra],
        )
        item = doc["unlisted_firmware"][1]
        self.assertEqual(item["sha256"], sha(b"unlisted synthetic firmware"))
        self.assertEqual(item["status"], "needs_review")
        self.assertEqual(doc["unlisted_license_files"][0]["path"], f"{LIC}/licenses/unused.txt")
        self.assertEqual(before, self.snapshot())

    def test_invalid_manifests_and_roots_fail(self):
        path = self.root / LIC / "FIRMWARE_MANIFEST.json"
        for content in ("{", "[]", '{"schema": "unknown"}', '{"schema": 1, "schema": 2}'):
            with self.subTest(content=content):
                path.write_text(content)
                self.assertIn("invalid_manifest", self.codes(self.audit(1)))
        path.unlink()
        doc = self.audit(1)
        self.assertIn("missing_file", self.codes(doc))
        self.assertEqual(len(doc["unlisted_firmware"]), len(CATS))
        link = self.base / "root-link"
        link.symlink_to(self.root, target_is_directory=True)
        for root in ("/", self.base / "missing", link, str(self.root) + "/../root"):
            with self.subTest(root=str(root)):
                self.assertEqual(self.audit(2, root=root)["result"], "error")


if __name__ == "__main__":
    unittest.main()
