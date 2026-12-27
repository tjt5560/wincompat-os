#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for firmware documents in the source-offer legal-review checklist."""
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


class FirmwareFixture(unittest.TestCase):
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

class SourceOfferFirmware(FirmwareFixture):
    def setUp(self):
        super().setUp()
        self.audit_cli = PROTO / "source_offer_audit.py"
        self.output = self.base / "audit.json"
        self.checklist = self.base / "checklist.json"

    def run_audit(self, *extra, code=0):
        result = self.run_cmd([self.audit_cli, "--repo-root", REPO, "--json", *extra])
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        return result

    def firmware(self, root=None):
        result = self.run_audit(
            "--firmware-root", self.root if root is None else root,
            "--out", self.output, "--checklist-out", self.checklist,
        )
        return json.loads(result.stdout)

    def fails(self, root=None):
        result = self.run_audit(
            "--firmware-root", self.root if root is None else root,
            "--out", self.output, "--checklist-out", self.checklist, code=2,
        )
        self.assertIn("FAIL", result.stderr)
        self.assertFalse(self.output.exists())
        self.assertFalse(self.checklist.exists())
        return result

    def save(self):
        (self.root / LIC / "FIRMWARE_MANIFEST.json").write_text(json.dumps(self.manifest))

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

    @staticmethod
    def digest(doc, key):
        body = dict(doc)
        body.pop(key)
        return sha(json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode())

    def test_firmware_documents_are_added_pending_human_review(self):
        before = self.snapshot()
        default = json.loads(self.run_audit().stdout)
        doc = self.firmware()
        checklist = doc["legal_review_checklist"]
        self.assertEqual(json.loads(self.checklist.read_text()), checklist)
        self.assertEqual(json.loads(self.output.read_text()), doc)
        self.assertEqual(checklist["items"][:-1], default["legal_review_checklist"]["items"])
        item = checklist["items"][-1]
        self.assertEqual(item["id"], "GATE2-FIRMWARE-01")
        self.assertEqual(item["status"], "PENDING_HUMAN_SIGNOFF")
        self.assertEqual(item["review_status"], "pending_human_review")
        self.assertIs(item["human_signoff_required"], True)
        self.assertIs(item["redistribution_approved"], False)
        self.assertIs(checklist["public_release_human_review_still_required"], True)
        self.assertIs(doc["public_release_human_review_still_required"], True)

        expected = {f"{LIC}/docs/WHENCE": "whence"}
        for entries in self.manifest["categories"].values():
            for entry in entries:
                expected[f"{LIC}/{entry['license_file']}"] = "license"
        self.assertEqual({f["path"]: f["kind"] for f in item["files"]}, expected)
        self.assertEqual(len(item["files"]), len(expected))
        for f in item["files"]:
            data = (self.root / f["path"]).read_bytes()
            self.assertEqual(f["sha256"], sha(data))
            self.assertEqual(f["size_bytes"], len(data))
            self.assertEqual(f["status"], "PENDING_HUMAN_SIGNOFF")
        self.assertEqual(checklist["checklist_sha256"], self.digest(checklist, "checklist_sha256"))
        self.assertEqual(doc["audit_sha256"], self.digest(doc, "audit_sha256"))
        self.assertEqual(before, self.snapshot())

    def test_default_audit_does_not_include_firmware(self):
        first = json.loads(self.run_audit().stdout)
        (self.root / LIC / "docs/WHENCE").unlink()
        second = json.loads(self.run_audit().stdout)
        self.assertEqual(first, second)
        self.assertEqual(
            [item["id"] for item in first["legal_review_checklist"]["items"]],
            ["GATE2-DOC-01", "GATE2-LINUX-01", "GATE2-WINE-01", "GATE2-GTK4-01", "GATE2-OFFER-01"],
        )
        self.assertNotIn("wcos-firmware", json.dumps(first))

    def test_missing_and_empty_documents_fail(self):
        for rel in (f"{LIC}/licenses/LICENCE.shared", f"{LIC}/docs/WHENCE"):
            path = self.root / rel
            original = path.read_bytes()
            for content in (None, b"", b" \n\t"):
                with self.subTest(rel=rel, content=content):
                    if content is None:
                        path.unlink()
                    else:
                        path.write_bytes(content)
                    try:
                        self.fails()
                    finally:
                        path.write_bytes(original)
        entry = self.manifest["categories"]["gpu"][0]
        del entry["license_file"]
        self.save()
        self.fails()

    def test_symlinks_fail(self):
        outside = self.base / "outside"
        outside.write_bytes(b"outside synthetic license")
        for rel in (f"{LIC}/licenses/LICENCE.shared", f"{LIC}/docs/WHENCE",
                    f"{LIC}/FIRMWARE_MANIFEST.json"):
            with self.subTest(rel=rel):
                path = self.root / rel
                original = path.read_bytes()
                path.unlink()
                path.symlink_to(outside)
                try:
                    self.fails()
                finally:
                    path.unlink()
                    path.write_bytes(original)
        extra = self.root / LIC / "dangling"
        extra.symlink_to(self.base / "missing")
        self.fails()
        extra.unlink()

        directory = self.root / LIC / "licenses"
        moved = self.base / "moved-licenses"
        directory.rename(moved)
        directory.symlink_to(moved, target_is_directory=True)
        self.fails()
        directory.unlink()
        moved.rename(directory)

        link = self.base / "root-link"
        link.symlink_to(self.root, target_is_directory=True)
        self.fails(root=link)

    def test_unsafe_paths_fail(self):
        entry = self.manifest["categories"]["gpu"][0]
        for target, field in ((entry, "license_file"), (self.manifest, "whence_file"), (entry, "path")):
            original = target[field]
            for value in ("../outside", "/etc/passwd", "a/../../outside", "a\\b", "%2e%2e/outside", "a//b"):
                with self.subTest(field=field, value=value):
                    target[field] = value
                    self.save()
                    self.fails()
            target[field] = original
        self.save()
        for root in ("", "/", self.base / "missing", str(self.root) + "/../root"):
            with self.subTest(root=str(root)):
                self.fails(root=root)

    def test_additional_license_documents_are_included(self):
        rel = f"{LIC}/licenses/additional.txt"
        self.put(self.root / rel, b"Additional synthetic license.\n")
        item = self.firmware()["legal_review_checklist"]["items"][-1]
        extra = next(f for f in item["files"] if f["path"] == rel)
        self.assertIs(extra["declared"], False)
        self.assertEqual(extra["sha256"], sha(b"Additional synthetic license.\n"))
        self.assertEqual(extra["status"], "PENDING_HUMAN_SIGNOFF")

    def test_outputs_cannot_modify_firmware_root(self):
        before = self.snapshot()
        for flag in ("--out", "--checklist-out"):
            with self.subTest(flag=flag):
                self.run_audit("--firmware-root", self.root, flag, self.root / LIC / "docs/WHENCE", code=2)
        self.assertEqual(before, self.snapshot())


if __name__ == "__main__":
    unittest.main()
