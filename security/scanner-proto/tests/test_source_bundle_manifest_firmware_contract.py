#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for firmware documents in the corresponding-source bundle manifest."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import tarfile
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

class SourceBundleFirmware(FirmwareFixture):
    def setUp(self):
        super().setUp()
        self.cli = PROTO / "source_bundle_manifest.py"
        self.output = self.base / "manifest.json"

    def run_bundle(self, *extra, code=0):
        result = self.run_cmd([self.cli, "--repo-root", REPO, *extra])
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        return result

    def firmware(self, root=None):
        result = self.run_bundle("--firmware-root", self.root if root is None else root)
        return json.loads(result.stdout)

    def fails(self, root=None):
        result = self.run_bundle(
            "--firmware-root", self.root if root is None else root,
            "--out", self.output, code=2,
        )
        self.assertIn("FAIL", result.stderr)
        self.assertFalse(self.output.exists())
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
        default = json.loads(self.run_bundle().stdout)
        self.run_bundle("--firmware-root", self.root, "--out", self.output)
        doc = json.loads(self.output.read_text(encoding="utf-8"))
        item = doc["firmware"]
        self.assertEqual(item["status"], "PENDING_HUMAN_SIGNOFF")
        self.assertEqual(item["review_status"], "pending_human_review")
        self.assertIs(item["human_signoff_required"], True)
        self.assertIs(item["redistribution_approved"], False)
        self.assertIs(doc["public_release_human_review_still_required"], True)
        self.assertEqual(doc["legal_review"]["status"], "PENDING_HUMAN_SIGNOFF")
        self.assertEqual(doc["components"], default["components"])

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
            self.assertEqual(f["bundle_path"], "licenses/firmware/" + f["path"][len(LIC) + 1:])
        self.assertEqual(doc["manifest_sha256"], self.digest(doc, "manifest_sha256"))

        offer = json.loads(self.run_cmd([
            PROTO / "source_offer_audit.py", "--repo-root", REPO, "--json",
            "--firmware-root", self.root,
        ]).stdout)["legal_review_checklist"]["items"][-1]
        stripped = json.loads(json.dumps(item))
        for f in stripped["files"]:
            del f["bundle_path"]
        self.assertEqual(stripped, offer)
        self.assertEqual(before, self.snapshot())

    def test_default_manifest_does_not_include_firmware(self):
        first = json.loads(self.run_bundle().stdout)
        (self.root / LIC / "docs/WHENCE").unlink()
        second = json.loads(self.run_bundle().stdout)
        self.assertEqual(first, second)
        self.assertNotIn("firmware", first)
        self.assertNotIn("wcos-firmware", json.dumps(first))
        self.run_bundle("--out", self.output)
        self.run_bundle("--verify", self.output)
        self.run_bundle("--verify", self.output, "--firmware-root", self.root, code=2)

    def test_verification_detects_changed_firmware_documents(self):
        self.run_bundle("--firmware-root", self.root, "--out", self.output)
        self.run_bundle("--verify", self.output, "--firmware-root", self.root)
        self.run_bundle("--verify", self.output, code=2)
        path = self.root / LIC / "licenses/LICENCE.shared"
        original = path.read_bytes()
        path.write_bytes(b"Changed synthetic license.\n")
        self.run_bundle("--verify", self.output, "--firmware-root", self.root, code=2)
        path.unlink()
        self.run_bundle("--verify", self.output, "--firmware-root", self.root, code=2)
        path.write_bytes(original)

        doc = json.loads(self.output.read_text(encoding="utf-8"))
        doc["firmware"]["review_status"] = "approved"
        doc["manifest_sha256"] = self.digest(doc, "manifest_sha256")
        self.output.write_text(json.dumps(doc), encoding="utf-8")
        self.run_bundle("--verify", self.output, "--firmware-root", self.root, code=2)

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

    def test_outputs_cannot_modify_firmware_root(self):
        before = self.snapshot()
        self.run_bundle("--firmware-root", self.root, "--out", self.root / "new-manifest.json", code=2)
        self.run_bundle("--firmware-root", self.root, "--out", self.root / LIC / "docs/WHENCE", code=2)
        self.assertEqual(before, self.snapshot())


    def test_layout_includes_firmware_documents(self):
        spec = importlib.util.spec_from_file_location("wcos_bundle_firmware_test", self.cli)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
        base = json.loads(self.run_bundle().stdout)
        args = []
        for comp, rec in base["components"].items():
            pinned = rec["version"]
            upstream = mod._upstream_version(comp, pinned)
            files = {}
            for item in rec["licence"]["files"]:
                name = item["bundle_path"].removeprefix(f"licenses/{comp}/")
                files[name] = b"Synthetic licence text for testing.\n"
            if comp == "linux-kernel":
                parts = (pinned.split(".") + ["0"])[:3]
                files["Makefile"] = (
                    f"VERSION = {parts[0]}\nPATCHLEVEL = {parts[1]}\n"
                    f"SUBLEVEL = {parts[2]}\nEXTRAVERSION =\n"
                ).encode()
            elif comp == "wine":
                files["VERSION"] = f"Wine version {upstream}\n".encode()
            else:
                files["meson.build"] = (
                    f"project('gtk', 'c',\n  version: '{upstream}',\n"
                    "  license: 'LGPL-2.1-or-later')\n"
                ).encode()
            if comp != "linux-kernel":
                files["debian/changelog"] = f"{comp} ({pinned}) unstable; urgency=medium\n".encode()
            archive = self.base / f"{comp}.orig.tar.gz"
            with tarfile.open(archive, "w:gz") as tf:
                for name, data in files.items():
                    info = tarfile.TarInfo(f"{comp}-src/{name}")
                    info.size = len(data)
                    tf.addfile(info, io.BytesIO(data))
            args += ["--source-archive", f"{comp}={archive}"]

        self.run_bundle("--firmware-root", self.root, "--out", self.output, *args)
        doc = json.loads(self.output.read_text(encoding="utf-8"))
        report = json.loads(self.run_bundle(
            "--check-layout", self.output, "--firmware-root", self.root, *args
        ).stdout)
        self.assertEqual(report["firmware"], doc["firmware"])
        self.assertEqual(report["firmware"]["review_status"], "pending_human_review")
        self.assertEqual(
            [f["sha256"] for f in report["layout"] if f["component"] == "firmware"],
            [f["sha256"] for f in doc["firmware"]["files"]],
        )
        self.run_bundle("--check-layout", self.output, *args, code=2)
        self.run_bundle(
            "--check-layout", self.output, "--firmware-root", self.root,
            "--layout-out", self.root / "layout.json", *args, code=2,
        )
        self.assertFalse((self.root / "layout.json").exists())

if __name__ == "__main__":
    unittest.main()
