#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for cross-checking synthetic firmware against a build manifest."""
from __future__ import annotations

import copy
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

    def create_build(self, include=True, output=None):
        output = self.build if output is None else output
        args = [REPO / "kernel/systemd-image/build_manifest.py", "--rootfs", self.root,
                "--output", output, "--wcos-desktop", "0"]
        if include:
            args.append("--include-firmware")
        result = self.run_cmd(args)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return json.loads(output.read_text())

    def prepare(self):
        for guest in (
            "/usr/libexec/wcos/wcos-shell",
            "/usr/lib/wcos/security/wcos_open_gate.py",
            "/usr/bin/wcos-open",
            "/usr/libexec/wcos/wcos_d3d.py",
            "/usr/libexec/wcos/wcos-run-helper",
            "/usr/lib/wcos/desktop_metadata.py",
            "/usr/lib/wcos/gpu_tiers.py",
            "/usr/lib/wcos/wcos-hung.exe",
            "/usr/bin/wcos-explorer",
        ):
            self.put(self.root / guest.lstrip("/"), b"synthetic system file\n")
        self.put(self.root / "etc/wcos/security/open-gate.json", b'{"enabled": false}')
        self.build = self.base / "build.json"
        self.doc = self.create_build()
        self.records = self.doc["firmware"]["files"]

    def cross(self, code=0, build=None, root=None):
        args = [CHECK, self.root if root is None else root,
                "--build-manifest", self.build if build is None else build]
        result = self.run_cmd(args)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        doc = json.loads(result.stdout)
        self.assertEqual(doc["review_status"], "pending_human_review")
        self.assertIs(doc["redistribution_approved"], False)
        self.assertIs(doc["host_only"], True)
        return doc

    def default(self, code=0):
        result = self.run_cmd([CHECK, self.root])
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        doc = json.loads(result.stdout)
        self.assertNotIn("build_manifest", doc)
        self.assertEqual(doc["review_status"], "pending_human_review")
        return doc

    def write_build(self, doc):
        self.build.write_text(json.dumps(doc))

    def assert_issue(self, doc, code, path=None):
        self.assertEqual(doc["result"], "fail")
        self.assertEqual(doc["build_manifest"]["result"], "fail")
        matches = [i for i in doc["issues"] if i["code"] == code and (path is None or i["path"] == path)]
        self.assertTrue(matches, json.dumps(doc, indent=2))

    def snapshot(self):
        result = {}
        for path in [self.root, *sorted(self.root.rglob("*")), self.build]:
            st = path.lstat()
            if stat.S_ISLNK(st.st_mode):
                data = os.readlink(path)
            elif stat.S_ISREG(st.st_mode):
                data = path.read_bytes()
            else:
                data = None
            result[str(path.relative_to(self.base))] = (st.st_mode, st.st_mtime_ns, data)
        return result


class FirmwareBuildManifestAudit(FirmwareFixture):
    def setUp(self):
        super().setUp()
        self.prepare()

    def test_matching_build_manifest_is_read_only(self):
        before = self.snapshot()
        doc = self.cross()
        self.assertEqual(doc["result"], "pass")
        self.assertEqual(doc["issues"], [])
        self.assertEqual(len(self.records), 11)
        self.assertEqual(doc["build_manifest"], {
            "result": "pass",
            "sha256": sha(self.build.read_bytes()),
            "recorded_count": len(self.records),
            "matched_count": len(self.records),
        })
        default = self.default()
        del doc["build_manifest"]
        self.assertEqual(doc, default)
        self.assertEqual(before, self.snapshot())
        self.assertEqual(list(self.cwd.iterdir()), [])

    def test_build_manifest_without_firmware_records_fails(self):
        plain = self.create_build(include=False, output=self.base / "plain.json")
        self.assertNotIn("firmware", plain)
        self.assert_issue(self.cross(1, build=self.base / "plain.json"), "missing_build_firmware")
        for section in (None, {}, {"version": 1, "files": {}}):
            with self.subTest(section=section):
                doc = copy.deepcopy(self.doc)
                doc["firmware"] = section
                self.write_build(doc)
                self.assert_issue(self.cross(1), "missing_build_firmware")

    def test_changed_or_missing_staged_files_fail(self):
        targets = [
            f"{FW}/synthetic/gpu.bin.zst",
            f"{LIC}/licenses/LICENCE.shared",
            f"{LIC}/docs/WHENCE",
            f"{LIC}/FIRMWARE_MANIFEST.json",
        ]
        for rel in targets:
            path = self.root / rel
            original = path.read_bytes()
            with self.subTest(rel=rel, change="same size"):
                changed = bytes([original[0] ^ 1]) + original[1:]
                if rel.endswith("FIRMWARE_MANIFEST.json"):
                    changed = original.replace(b"synthetic-1", b"synthetic-2")
                path.write_bytes(changed)
                try:
                    self.assert_issue(self.cross(1), "build_hash_mismatch", rel)
                finally:
                    path.write_bytes(original)
            with self.subTest(rel=rel, change="size"):
                path.write_bytes(original + b"\n")
                try:
                    doc = self.cross(1)
                    self.assert_issue(doc, "build_size_mismatch", rel)
                    self.assert_issue(doc, "build_hash_mismatch", rel)
                finally:
                    path.write_bytes(original)
            with self.subTest(rel=rel, change="missing"):
                path.unlink()
                try:
                    self.assert_issue(self.cross(1), "build_missing_file", rel)
                finally:
                    path.write_bytes(original)
        self.cross()

    def test_record_differences_fail(self):
        rel = f"{LIC}/docs/WHENCE"
        guest = "/" + rel
        doc = copy.deepcopy(self.doc)
        doc["firmware"]["files"][guest]["size_bytes"] += 1
        self.write_build(doc)
        self.assert_issue(self.cross(1), "build_size_mismatch", rel)

        for key in sorted(self.records):
            with self.subTest(removed=key):
                doc = copy.deepcopy(self.doc)
                del doc["firmware"]["files"][key]
                self.write_build(doc)
                self.assert_issue(self.cross(1), "build_missing_record", key[1:])

        extra = f"{FW}/synthetic/extra.bin.zst"
        doc = copy.deepcopy(self.doc)
        doc["firmware"]["files"]["/" + extra] = {"sha256": sha(b"extra"), "size_bytes": 5}
        self.write_build(doc)
        result = self.cross(1)
        self.assert_issue(result, "build_extra_record", extra)
        self.assert_issue(result, "build_missing_file", extra)
        self.put(self.root / extra, b"extra")
        result = self.cross(1)
        self.assert_issue(result, "build_extra_record", extra)
        self.assert_issue(result, "build_extra_file", extra)

    def test_extra_staged_files_fail_only_cross_check(self):
        for rel in (f"{FW}/synthetic/extra.bin.zst", f"{LIC}/licenses/unused.txt", "lib/firmware/legacy.bin"):
            with self.subTest(rel=rel):
                if rel.startswith("lib/"):
                    (self.root / "lib").unlink()
                path = self.root / rel
                self.put(path, b"extra synthetic content")
                try:
                    self.assert_issue(self.cross(1), "build_extra_file", rel)
                    self.assertEqual(self.default()["result"], "needs_review")
                finally:
                    path.unlink()
                    if rel.startswith("lib/"):
                        shutil.rmtree(self.root / "lib")
                        (self.root / "lib").symlink_to("usr/lib", target_is_directory=True)
        self.cross()

    def test_invalid_and_unsafe_build_manifests_fail(self):
        for guest in ("/usr/lib/firmware/../../outside", "/etc/passwd", "usr/lib/firmware/a", "/usr/lib/firmware/%2e%2e/a"):
            with self.subTest(guest=guest):
                doc = copy.deepcopy(self.doc)
                doc["firmware"]["files"][guest] = {"sha256": sha(b"x"), "size_bytes": 1}
                self.write_build(doc)
                self.assert_issue(self.cross(1), "unsafe_path", guest)

        guest = f"/{FW}/synthetic/gpu.bin.zst"
        for bad in (
            {"sha256": "bad", "size_bytes": 1},
            {"sha256": sha(b"x"), "size_bytes": True},
            {"sha256": sha(b"x")},
        ):
            with self.subTest(bad=bad):
                doc = copy.deepcopy(self.doc)
                doc["firmware"]["files"][guest] = bad
                self.write_build(doc)
                self.assert_issue(self.cross(1), "invalid_build_firmware")

        for content in ("{", "[]", '{"firmware": {}, "firmware": {}}',
                        '{"firmware": {"version": 2, "files": {"x": {}}}}'):
            with self.subTest(content=content):
                self.build.write_text(content)
                doc = self.cross(1)
                self.assertEqual(doc["build_manifest"]["result"], "fail")

        self.write_build(self.doc)
        self.assert_issue(self.cross(1, build=self.base / "missing.json"), "invalid_build_manifest")
        self.assert_issue(self.cross(1, build=""), "invalid_build_manifest")
        link = self.base / "build-link.json"
        link.symlink_to(self.build)
        self.assert_issue(self.cross(1, build=link), "symlink")
        self.assertEqual(self.cross(2, root=self.base / "missing")["result"], "error")

    def test_symlinked_recorded_file_and_license_failures_remain(self):
        path = self.root / LIC / "docs/WHENCE"
        original = path.read_bytes()
        outside = self.base / "outside"
        outside.write_bytes(original)
        path.unlink()
        path.symlink_to(outside)
        self.assert_issue(self.cross(1), "symlink", f"{LIC}/docs/WHENCE")
        path.unlink()
        path.write_bytes(original)

        self.manifest["categories"]["gpu"][0]["redistributable"] = False
        (self.root / LIC / "FIRMWARE_MANIFEST.json").write_text(json.dumps(self.manifest))
        self.build.unlink()
        self.create_build()
        doc = self.cross(1)
        self.assertIn("not_redistributable", {i["code"] for i in doc["issues"]})


if __name__ == "__main__":
    unittest.main()
