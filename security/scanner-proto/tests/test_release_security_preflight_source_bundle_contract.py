#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for the optional source bundle manifest check in the release preflight."""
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

class ReleaseSourceBundlePreflight(FirmwareFixture):
    def setUp(self):
        super().setUp()
        self.prepare()
        self.preflight = PROTO / "release_security_preflight.py"
        self.saved = self.base / "source-bundle.json"
        self.generate(self.saved, firmware=True)

    def generate(self, path, firmware):
        args = [PROTO / "source_bundle_manifest.py", "--repo-root", REPO, "--out", path]
        if firmware:
            args += ["--firmware-root", self.root]
        result = self.run_cmd(args)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def run_preflight(self, *extra, code=0):
        result = self.run_cmd([self.preflight, "--repo-root", REPO, "--json", *extra])
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        return json.loads(result.stdout) if result.stdout else None

    def firmware_args(self):
        return ["--firmware-root", self.root, "--firmware-build-manifest", self.build]

    def check(self, code=0, manifest=None, extra=()):
        doc = self.run_preflight(
            *self.firmware_args(),
            "--source-bundle-manifest", self.saved if manifest is None else manifest,
            *extra, code=code,
        )
        self.assertIsNotNone(doc)
        self.assertIs(doc["public_release_ready"], False)
        gate = doc["automated_gates"]["source_bundle_manifest"]
        for item in (gate, doc["automated_gates"]["firmware_license_audit"]):
            self.assertEqual(item["review_status"], "pending_human_review")
            self.assertIs(item["redistribution_approved"], False)
        pending = [g for g in doc["remaining_human_gates"] if g["id"] == "firmware_license_review"]
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["status"], "PENDING_HUMAN_ACTION")
        if code == 0:
            self.assertIs(gate["passed"], True)
            self.assertEqual(gate["status"], "PASS")
            self.assertEqual(gate["errors"], [])
        else:
            self.assertIs(gate["passed"], False)
            self.assertEqual(gate["status"], "FAIL")
            self.assertTrue(gate["errors"])
            self.assertIs(doc["all_automated_gates_passed"], False)
            self.assertIs(doc["preview_usb_ready"], False)
            self.assertIn("source_bundle_manifest", doc["failing_automated_gates"])
        return doc, gate

    def rewrite(self, change):
        doc = json.loads(self.saved.read_text())
        change(doc)
        doc.pop("manifest_sha256", None)
        body = json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        doc["manifest_sha256"] = sha(body)
        self.saved.write_text(json.dumps(doc))

    def test_matching_manifest_passes_without_approving_firmware(self):
        paths = [self.saved, self.build, *sorted(p for p in self.root.rglob("*") if p.is_file())]
        before = {p: p.read_bytes() for p in paths}
        output = self.base / "report.json"
        doc, gate = self.check(extra=("--out", output))
        saved = json.loads(self.saved.read_text())
        self.assertEqual(gate["manifest_sha256"], saved["manifest_sha256"])
        self.assertEqual(
            gate["firmware_files"],
            [{k: f[k] for k in ("path", "kind", "sha256")} for f in saved["firmware"]["files"]],
        )
        self.assertEqual(json.loads(output.read_text()), doc)
        self.assertEqual(before, {p: p.read_bytes() for p in paths})
        self.run_preflight(*self.firmware_args(), "--source-bundle-manifest", self.saved,
                           "--require-public-ready", code=2)

    def test_default_and_firmware_only_preflights_are_unchanged(self):
        default = self.run_preflight()
        self.assertEqual(set(default["automated_gates"]), {
            "checklist_doc", "secret_leak_audit", "license_and_spdx_parity",
            "standing_defaults", "precompiled_yara_loader",
        })
        self.assertNotIn("source_bundle_manifest", json.dumps(default))
        firmware = self.run_preflight(*self.firmware_args())
        self.assertEqual(set(firmware["automated_gates"]),
                         set(default["automated_gates"]) | {"firmware_license_audit"})
        self.assertEqual(default["remaining_human_gates"], firmware["remaining_human_gates"][:-1])

    def test_manifest_without_firmware_section_fails(self):
        plain = self.base / "plain-source-bundle.json"
        self.generate(plain, firmware=False)
        _, gate = self.check(code=2, manifest=plain)
        self.assertIn("no firmware section", " ".join(gate["errors"]))
        for value in (None, {}, []):
            with self.subTest(value=value):
                self.rewrite(lambda d: d.__setitem__("firmware", value))
                _, gate = self.check(code=2)
                self.assertIn("no firmware section", " ".join(gate["errors"]))

    def test_verification_failures_block_preflight(self):
        original = self.saved.read_bytes()
        changes = (
            lambda d: d["components"]["wine"].__setitem__("version", "0.0.0"),
            lambda d: d["firmware"].__setitem__("review_status", "approved"),
            lambda d: d["firmware"].__setitem__("redistribution_approved", True),
            lambda d: d.__setitem__("public_release_human_review_still_required", False),
        )
        for change in changes:
            self.saved.write_bytes(original)
            self.rewrite(change)
            self.check(code=2)
        for content in (b"not json", b"[]", b'{"schema": 1, "schema": 2}'):
            with self.subTest(content=content):
                self.saved.write_bytes(content)
                self.check(code=2)
        self.saved.write_bytes(original)
        self.check(code=2, manifest=self.base / "missing.json")
        self.run_preflight(*self.firmware_args(), "--source-bundle-manifest", "", code=2)
        link = self.base / "link.json"
        link.symlink_to(self.saved)
        self.check(code=2, manifest=link)

    def test_changed_or_missing_staged_licenses_fail(self):
        for rel in (f"{LIC}/licenses/LICENCE.shared", f"{LIC}/docs/WHENCE"):
            path = self.root / rel
            original = path.read_bytes()
            for content in (b"Changed synthetic document.\n", None):
                with self.subTest(rel=rel, content=content):
                    try:
                        if content is None:
                            path.unlink()
                        else:
                            path.write_bytes(content)
                        # Refresh the build manifest so only the saved source bundle is stale.
                        self.build.unlink()
                        if content is not None:
                            self.create_build()
                        _, gate = self.check(code=2)
                        if content is not None:
                            self.assertIn("no longer match", " ".join(gate["errors"]))
                    finally:
                        path.write_bytes(original)
                        if self.build.exists():
                            self.build.unlink()
                        self.create_build()
        extra = self.root / LIC / "licenses/LICENCE.extra"
        extra.write_bytes(b"Additional synthetic license.\n")
        self.check(code=2)

    def test_requires_firmware_root_and_protects_saved_manifest(self):
        original = self.saved.read_bytes()
        output = self.base / "report.json"
        self.run_preflight("--source-bundle-manifest", self.saved, "--out", output, code=2)
        self.assertFalse(output.exists())
        self.run_preflight(*self.firmware_args(), "--source-bundle-manifest", self.saved,
                           "--out", self.saved, code=2)
        self.assertEqual(self.saved.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
