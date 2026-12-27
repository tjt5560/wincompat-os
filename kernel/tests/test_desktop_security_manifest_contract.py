# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for desktop security files in build manifests."""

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
IMAGE = ROOT / "kernel/systemd-image"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


manifest = load("wcos_security_build_manifest", IMAGE / "build_manifest.py")
archive = load("wcos_security_manifest_archive", IMAGE / "desktop/stage_archive_hook.py")
status = load("wcos_security_manifest_status", IMAGE / "desktop/stage_security_status.py")


class DesktopSecurityManifestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wcos-security-manifest-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.root = self.base / "rootfs"
        self.root.mkdir()
        self.output = self.base / "manifest.json"
        for _, guest, required in manifest.COMPONENT_SPECS:
            if required:
                self.put(guest, b'{"enabled": false}' if guest.endswith(".json") else guest.encode())
        self.put("/etc/group", b"wcos-users:x:1000:wcos-user\n")
        self.put("/etc/passwd", b"wcos-user:x:1000:1000::/:/bin/sh\nwcos-app:x:1001:1001::/:/bin/sh\n")
        self.put("/etc/wcos/security/broker.json", (ROOT / "security/scanner-proto/dbus/broker.guest.json").read_bytes())
        installed = archive.stage(self.root) + status.stage(self.root)
        self.staged = {"/" + str(path.relative_to(self.root) if path.is_absolute() else path) for path in installed}
        self.staged.add("/etc/wcos/security/broker.json")
        self.link = self.path(manifest.DESKTOP_SECURITY_LINK)

    def path(self, guest: str) -> Path:
        return self.root / guest.lstrip("/")

    def put(self, guest: str, data: bytes):
        path = self.path(guest)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def verify(self, data: dict) -> list[str]:
        self.output.write_text(json.dumps(data), encoding="utf-8")
        return manifest.verify_manifest(self.output, self.root)

    def cli(self, *args: str):
        return subprocess.run(
            [sys.executable, "-B", str(IMAGE / "build_manifest.py"), "--rootfs", str(self.root), *args],
            capture_output=True, text=True, timeout=30,
        )

    def legacy(self) -> dict:
        data = manifest.build_manifest(self.root)
        data.pop("desktop_security_version")
        original = {name for name, _, _ in manifest.COMPONENT_SPECS}
        data["components"] = {name: entry for name, entry in data["components"].items() if name in original}
        return data

    def test_records_every_staged_security_file(self):
        data = manifest.build_manifest(self.root)
        self.assertEqual(data["desktop_security_version"], 1)
        recorded = {entry["guest_path"]: entry for entry in data["components"].values()}
        self.assertTrue(self.staged)
        for guest in sorted(self.staged):
            with self.subTest(guest=guest):
                self.assertIn(guest, recorded)
                content = self.path(guest).read_bytes()
                self.assertIs(recorded[guest]["present"], True)
                self.assertEqual(recorded[guest]["sha256"], hashlib.sha256(content).hexdigest())
                self.assertEqual(recorded[guest]["size_bytes"], len(content))
        self.assertEqual(manifest.serialize_manifest(data), manifest.serialize_manifest(manifest.build_manifest(self.root)))
        self.assertEqual(self.verify(data), [])

    def test_missing_or_changed_files_fail(self):
        data = manifest.build_manifest(self.root)
        for guest in sorted(self.staged):
            path = self.path(guest)
            original = path.read_bytes()
            with self.subTest(guest=guest, change="missing"):
                path.unlink()
                try:
                    self.assertTrue(self.verify(data))
                    with self.assertRaises(manifest.ManifestError):
                        manifest.build_manifest(self.root)
                finally:
                    path.write_bytes(original)
            with self.subTest(guest=guest, change="modified"):
                changed = bytes([original[0] ^ 1]) + original[1:] if original else b"x"
                path.write_bytes(changed)
                try:
                    errors = self.verify(data)
                    self.assertTrue(any("sha256 mismatch" in error for error in errors), errors)
                finally:
                    path.write_bytes(original)
        self.assertEqual(self.verify(data), [])

    def test_removed_or_altered_records_fail(self):
        data = manifest.build_manifest(self.root)
        original = {name for name, _, _ in manifest.COMPONENT_SPECS}
        for name in sorted(set(data["components"]) - original):
            with self.subTest(component=name):
                changed = copy.deepcopy(data)
                del changed["components"][name]
                self.assertIn(f"missing component record: {name}", self.verify(changed))
                changed = copy.deepcopy(data)
                changed["components"][name]["present"] = False
                self.assertTrue(self.verify(changed))
                changed = copy.deepcopy(data)
                changed["components"][name]["guest_path"] = "/usr/libexec/wcos/wcos-shell"
                self.assertTrue(self.verify(changed))
        for value in (None, True, 0, 2, "1"):
            with self.subTest(version=value):
                changed = copy.deepcopy(data)
                changed["desktop_security_version"] = value
                self.assertTrue(self.verify(changed))
        changed = copy.deepcopy(data)
        del changed["desktop_security_version"]
        self.assertTrue(self.verify(changed))

    def test_older_manifests_still_verify(self):
        legacy = self.legacy()
        self.assertEqual(self.verify(legacy), [])
        self.path("/usr/libexec/wcos/archive_scan_hook.py").unlink()
        self.link.unlink()
        self.assertEqual(self.verify(legacy), [])
        self.path("/usr/libexec/wcos/wcos-shell").write_bytes(b"changed shell")
        self.assertTrue(any("wcos-shell: sha256 mismatch" in error for error in self.verify(legacy)))

    def test_non_desktop_manifest_does_not_require_desktop_security(self):
        self.path("/usr/libexec/wcos/archive_scan_hook.py").unlink()
        data = manifest.build_manifest(self.root, wcos_desktop=False)
        self.assertNotIn("desktop_security_version", data)
        self.assertEqual(set(data["components"]), {name for name, _, _ in manifest.COMPONENT_SPECS})
        self.assertEqual(self.verify(data), [])

    def test_additional_rules_are_recorded_and_verified(self):
        guest = "/usr/lib/wcos/security/rules/extra/additional.yar"
        before = manifest.build_manifest(self.root)
        self.put(guest, b"// additional rule\n")
        self.assertTrue(any("unrecorded security rule" in error for error in self.verify(before)))
        data = manifest.build_manifest(self.root)
        self.assertEqual(self.verify(data), [])
        self.path(guest).write_bytes(b"// changed rule\n")
        self.assertTrue(self.verify(data))
        self.path(guest).unlink()
        self.assertTrue(self.verify(data))
        self.put(guest, b"// additional rule\n")
        unsafe = copy.deepcopy(data)
        unsafe["components"]["security-rule:../../outside"] = copy.deepcopy(data["components"]["security-rule:extra/additional.yar"])
        self.assertTrue(any("unsafe security rule path" in error for error in self.verify(unsafe)))

    def test_symlinks_and_service_enablement(self):
        data = manifest.build_manifest(self.root)
        for guest in ("/usr/libexec/wcos/archive_scan_hook.py", "/usr/lib/wcos/security/rules/wcos-test.yar"):
            path = self.path(guest)
            original = path.read_bytes()
            outside = self.base / "outside"
            outside.write_bytes(original)
            path.unlink()
            path.symlink_to(outside)
            try:
                self.assertTrue(self.verify(data))
                with self.assertRaises(manifest.ManifestError):
                    manifest.build_manifest(self.root)
            finally:
                path.unlink()
                path.write_bytes(original)
        self.link.unlink()
        self.assertTrue(self.verify(data))
        self.link.symlink_to("/etc/systemd/system/wcos-desktop.service")
        self.assertTrue(self.verify(data))
        with self.assertRaises(manifest.ManifestError):
            manifest.build_manifest(self.root)
        self.link.unlink()
        self.link.symlink_to(manifest.DESKTOP_SECURITY_LINK_TARGET)
        self.assertEqual(self.verify(data), [])

    def test_cli_generation_and_verification(self):
        result = self.cli("--output", str(self.output))
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.cli("--verify", str(self.output))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.path("/usr/libexec/wcos/wcos_security_status_publisher.py").unlink()
        result = self.cli("--verify", str(self.output))
        self.assertEqual(result.returncode, 1)
        self.assertIn("security-status-publisher", result.stderr)


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main()
