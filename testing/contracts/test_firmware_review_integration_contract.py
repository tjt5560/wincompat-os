#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration from staged firmware and its build manifest to security reviews."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
FW = "usr/lib/firmware"
LIC = "usr/share/licenses/wcos-firmware"


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


FIXTURE = load("firmware_review_fixture",
               "testing/contracts/test_firmware_system_check_integration_contract.py")
BASE = load("firmware_review_rootfs_fixture",
            "kernel/systemd-image/tests/test_build_manifest.py")


def sha(data):
    return hashlib.sha256(data).hexdigest()


class FirmwareReviewIntegrationContract(unittest.TestCase):
    def setUp(self):
        self.f = FIXTURE.FirmwareSystemCheckIntegrationContract(
            "test_staging_removal_and_restaging_change_diagnostics")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        f = self.f
        BASE._make_fake_rootfs(f.rootfs)
        f.stage_and_verify()
        (f.rootfs / "lib").symlink_to("usr/lib", target_is_directory=True)
        self.build = f.base / "build.json"
        f.ok(f.run_cmd("build_manifest.py", "--rootfs", f.rootfs, "--output", self.build,
                       "--wcos-desktop", "0", "--include-firmware"))
        self.records = json.loads(self.build.read_text(encoding="utf-8"))["firmware"]["files"]
        # The reviews must use the staged root, not the original bundle.
        shutil.rmtree(f.bundle)

    def snapshot(self):
        f = self.f
        result = {}
        for path in [f.rootfs, *sorted(f.rootfs.rglob("*")), self.build]:
            st = path.lstat()
            if path.is_symlink():
                data = os.readlink(path)
            elif path.is_file():
                data = path.read_bytes()
            else:
                data = None
            result[str(path)] = (st.st_mode, st.st_mtime_ns, st.st_ino, data)
        return result

    def security(self, script, *args):
        f = self.f
        before = self.snapshot()
        result = subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning",
             str(ROOT / "security/scanner-proto" / script), *map(str, args)],
            cwd=f.base, env=f.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(before, self.snapshot(), script)
        self.assertNotIn("Traceback", result.stderr)
        return result

    def reviews(self, source=True):
        f = self.f
        audit = self.security("firmware_license_audit.py", f.rootfs,
                              "--build-manifest", self.build)
        preflight = self.security("release_security_preflight.py", "--repo-root", ROOT,
                                  "--json", "--firmware-root", f.rootfs,
                                  "--firmware-build-manifest", self.build)
        result = {"audit": audit, "preflight": preflight}
        if source:
            output = f.base / "source-audit.json"
            checklist = f.base / "checklist.json"
            output.unlink(missing_ok=True)
            checklist.unlink(missing_ok=True)
            result["source"] = self.security(
                "source_offer_audit.py", "--repo-root", ROOT, "--json",
                "--firmware-root", f.rootfs, "--out", output,
                "--checklist-out", checklist)
        return result

    def document(self, result):
        self.assertTrue(result.stdout, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def preflight_gate(self, result):
        doc = self.document(result)
        self.assertIs(doc["public_release_ready"], False)
        gate = doc["automated_gates"]["firmware_license_audit"]
        self.assertEqual(gate["review_status"], "pending_human_review")
        self.assertIs(gate["redistribution_approved"], False)
        pending = [g for g in doc["remaining_human_gates"]
                   if g["id"] == "firmware_license_review"]
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["status"], "PENDING_HUMAN_ACTION")
        return doc, gate

    def assert_accepted(self):
        f = self.f
        f.ok(f.run_cmd("build_manifest.py", "--rootfs", f.rootfs, "--verify", self.build))
        results = self.reviews()
        for name, result in results.items():
            self.assertEqual(result.returncode, 0, f"{name}: {result.stdout}{result.stderr}")

        audit = self.document(results["audit"])
        self.assertEqual(audit["result"], "pass")
        self.assertEqual(audit["issues"], [])
        self.assertEqual(audit["review_status"], "pending_human_review")
        self.assertIs(audit["redistribution_approved"], False)
        self.assertEqual(audit["build_manifest"]["result"], "pass")
        self.assertEqual(audit["build_manifest"]["matched_count"], len(self.records))

        _, gate = self.preflight_gate(results["preflight"])
        self.assertIs(gate["passed"], True)
        self.assertEqual(gate["status"], "PASS")
        self.assertEqual(gate["build_manifest"]["result"], "pass")
        self.assertEqual(gate["build_manifest"]["matched_count"], len(self.records))

        source = self.document(results["source"])
        checklist = source["legal_review_checklist"]
        self.assertEqual(json.loads((f.base / "checklist.json").read_text()), checklist)
        self.assertEqual(json.loads((f.base / "source-audit.json").read_text()), source)
        items = [i for i in checklist["items"] if i["id"] == "GATE2-FIRMWARE-01"]
        self.assertEqual(len(items), 1)
        item = items[0]
        self.assertEqual(item["status"], "PENDING_HUMAN_SIGNOFF")
        self.assertEqual(item["review_status"], "pending_human_review")
        self.assertIs(item["human_signoff_required"], True)
        self.assertIs(item["redistribution_approved"], False)
        self.assertIs(source["public_release_human_review_still_required"], True)
        return audit, item

    def assert_firmware_checks_fail(self, results, path):
        audit_result = results["audit"]
        self.assertNotEqual(audit_result.returncode, 0,
                            audit_result.stdout + audit_result.stderr)
        audit = self.document(audit_result)
        self.assertEqual(audit["result"], "fail")
        self.assertEqual(audit["build_manifest"]["result"], "fail")
        self.assertEqual(audit["review_status"], "pending_human_review")
        self.assertIs(audit["redistribution_approved"], False)
        self.assertIn(path, json.dumps(audit["issues"]))

        preflight = results["preflight"]
        self.assertEqual(preflight.returncode, 2, preflight.stdout + preflight.stderr)
        doc, gate = self.preflight_gate(preflight)
        self.assertIs(gate["passed"], False)
        self.assertEqual(gate["status"], "FAIL")
        self.assertIs(doc["all_automated_gates_passed"], False)
        self.assertIs(doc["preview_usb_ready"], False)
        self.assertIn("firmware_license_audit", doc["failing_automated_gates"])
        self.assertIn(path, json.dumps(gate["errors"]))

        verified = self.f.run_cmd("build_manifest.py", "--rootfs", self.f.rootfs,
                                  "--verify", self.build)
        self.assertNotEqual(verified.returncode, 0, verified.stdout + verified.stderr)

    def test_original_staged_files_pass_automated_checks_and_await_human_review(self):
        f = self.f
        expected = {}
        for directory in (FW, LIC):
            for path in (f.rootfs / directory).rglob("*"):
                if path.is_file():
                    data = path.read_bytes()
                    expected["/" + path.relative_to(f.rootfs).as_posix()] = {
                        "sha256": sha(data), "size_bytes": len(data)}
        self.assertEqual(self.records, expected)
        self.assertEqual(len(expected), 12)

        audit, item = self.assert_accepted()
        self.assertEqual({e["category"] for e in audit["firmware"]}, set(FIXTURE.CATEGORIES))
        for entry in audit["firmware"]:
            self.assertEqual(entry["sha256"], self.records["/" + entry["path"]]["sha256"])
            for key in ("license", "whence"):
                record = entry[key]
                self.assertEqual(record["sha256"],
                                 self.records["/" + record["path"]]["sha256"])

        documents = {f"{LIC}/licenses/LICENCE.{c}" for c in FIXTURE.CATEGORIES}
        documents.add(f"{LIC}/docs/WHENCE")
        self.assertEqual({e["path"] for e in item["files"]}, documents)
        for entry in item["files"]:
            record = self.records["/" + entry["path"]]
            self.assertEqual(entry["sha256"], record["sha256"])
            self.assertEqual(entry["size_bytes"], record["size_bytes"])
            self.assertEqual(entry["status"], "PENDING_HUMAN_SIGNOFF")

        public = self.security("release_security_preflight.py", "--repo-root", ROOT,
                               "--json", "--firmware-root", f.rootfs,
                               "--firmware-build-manifest", self.build,
                               "--require-public-ready")
        self.assertEqual(public.returncode, 2, public.stdout + public.stderr)

    def test_removing_a_staged_license_fails_all_three_reviews(self):
        for category in ("gpu", "wifi"):
            relative = f"{LIC}/licenses/LICENCE.{category}"
            path = self.f.rootfs / relative
            original = path.read_bytes()
            mode = path.stat().st_mode & 0o777
            with self.subTest(category=category):
                path.unlink()
                try:
                    results = self.reviews()
                    self.assert_firmware_checks_fail(results, relative)
                    source = results["source"]
                    self.assertEqual(source.returncode, 2, source.stdout + source.stderr)
                    self.assertIn("FAIL", source.stderr)
                    self.assertIn(f"LICENCE.{category}", source.stderr)
                    self.assertFalse((self.f.base / "source-audit.json").exists())
                    self.assertFalse((self.f.base / "checklist.json").exists())
                finally:
                    path.write_bytes(original)
                    path.chmod(mode)
        self.assert_accepted()

    def test_changing_staged_firmware_fails_license_audit_and_preflight(self):
        relative = f"{FW}/synthetic/wifi.bin.zst"
        path = self.f.rootfs / relative
        original = path.read_bytes()
        changes = {
            "same size": bytes([original[0] ^ 1]) + original[1:],
            "different size": original + b" changed",
        }
        for name, data in changes.items():
            with self.subTest(change=name):
                path.write_bytes(data)
                try:
                    self.assert_firmware_checks_fail(self.reviews(source=False), relative)
                finally:
                    path.write_bytes(original)
        self.assert_accepted()


if __name__ == "__main__":
    unittest.main()
