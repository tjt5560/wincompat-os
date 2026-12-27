#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for the optional firmware check in the release preflight."""
from __future__ import annotations

import copy
import importlib.util
from unittest import mock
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

class ReleaseFirmwarePreflight(FirmwareFixture):
    def setUp(self):
        super().setUp()
        self.prepare()
        self.preflight = PROTO / "release_security_preflight.py"

    def run_preflight(self, *extra, code=0):
        result = self.run_cmd([self.preflight, "--repo-root", REPO, "--json", *extra])
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        if not result.stdout:
            return None
        return json.loads(result.stdout)

    def firmware(self, code=0, root=None, build=None, extra=()):
        doc = self.run_preflight(
            "--firmware-root", self.root if root is None else root,
            "--firmware-build-manifest", self.build if build is None else build,
            *extra, code=code,
        )
        self.assertIs(doc["public_release_ready"], False)
        gate = doc["automated_gates"]["firmware_license_audit"]
        self.assertEqual(gate["review_status"], "pending_human_review")
        self.assertIs(gate["redistribution_approved"], False)
        pending = [g for g in doc["remaining_human_gates"] if g["id"] == "firmware_license_review"]
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["status"], "PENDING_HUMAN_ACTION")
        self.assertEqual(doc["pending_human_gate_count"], len(doc["remaining_human_gates"]))
        return doc, gate

    def assert_blocked(self, doc, gate):
        self.assertIs(gate["passed"], False)
        self.assertIs(doc["all_automated_gates_passed"], False)
        self.assertIs(doc["preview_usb_ready"], False)
        self.assertIn("firmware_license_audit", doc["failing_automated_gates"])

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

    def test_default_preflight_is_unchanged(self):
        doc = self.run_preflight()
        self.assertEqual(set(doc["automated_gates"]), {
            "checklist_doc", "secret_leak_audit", "license_and_spdx_parity",
            "standing_defaults", "precompiled_yara_loader",
        })
        self.assertEqual([g["id"] for g in doc["remaining_human_gates"]], [
            "production_signing_and_secure_boot",
            "gpl_lgpl_corresponding_source_review",
            "full_history_gitleaks_ci_scan",
            "official_update_server_decision",
        ])
        self.assertIs(doc["public_release_ready"], False)
        self.assertNotIn("firmware", json.dumps(doc).lower())

    def test_both_firmware_arguments_are_required_together(self):
        for args in (
            ("--firmware-root", self.root),
            ("--firmware-build-manifest", self.build),
            ("--firmware-root=",),
        ):
            with self.subTest(args=args):
                output = self.base / "report.json"
                self.run_preflight(*args, "--out", output, code=2)
                self.assertFalse(output.exists())

    def test_matching_firmware_passes_automated_check_only(self):
        before = self.snapshot()
        output = self.base / "report.json"
        doc, gate = self.firmware(extra=("--out", output))
        self.assertIs(gate["passed"], True)
        self.assertEqual(gate["status"], "PASS")
        self.assertEqual(gate["build_manifest"]["result"], "pass")
        self.assertEqual(gate["build_manifest"]["matched_count"], len(self.records))
        self.assertEqual(json.loads(output.read_text()), doc)
        self.assertEqual(before, self.snapshot())
        self.firmware(code=2, extra=("--require-public-ready",))

    def test_failed_audit_fails_preflight(self):
        license_path = self.root / LIC / "licenses/LICENCE.shared"
        original = license_path.read_bytes()
        license_path.write_bytes(b"Changed synthetic license.\n")
        try:
            doc, gate = self.firmware(code=2)
            self.assert_blocked(doc, gate)
            self.assertEqual(gate["status"], "FAIL")
            self.assertIn("build_hash_mismatch", {e["code"] for e in gate["errors"]})
        finally:
            license_path.write_bytes(original)

        plain = self.base / "plain.json"
        self.create_build(include=False, output=plain)
        for root, build in (
            (self.root, plain),
            (self.root, self.base / "missing.json"),
            (self.base / "missing-root", self.build),
            ("", self.build),
        ):
            with self.subTest(root=str(root), build=str(build)):
                doc, gate = self.firmware(code=2, root=root, build=build)
                self.assert_blocked(doc, gate)

    def test_unlisted_firmware_is_recorded_for_review(self):
        extra = f"{FW}/synthetic/unlisted.bin.zst"
        self.put(self.root / extra, b"unlisted synthetic firmware")
        doc, gate = self.firmware(code=2)
        self.assert_blocked(doc, gate)
        self.assertEqual([item["path"] for item in gate["unlisted_firmware"]], [extra])
        self.assertEqual(gate["unlisted_firmware"][0]["status"], "needs_review")

        # The build-manifest cross-check currently fails on extra files.
        # Also verify a needs_review report that exits with zero.
        module = self.load_preflight()
        audit_report = {
            "result": "needs_review",
            "review_status": "pending_human_review",
            "redistribution_approved": False,
            "issues": [],
            "unlisted_firmware": [{"path": extra, "sha256": sha(b"unlisted synthetic firmware"),
                                   "size": 27, "status": "needs_review"}],
            "unlisted_license_files": [],
            "build_manifest": {"result": "pass"},
        }
        completed = subprocess.CompletedProcess([], 0, json.dumps(audit_report), "")
        with mock.patch.object(module.subprocess, "run", return_value=completed) as run:
            report = module.run_release_security_preflight(
                REPO, firmware_root=str(self.root), firmware_build_manifest=str(self.build))
        gate = report["automated_gates"]["firmware_license_audit"]
        self.assert_blocked(report, gate)
        self.assertEqual(gate["status"], "NEEDS_REVIEW")
        self.assertEqual(gate["audit_exit_code"], 0)
        self.assertEqual(gate["unlisted_firmware"][0]["path"], extra)
        self.assertIs(report["public_release_ready"], False)
        firmware_calls = [c for c in run.call_args_list
                          if any(str(a).endswith("firmware_license_audit.py") for a in c.args[0])]
        self.assertEqual(len(firmware_calls), 1)
        self.assertIn("--build-manifest=" + str(self.build), firmware_calls[0].args[0])

    def load_preflight(self):
        spec = importlib.util.spec_from_file_location("release_preflight_firmware_contract", self.preflight)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_invalid_audit_output_fails_closed(self):
        module = self.load_preflight()
        valid = {
            "result": "pass", "issues": [], "unlisted_firmware": [],
            "unlisted_license_files": [], "review_status": "pending_human_review",
            "redistribution_approved": False, "build_manifest": {"result": "pass"},
        }
        no_build = copy.deepcopy(valid)
        del no_build["build_manifest"]
        for code, output in (
            (0, "not json"), (0, "[]"), (1, json.dumps(valid)),
            (0, json.dumps(no_build)), (2, ""),
        ):
            with self.subTest(code=code, output=output):
                completed = subprocess.CompletedProcess([], code, output, "")
                with mock.patch.object(module.subprocess, "run", return_value=completed):
                    gate = module.check_firmware_license_gate(str(self.root), str(self.build))
                self.assertIs(gate["passed"], False)
                self.assertEqual(gate["status"], "FAIL")
                self.assertEqual(gate["review_status"], "pending_human_review")

    def test_output_cannot_overwrite_firmware_inputs(self):
        before = self.snapshot()
        for output in (self.build, self.root / LIC / "docs/WHENCE", self.root / "new-report.json"):
            with self.subTest(output=str(output)):
                self.run_preflight("--firmware-root", self.root,
                                   "--firmware-build-manifest", self.build,
                                   "--out", output, code=2)
        self.assertEqual(before, self.snapshot())


if __name__ == "__main__":
    unittest.main()
