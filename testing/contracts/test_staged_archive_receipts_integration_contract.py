#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only integration: staged archive extraction receipts reach the staged publisher."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
DESKTOP = ROOT / "kernel/systemd-image/desktop"
SOURCE = ROOT / "security/scanner-proto"
CLEAN_MEMBER = "confidential-folder/clean-member.txt"
BAD_MEMBER = "confidential-folder/detected-member.com"
CLEAN = b"synthetic clean document for receipt integration\n"

_spec = importlib.util.spec_from_file_location(
    "wcos_archive_receipts_namespace",
    ROOT / "testing/contracts/test_staged_archive_extraction_integration_contract.py",
)
staged = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(staged)


class StagedArchiveReceiptsIntegrationTest(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-staged-receipts-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.root = self.base / "rootfs"
        (self.root / "etc/wcos/security").mkdir(parents=True)
        (self.root / "run").mkdir()
        gid = os.getgid()
        (self.root / "etc/group").write_text(
            f"wcos-users:x:{gid}:wcos-user\nwcos-app:x:{gid + 1}:\n", encoding="utf-8"
        )
        (self.root / "etc/passwd").write_text(
            f"wcos-user:x:1002:{gid}::/:/bin/false\n"
            f"wcos-app:x:1001:{gid + 1}::/:/bin/false\n",
            encoding="utf-8",
        )
        self.config = self.root / "etc/wcos/security/broker.json"
        shutil.copyfile(SOURCE / "dbus/broker.guest.json", self.config)
        self.out = self.base / "private-extracted"
        self.out.mkdir(mode=0o700)
        self.store = self.root / "var/lib/wcos-security/receipts/receipts.jsonl"
        self.store.parent.mkdir(parents=True, mode=0o700)
        self.store.parent.chmod(0o700)
        self.report = self.root / "run/wcos/security-status/status.json"
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.base / "home"),
            "XDG_STATE_HOME": str(self.base / "state"),
            "TMPDIR": str(self.base),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        self.members = {CLEAN_MEMBER: CLEAN, BAD_MEMBER: staged.eicar()}
        self.archives = []
        zipped = self.base / "confidential-archive.zip"
        with zipfile.ZipFile(zipped, "w") as archive:
            for name, data in self.members.items():
                archive.writestr(name, data)
        tarred = self.base / "confidential-archive.tar"
        with tarfile.open(tarred, "w") as archive:
            for name, data in self.members.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        self.archives = [zipped, tarred]
        self.originals = {p: p.read_bytes() for p in self.archives}

    def run_cmd(self, *args):
        return subprocess.run(
            [str(a) for a in args], cwd=self.base, env=self.env,
            capture_output=True, text=True, timeout=90,
        )

    def ok(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def stage(self, name):
        self.ok(self.run_cmd(sys.executable, "-B", DESKTOP / name, self.root))

    def stage_both(self):
        self.stage("stage_archive_hook.py")
        self.stage("stage_security_status.py")

    def snapshot(self):
        result = {}
        for base, dirs, files in os.walk(self.base, followlinks=False):
            for name in dirs + files:
                path = Path(base) / name
                st = path.lstat()
                if stat.S_ISLNK(st.st_mode):
                    data = os.readlink(path)
                elif stat.S_ISREG(st.st_mode):
                    data = path.read_bytes()
                else:
                    data = None
                result[str(path.relative_to(self.base))] = (st.st_mode, data)
        return result

    def preflight(self, expected=0):
        before = self.snapshot()
        result = self.run_cmd(
            sys.executable, "-B", "-W", "error::ResourceWarning",
            SOURCE / "archive_receipts_preflight.py", self.root,
        )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        self.assertEqual(self.snapshot(), before, "preflight changed files")
        doc = json.loads(result.stdout)
        self.assertTrue(doc["host_only"])
        self.assertIs(doc["receipts_enabled"], False)
        return doc

    def extract(self, archive, member, enabled=False):
        for tool in ("unshare", "mount"):
            self.assertIsNotNone(shutil.which(tool), f"{tool} is required")
        namespace = ["unshare", "--user", "--mount", "--net"]
        if os.geteuid() != 0:
            namespace += ["--map-current-user", "--keep-caps"]
        command = [
            sys.executable, "-B", "-I", "/usr/libexec/wcos/archive_scan_hook.py",
            "extract", "--staging-root", str(self.out),
        ]
        if enabled:
            command += ["--receipts-store", str(self.store)]
        command += ["--", str(archive), member]
        return self.run_cmd(
            *namespace, sys.executable, "-B", "-c", staged.NAMESPACE,
            self.root, SOURCE, *command,
        )

    def extract_both(self, enabled=False):
        for archive in self.archives:
            for member in (CLEAN_MEMBER, BAD_MEMBER):
                with self.subTest(archive=archive.suffix, member=member, enabled=enabled):
                    result = self.extract(archive, member, enabled)
                    self.assertNotIn("receipt write failed", result.stderr)
                    if member == CLEAN_MEMBER:
                        doc = json.loads(self.ok(result).stdout)
                        self.assertEqual(doc["verdict"], "clean")
                        path = Path(doc["extracted_path"])
                        self.assertTrue(path.is_relative_to(self.out))
                        self.assertEqual(path.read_bytes(), CLEAN)
                        shutil.rmtree(path.parent)
                    else:
                        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                        self.assertEqual(result.stdout, "")
                    self.assertEqual(list(self.out.iterdir()), [])
        for path, data in self.originals.items():
            self.assertEqual(path.read_bytes(), data)

    def records(self):
        if not self.store.exists():
            return []
        return [json.loads(line) for line in self.store.read_text(encoding="utf-8").splitlines()]

    def publish(self):
        before = self.store.read_bytes() if self.store.exists() else None
        self.ok(self.run_cmd(
            sys.executable, "-B", "-I",
            self.root / "usr/libexec/wcos/wcos_security_status_publisher.py",
            "run", "--test-root", self.root, "--once",
        ))
        after = self.store.read_bytes() if self.store.exists() else None
        self.assertEqual(after, before, "publisher changed stored receipts")
        return json.loads(self.report.read_text(encoding="utf-8"))

    def assert_redacted(self, text):
        secrets = [
            str(self.base), "confidential-folder", "confidential-archive",
            "clean-member", "detected-member", "private-extracted", "wcos-arc-",
            CLEAN.decode().strip(), staged.eicar().decode(),
            "/usr/libexec/wcos", "/usr/lib/wcos",
        ]
        secrets += [hashlib.sha256(data).hexdigest() for data in self.members.values()]
        for secret in secrets:
            self.assertNotIn(secret, text)

    def test_preflight_requires_both_components_and_keeps_receipts_disabled(self):
        self.stage("stage_archive_hook.py")
        doc = self.preflight(1)
        self.assertEqual(doc["result"], "fail")
        self.assertIn("missing_file", [issue["code"] for issue in doc["issues"]])
        self.stage("stage_security_status.py")
        doc = self.preflight()
        self.assertEqual(doc["result"], "pass")
        self.assertEqual(doc["archive_hook"], "/usr/libexec/wcos/archive_scan_hook.py")
        self.assertEqual(doc["receipts_module"], "/usr/lib/wcos/security/app_receipts.py")
        self.assertTrue(doc["receipts_module_present"])
        self.assertEqual(doc["issues"], [])
        self.assertEqual(doc["enabling_callers"], [])
        self.assertFalse(self.store.exists())

    def test_default_extraction_writes_no_receipts(self):
        self.stage_both()
        self.preflight()
        self.publish()
        before = self.snapshot()
        self.extract_both()
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(list(self.store.parent.iterdir()), [])
        report = self.publish()
        self.assertFalse(report.get("app_receipts", {}).get("receipts"))
        self.assertFalse(self.store.exists())
        self.preflight()

    def test_enabled_receipts_reach_staged_publisher_without_names(self):
        self.stage_both()
        self.preflight()
        config = self.config.read_bytes()
        expected = []
        for archive in self.archives:
            for member, outcome in ((CLEAN_MEMBER, "clean"), (BAD_MEMBER, "denied")):
                result = self.extract(archive, member, enabled=True)
                self.assertNotIn("receipt write failed", result.stderr)
                if outcome == "clean":
                    doc = json.loads(self.ok(result).stdout)
                    path = Path(doc["extracted_path"])
                    self.assertEqual(path.read_bytes(), CLEAN)
                    shutil.rmtree(path.parent)
                else:
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertEqual(result.stdout, "")
                expected.append(outcome)
                self.assertEqual([r["outcome"] for r in self.records()], expected)

        records = self.records()
        self.assertEqual(stat.S_IMODE(self.store.stat().st_mode), 0o640)
        report = self.publish()
        published = report["app_receipts"]
        self.assertEqual(published["status"], "ok")
        self.assertEqual(published["total_count"], 4)
        self.assertEqual(
            sorted(r["outcome"] for r in published["receipts"]),
            ["clean", "clean", "denied", "denied"],
        )
        for receipt in records + published["receipts"]:
            self.assertEqual(receipt["app_id"], "archive-scan-hook")
            self.assertEqual(receipt["event_type"], "scan_verdict")
            self.assertEqual(receipt["resource"], "archive-extract")
        self.assertEqual(
            sorted(r["summary"] for r in published["receipts"]),
            sorted(r["summary"] for r in records),
        )
        self.assert_redacted(self.store.read_text(encoding="utf-8"))
        self.assert_redacted(json.dumps(published))

        # A later default extraction must not append to an existing store.
        before = self.store.read_bytes()
        self.extract_both(enabled=False)
        self.assertEqual(self.store.read_bytes(), before)
        self.assertEqual(self.publish()["app_receipts"], published)
        self.assertEqual(self.config.read_bytes(), config)
        self.preflight()
        for path, data in self.originals.items():
            self.assertEqual(path.read_bytes(), data)

    def test_missing_receipts_module_fails_preflight_without_changing_extraction(self):
        self.stage_both()
        (self.root / "usr/lib/wcos/security/app_receipts.py").unlink()
        doc = self.preflight(1)
        self.assertFalse(doc["receipts_module_present"])
        for archive in self.archives:
            with self.subTest(archive=archive.suffix):
                clean = self.ok(self.extract(archive, CLEAN_MEMBER, enabled=True))
                path = Path(json.loads(clean.stdout)["extracted_path"])
                self.assertEqual(path.read_bytes(), CLEAN)
                self.assertIn("receipt write failed", clean.stderr)
                shutil.rmtree(path.parent)
                denied = self.extract(archive, BAD_MEMBER, enabled=True)
                self.assertEqual(denied.returncode, 1, denied.stdout + denied.stderr)
                self.assertEqual(denied.stdout, "")
                self.assertIn("receipt write failed", denied.stderr)
        self.assertFalse(self.store.exists())
        self.assertFalse(self.publish().get("app_receipts", {}).get("receipts"))


if __name__ == "__main__":
    unittest.main()
