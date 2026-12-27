#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone contract for publishing Security Center status to the desktop."""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
REPO_ROOT = Path(__file__).resolve().parents[3]
STATUS = REPO_ROOT / "security" / "scanner-proto" / "security_center_status.py"


class TestSecurityCenterStatusOutputContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        spec = importlib.util.spec_from_file_location("wcos_contract_status_output", STATUS)
        assert spec and spec.loader
        cls.scs = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = cls.scs
        spec.loader.exec_module(cls.scs)

    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="wcos-status-output-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.public = self.tmp / "published"
        self.public.mkdir(mode=0o700)
        self.output = self.public / "status.json"

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", str(STATUS), *args],
            cwd=str(self.tmp), env=env, capture_output=True, text=True,
            timeout=30, check=False,
        )

    def _publish(self, *args: str, output: Path | None = None) -> dict:
        dest = self.output if output is None else output
        result = self._run("--output", str(dest), *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        data = dest.read_bytes()
        self.assertLessEqual(len(data), 64 * 1024)
        return json.loads(data)

    def _refused(self, dest: Path | str, *args: str) -> None:
        result = self._run("--output", str(dest), *args)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("error:", result.stderr)

    def _permissions(self, count: int = 1) -> Path:
        apps = {}
        caps = {
            cap: "deny" for cap in (
                "microphone", "camera", "screen_capture", "network", "documents",
                "downloads", "pictures", "removable_drives", "usb_hid", "autostart",
            )
        }
        caps["network"] = "allow"
        for i in range(count):
            aid = f"org.example.app{i:04d}"
            apps[aid] = {
                "app_id": aid,
                "display_name": "Example Application " + "x" * 100,
                "origin": "linux",
                "capabilities": dict(caps),
                "updated_unix": 1000,
            }
        path = self.tmp / "permissions.json"
        path.write_text(json.dumps({
            "schema": "wcos-app-permissions-v1",
            "schema_version": 1,
            "telemetry_enabled": False,
            "default_policy": "deny",
            "updated_unix": 1000,
            "apps": apps,
        }), encoding="utf-8")
        return path

    def test_default_output_is_unchanged(self) -> None:
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        doc = json.loads(result.stdout)
        self.assertEqual(
            result.stdout, json.dumps(doc, sort_keys=True, allow_nan=False) + "\n"
        )
        self.assertEqual(doc["schema"], "wcos.security_center.status.v1")
        self.assertEqual(list(self.public.iterdir()), [])
        with mock.patch.object(self.scs, "publish_desktop_status") as publish:
            with mock.patch("sys.stdout") as stdout:
                self.assertEqual(self.scs.main([]), 0)
            publish.assert_not_called()
            self.assertTrue(stdout.write.called)

    def test_publish_and_replace_report_atomically(self) -> None:
        perms = self._permissions()
        first = self._publish("--permissions-store", str(perms))
        self.assertEqual(first["app_permissions"]["status"], "ok")
        self.assertEqual(first["app_permissions"]["granted_count"], 1)
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o600)

        with self.output.open("rb") as old_reader:
            old_data = old_reader.read()
            old_inode = os.fstat(old_reader.fileno()).st_ino
            second = self._publish("--permissions-store", str(perms), "--pretty")
            old_reader.seek(0)
            self.assertEqual(old_reader.read(), old_data)
        self.assertNotEqual(self.output.stat().st_ino, old_inode)
        self.assertEqual(second["app_permissions"], first["app_permissions"])
        self.assertIn(b"\n  ", self.output.read_bytes())
        self.assertEqual([p.name for p in self.public.iterdir()], ["status.json"])

    def test_shared_directory_grants_only_group_read_access(self) -> None:
        os.chown(self.public, -1, os.getgid())
        self.public.chmod(0o2750)
        self._publish()
        st = self.output.stat()
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o640)
        self.assertEqual(st.st_gid, self.public.stat().st_gid)
        self._publish()
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o640)

    def test_degraded_inputs_replace_previous_report(self) -> None:
        perms = self._permissions()
        self._publish("--permissions-store", str(perms))
        perms.write_text("{broken", encoding="utf-8")
        missing = self.tmp / "missing-receipts.jsonl"
        doc = self._publish(
            "--permissions-store", str(perms),
            "--receipts-store", str(missing),
            "--broker-status", str(self.tmp / "missing-broker.json"),
        )
        self.assertEqual(doc["overall"], "degraded")
        self.assertIn("app_permissions_invalid", doc["reasons"])
        self.assertIn("app_receipts_missing", doc["reasons"])
        self.assertIn("broker_status_missing", doc["reasons"])
        self.assertEqual(doc["app_permissions"]["granted_permissions"], [])
        self.assertEqual(doc["app_receipts"]["receipts"], [])
        self.assertFalse(missing.exists())

    def test_oversized_report_publishes_bounded_degraded_report(self) -> None:
        perms = self._permissions()
        self._publish("--permissions-store", str(perms))
        perms = self._permissions(count=300)
        receipts = self.tmp / "receipts.jsonl"
        receipts.write_bytes(b"")
        doc = self._publish(
            "--permissions-store", str(perms), "--receipts-store", str(receipts)
        )
        self.assertEqual(doc["overall"], "degraded")
        self.assertIn("security_status_too_large", doc["reasons"])
        self.assertEqual(doc["app_permissions"]["status"], "degraded")
        self.assertEqual(doc["app_permissions"]["granted_permissions"], [])
        self.assertEqual(doc["app_receipts"]["status"], "degraded")

        base = self.scs.build_status(now_fn=lambda: 2000)
        compact = self.scs._encode_desktop_status(base)
        base["padding"] = ""
        overhead = len(self.scs._encode_desktop_status(base))
        base["padding"] = "x" * (64 * 1024 - overhead)
        self.assertEqual(len(self.scs._encode_desktop_status(base)), 64 * 1024)
        self.scs.publish_desktop_status(str(self.output), base)
        self.assertEqual(self.output.stat().st_size, 64 * 1024)
        self.assertEqual(json.loads(self.output.read_bytes()), base)

        self.scs.publish_desktop_status(str(self.output), base, pretty=True)
        self.assertEqual(json.loads(self.output.read_bytes()), base)
        base["padding"] += "x"
        self.scs.publish_desktop_status(str(self.output), base)
        self.assertEqual(json.loads(self.output.read_bytes())["overall"], "degraded")
        self.assertLess(len(compact), 64 * 1024)

    def test_symlinks_and_special_files_are_refused(self) -> None:
        target = self.tmp / "target.json"
        self._publish(output=target)
        before = target.read_bytes()
        self.output.symlink_to(target)
        self._refused(self.output)
        self.assertTrue(self.output.is_symlink())
        self.assertEqual(target.read_bytes(), before)

        dangling = self.public / "dangling.json"
        dangling.symlink_to(self.tmp / "absent.json")
        self._refused(dangling)
        self.assertFalse((self.tmp / "absent.json").exists())

        parent = self.tmp / "parent-link"
        parent.symlink_to(self.public, target_is_directory=True)
        self._refused(parent / "new.json")
        self.assertFalse((self.public / "new.json").exists())

        fifo = self.public / "fifo"
        os.mkfifo(fifo)
        self._refused(fifo)
        self._refused(self.public)
        self._refused("")
        self._refused(str(self.public) + "/")
        self._refused(str(self.public) + "/../escape.json")
        self._refused(self.tmp / "absent-dir" / "status.json")
        self.assertFalse((self.tmp / "absent-dir").exists())

    def test_input_stores_cannot_be_overwritten(self) -> None:
        previous = self._publish()
        # Use a valid status-shaped document to ensure the input check itself refuses it.
        content = json.dumps(previous).encode()
        for flag in (
            "--broker-status", "--alerts-log", "--exclusions-file",
            "--permissions-store", "--receipts-store",
        ):
            with self.subTest(flag=flag):
                source = self.tmp / (flag[2:] + ".json")
                source.write_bytes(content)
                self._refused(source, flag, str(source))
                self._refused(os.path.relpath(source, self.tmp), flag, str(source))
                self.assertEqual(source.read_bytes(), content)

                hard = self.public / (flag[2:] + "-hard.json")
                os.link(source, hard)
                self._refused(hard, flag, str(source))
                self.assertEqual(hard.read_bytes(), content)

                missing = self.tmp / (flag[2:] + "-missing.json")
                self._refused(missing, flag, str(missing))
                self.assertFalse(missing.exists())

        for flag in ("--defs-dir", "--keys-dir", "--quarantine-dir"):
            with self.subTest(flag=flag):
                directory = self.tmp / flag[2:]
                directory.mkdir()
                nested = directory / "nested"
                nested.mkdir()
                self._refused(directory / "state.json", flag, str(directory))
                self._refused(nested / "state.json", flag, str(directory))
                self._refused(directory, flag, str(directory))
                self.assertEqual(list(nested.iterdir()), [])
                self.assertFalse((directory / "state.json").exists())

                absent = self.tmp / (flag[2:] + "-absent")
                self._refused(absent, flag, str(absent))
                self.assertFalse(absent.exists())

    def test_unrelated_files_are_preserved(self) -> None:
        self.output.write_text("unrelated data", encoding="utf-8")
        self._refused(self.output)
        self.assertEqual(self.output.read_text(encoding="utf-8"), "unrelated data")

    def test_write_failure_preserves_previous_report_and_cleans_up(self) -> None:
        doc = self._publish()
        before = self.output.read_bytes()
        changed = copy.deepcopy(doc)
        changed["reasons"] = ["changed"]
        for operation in ("replace", "fsync"):
            with self.subTest(operation=operation):
                with mock.patch.object(self.scs.os, operation, side_effect=OSError("synthetic failure")):
                    with self.assertRaises(OSError):
                        self.scs.publish_desktop_status(str(self.output), changed)
                self.assertEqual(self.output.read_bytes(), before)
                self.assertEqual([p.name for p in self.public.iterdir()], ["status.json"])

    def test_symlink_created_during_publication_is_refused(self) -> None:
        doc = self._publish()
        target = self.tmp / "target.json"
        target.write_text("keep", encoding="utf-8")
        real_fsync = os.fsync

        def swap(fd: int) -> None:
            real_fsync(fd)
            if not self.output.is_symlink():
                self.output.unlink()
                self.output.symlink_to(target)

        with mock.patch.object(self.scs.os, "fsync", side_effect=swap):
            with self.assertRaises(ValueError):
                self.scs.publish_desktop_status(str(self.output), doc)
        self.assertTrue(self.output.is_symlink())
        self.assertEqual(target.read_text(encoding="utf-8"), "keep")
        self.assertEqual([p.name for p in self.public.iterdir()], ["status.json"])


if __name__ == "__main__":
    unittest.main()
