#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone contract for read-only per-app permissions in Security Center status."""

from __future__ import annotations

import contextlib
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
PROTO = REPO_ROOT / "security" / "scanner-proto"
STATUS = PROTO / "security_center_status.py"


def _load(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, PROTO / filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestSecurityCenterAppPermissionsContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.scs = _load("wcos_contract_security_center_permissions", "security_center_status.py")
        cls.ap = _load("wcos_contract_app_permissions", "app_permissions.py")

    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="wcos-permissions-status-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.store = self.tmp / "permissions.json"
        caps = {cap: "deny" for cap in self.ap.CAPABILITIES}
        first = dict(caps, microphone="allow", network="allow", camera="ask")
        self.doc = {
            "schema": "wcos-app-permissions-v1",
            "schema_version": 1,
            "telemetry_enabled": False,
            "default_policy": "deny",
            "updated_unix": 1000,
            "apps": {
                "org.example.recorder": {
                    "app_id": "org.example.recorder",
                    "display_name": "Example Recorder",
                    "origin": "linux",
                    "capabilities": first,
                    "updated_unix": 1000,
                },
                "org.example.editor": {
                    "app_id": "org.example.editor",
                    "display_name": "Example Editor",
                    "origin": "wine",
                    "capabilities": caps,
                    "updated_unix": 1000,
                },
            },
        }
        self._write(self.doc)

    def _write(self, doc) -> None:
        self.store.write_text(json.dumps(doc), encoding="utf-8")

    @contextlib.contextmanager
    def _healthy(self):
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(
                self.scs, "summarize_protection",
                return_value={"state": "ready", "degraded": False, "degraded_reason": ""},
            ))
            stack.enter_context(mock.patch.object(
                self.scs, "summarize_definitions", return_value={"status": "ok"},
            ))
            stack.enter_context(mock.patch.object(
                self.scs, "summarize_quarantine", return_value={"corrupt_count": 0},
            ))
            stack.enter_context(mock.patch.object(
                self.scs, "summarize_behavioural_alerts", return_value={"by_severity": {}},
            ))
            stack.enter_context(mock.patch.object(
                self.scs, "summarize_exclusions", return_value={"status": "ok"},
            ))
            yield

    def _status(self, **kwargs):
        return self.scs.build_status(now_fn=lambda: 2000, **kwargs)

    def _cli(self, *args: str) -> dict:
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", str(STATUS), *args],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def _assert_degraded(self, path, reason=None) -> dict:
        with self._healthy():
            doc = self._status(permissions_store_path=path)
        self.assertEqual(doc["overall"], "degraded")
        perms = doc["app_permissions"]
        self.assertEqual(perms["status"], "degraded")
        self.assertTrue(perms["read_only"])
        self.assertTrue(perms["fail_closed"])
        self.assertEqual(perms["granted_permissions"], [])
        self.assertEqual(perms["granted_count"], 0)
        self.assertEqual(perms["summary"]["apps"], [])
        self.assertEqual(perms["summary"]["default_policy"], "deny")
        self.assertIn(perms["reason"], doc["reasons"])
        if reason:
            self.assertEqual(perms["reason"], reason)
        self.assertNotIn(str(self.tmp), json.dumps(doc))
        return doc

    def test_valid_store_is_exported_without_changes(self) -> None:
        self.store.chmod(0o440)
        before = self.store.read_bytes()
        before_stat = self.store.stat()
        with self._healthy(), mock.patch.object(
            self.scs, "_load_app_permissions", return_value=self.ap
        ), mock.patch.object(
            self.ap, "export_shell_summary", wraps=self.ap.export_shell_summary
        ) as export, mock.patch.object(
            self.ap, "save_store_atomic", side_effect=AssertionError("store must not be written")
        ):
            base = self._status()
            doc = self._status(permissions_store_path=self.store)
        export.assert_called_once()
        self.assertEqual(doc["overall"], "protected")
        self.assertEqual(doc["reasons"], [])
        perms = doc.pop("app_permissions")
        self.assertEqual(doc, base)
        self.assertEqual(perms["status"], "ok")
        self.assertTrue(perms["read_only"])
        self.assertEqual(perms["summary"], self.ap.export_shell_summary(self.doc))
        self.assertEqual(
            perms["granted_permissions"],
            [
                {"app_id": "org.example.recorder", "capability": "microphone"},
                {"app_id": "org.example.recorder", "capability": "network"},
            ],
        )
        self.assertEqual(perms["granted_count"], 2)
        self.assertEqual(self.store.read_bytes(), before)
        after_stat = self.store.stat()
        self.assertEqual(after_stat.st_mtime_ns, before_stat.st_mtime_ns)
        self.assertEqual(stat.S_IMODE(after_stat.st_mode), 0o440)
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["permissions.json"])

        cli = self._cli("--permissions-store", str(self.store))
        self.assertEqual(cli["app_permissions"], perms)
        views = self.scs.build_progressive_views(cli)
        self.assertEqual(views["advanced_view"]["app_permissions"], perms)

    def test_no_store_preserves_existing_output(self) -> None:
        expected_keys = {
            "schema", "schema_version", "generated_at", "overall", "reasons",
            "telemetry_enabled", "network_io", "protection", "definitions",
            "quarantine", "behavioural_alerts", "exclusions",
        }
        with self._healthy(), mock.patch.object(
            self.scs, "_load_app_permissions",
            side_effect=AssertionError("permissions module must not load by default"),
        ):
            base = self._status()
            explicit = self._status(permissions_store_path=None)
        self.assertEqual(set(base), expected_keys)
        self.assertEqual(base, explicit)
        self.assertEqual(base["overall"], "protected")
        self.assertEqual(base["reasons"], [])
        self.assertNotIn(
            "app_permissions", self.scs.build_progressive_views(base)["advanced_view"]
        )
        self.assertEqual(set(self._cli()), expected_keys)

    def test_missing_store_degrades_and_is_not_created(self) -> None:
        missing = self.tmp / "missing.json"
        self._assert_degraded(missing, "app_permissions_missing")
        self._assert_degraded("", "app_permissions_invalid")
        cli = self._cli("--permissions-store", str(missing))
        self.assertEqual(cli["overall"], "degraded")
        self.assertIn("app_permissions_missing", cli["reasons"])
        self.assertEqual(cli["app_permissions"]["granted_permissions"], [])
        self.assertFalse(missing.exists())

    def test_corrupt_store_reports_no_granted_permissions(self) -> None:
        invalid_cap = copy.deepcopy(self.doc)
        invalid_cap["apps"]["org.example.editor"]["capabilities"]["camera"] = "granted"
        missing_label = copy.deepcopy(self.doc)
        del missing_label["apps"]["org.example.editor"]["display_name"]
        wrong_type = copy.deepcopy(self.doc)
        wrong_type["apps"]["org.example.editor"]["origin"] = []
        wrong_version = copy.deepcopy(self.doc)
        wrong_version["schema_version"] = True
        duplicate = json.dumps(self.doc)[:-1] + ', "default_policy": "deny"}'
        cases = [
            b"",
            b"{broken",
            b"\xff\xfe",
            b"[]",
            b"NaN",
            b"[" * 2000 + b"]" * 2000,
            duplicate.encode(),
            json.dumps(invalid_cap).encode(),
            json.dumps(missing_label).encode(),
            json.dumps(wrong_type).encode(),
            json.dumps(wrong_version).encode(),
            b" " * (self.ap.MAX_STORE_BYTES + 1),
        ]
        for index, data in enumerate(cases):
            with self.subTest(case=index):
                self.store.write_bytes(data)
                self._assert_degraded(self.store, "app_permissions_invalid")
                self.assertEqual(self.store.read_bytes(), data)
        cli = self._cli("--permissions-store", str(self.store))
        self.assertEqual(cli["overall"], "degraded")
        self.assertEqual(cli["app_permissions"]["granted_permissions"], [])

    def test_symlinks_and_special_files_are_refused(self) -> None:
        link = self.tmp / "link.json"
        link.symlink_to(self.store)
        dangling = self.tmp / "dangling.json"
        dangling.symlink_to(self.tmp / "absent.json")
        parent = self.tmp / "parent"
        parent.symlink_to(self.tmp, target_is_directory=True)
        fifo = self.tmp / "fifo"
        os.mkfifo(fifo)
        for path in (link, dangling, parent / "permissions.json", fifo, self.tmp):
            with self.subTest(path=path.name):
                self._assert_degraded(path, "app_permissions_invalid")
                cli = self._cli("--permissions-store", str(path))
                self.assertEqual(cli["overall"], "degraded")
                self.assertEqual(cli["app_permissions"]["granted_permissions"], [])
        self.assertTrue(link.is_symlink())
        self.assertEqual(json.loads(self.store.read_text(encoding="utf-8")), self.doc)


if __name__ == "__main__":
    unittest.main()
