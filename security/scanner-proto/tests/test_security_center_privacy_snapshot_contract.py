#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for optional privacy summaries in Security Center status."""

from __future__ import annotations

import contextlib
import copy
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO = REPO_ROOT / "security" / "scanner-proto"
STATUS = PROTO / "security_center_status.py"
CHANNELS = ("camera", "microphone", "screen_capture")
NOW = 2000


def _load(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, PROTO / filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestSecurityCenterPrivacySnapshotContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.scs = _load("wcos_contract_security_center_privacy", "security_center_status.py")
        cls.pi = _load("wcos_contract_privacy_indicators", "privacy_indicators.py")

    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="wcos-privacy-status-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.snapshot = self.tmp / "private-snapshot.json"

    def _doc(self, channels=(), timestamp=NOW, degraded=False, proc=False):
        sessions = [
            self.pi.ActiveSession(
                channel=ch,
                app_name="PrivateExampleApp",
                binary="/private/example/binary",
                pid=7654321 + i,
                source="portal" if ch == "screen_capture" else "pipewire",
            )
            for i, ch in enumerate(channels)
        ]
        pw = self.pi.ProbeResult(
            sessions=[s for s in sessions if s.source == "pipewire"],
            status="degraded" if degraded else "ok",
            reason="/private/example/probe" if degraded else "",
        )
        portal = self.pi.ProbeResult(sessions=[s for s in sessions if s.source == "portal"])
        return self.pi.build_snapshot(
            pw, portal, timestamp_unix=timestamp,
            proc_result=self.pi.ProbeResult() if proc else None,
        )

    def _write(self, doc) -> None:
        self.snapshot.write_text(json.dumps(doc), encoding="utf-8")

    @contextlib.contextmanager
    def _healthy(self):
        with contextlib.ExitStack() as stack:
            for name, value in (
                ("summarize_protection", {"state": "ready", "degraded": False, "degraded_reason": ""}),
                ("summarize_definitions", {"status": "ok"}),
                ("summarize_quarantine", {"corrupt_count": 0}),
                ("summarize_behavioural_alerts", {"by_severity": {}}),
                ("summarize_exclusions", {"status": "ok"}),
            ):
                stack.enter_context(mock.patch.object(self.scs, name, return_value=value))
            yield

    def _status(self, **kwargs):
        return self.scs.build_status(now_fn=lambda: NOW, **kwargs)

    def _privacy(self, path=None):
        with self._healthy():
            base = self._status()
            doc = self._status(privacy_snapshot_path=self.snapshot if path is None else path)
        self.assertIn("privacy", doc)
        rest = dict(doc)
        privacy = rest.pop("privacy")
        self.assertEqual(rest, base)
        encoded = json.dumps(privacy)
        for secret in ("PrivateExampleApp", "/private/example", "7654321", str(self.tmp),
                       "app_name", '"pid"', "binary"):
            self.assertNotIn(secret, encoded)
        self.assertEqual(set(privacy["indicators"]), set(CHANNELS))
        return privacy

    def _assert_unavailable(self, privacy, reason=None):
        self.assertIn(privacy["status"], ("unknown", "degraded"))
        for ch in CHANNELS:
            self.assertIn(privacy["indicators"][ch]["status"], ("unknown", "degraded"))
            self.assertIsNone(privacy["indicators"][ch]["active"])
            self.assertIsNone(privacy["indicators"][ch]["session_count"])
        if reason:
            self.assertEqual(privacy["reason"], reason)

    def _cli(self, *args: str, check: bool = True):
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", str(STATUS), *args],
            cwd=str(self.tmp), env=env, capture_output=True, text=True,
            timeout=30, check=False,
        )
        if check:
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)
        return result

    def test_active_and_idle_summaries_are_redacted_and_read_only(self):
        for proc in (False, True):
            self._write(self._doc(("camera", "camera", "microphone", "screen_capture"), proc=proc))
            before = self.snapshot.read_bytes()
            privacy = self._privacy()
            self.assertEqual(privacy["status"], "active")
            self.assertEqual(privacy["indicators"], {
                "camera": {"status": "active", "active": True, "session_count": 2},
                "microphone": {"status": "active", "active": True, "session_count": 1},
                "screen_capture": {"status": "active", "active": True, "session_count": 1},
            })
            self.assertEqual(self.snapshot.read_bytes(), before)
        self._write(self._doc(("microphone",)))
        privacy = self._privacy()
        self.assertEqual(privacy["indicators"]["camera"],
                         {"status": "idle", "active": False, "session_count": 0})
        self._write(self._doc())
        privacy = self._privacy()
        self.assertEqual(privacy["status"], "idle")
        for ch in CHANNELS:
            self.assertEqual(privacy["indicators"][ch]["session_count"], 0)

    def test_missing_unreadable_and_special_files(self):
        self._assert_unavailable(self._privacy(), "privacy_snapshot_missing")
        self._assert_unavailable(self._privacy(self.tmp), "privacy_snapshot_unreadable")
        self._assert_unavailable(self._privacy(""), "privacy_snapshot_invalid_path")
        self._write(self._doc())
        self.snapshot.chmod(0)
        try:
            self._assert_unavailable(self._privacy(), "privacy_snapshot_unreadable")
        finally:
            self.snapshot.chmod(0o600)
        fifo = self.tmp / "fifo"
        os.mkfifo(fifo)
        self._assert_unavailable(self._privacy(fifo), "privacy_snapshot_unreadable")
        with mock.patch.object(self.scs.os, "read", side_effect=PermissionError("denied")):
            privacy = self.scs.summarize_privacy_snapshot(self.snapshot, now_fn=lambda: NOW)
        self._assert_unavailable(privacy, "privacy_snapshot_unreadable")

    def test_symlinks_are_refused(self):
        self._write(self._doc())
        link = self.tmp / "link.json"
        link.symlink_to(self.snapshot)
        self._assert_unavailable(self._privacy(link), "privacy_snapshot_symlink")
        dangling = self.tmp / "dangling.json"
        dangling.symlink_to(self.tmp / "absent.json")
        self._assert_unavailable(self._privacy(dangling), "privacy_snapshot_symlink")
        parent = self.tmp / "parent"
        parent.symlink_to(self.tmp, target_is_directory=True)
        self._assert_unavailable(self._privacy(parent / self.snapshot.name),
                                 "privacy_snapshot_symlink")

    def test_stale_and_future_snapshots(self):
        limit = self.scs.PRIVACY_SNAPSHOT_MAX_AGE_SECONDS
        self._write(self._doc(timestamp=NOW - limit))
        self.assertEqual(self._privacy()["status"], "idle")
        for channels in ((), ("camera",)):
            self._write(self._doc(channels, timestamp=NOW - limit - 1))
            self._assert_unavailable(self._privacy(), "privacy_snapshot_stale")
        self._write(self._doc(timestamp=NOW + 1))
        self._assert_unavailable(self._privacy(), "privacy_snapshot_future")

    def test_malformed_snapshots(self):
        valid = self._doc(("camera",))
        raw_cases = [
            b"", b"{", b"\xff", b"[]", b"null",
            b'{"schema": 1, "schema": 2}',
            b'{"value": NaN}',
            b" " * (self.scs.PRIVACY_SNAPSHOT_MAX_BYTES + 1),
            b"[" * 10000 + b"]" * 10000,
        ]
        for raw in raw_cases:
            with self.subTest(raw=raw[:20]):
                self.snapshot.write_bytes(raw)
                self._assert_unavailable(self._privacy(), "privacy_snapshot_malformed")

        mutations = [
            lambda d: d.update(schema="other"),
            lambda d: d.update(schema_version=True),
            lambda d: d.update(telemetry_enabled=True),
            lambda d: d.update(status=[]),
            lambda d: d.update(status="idle"),
            lambda d: d.pop("timestamp_unix"),
            lambda d: d.update(timestamp_unix=True),
            lambda d: d.update(timestamp_unix="2000"),
            lambda d: d["indicators"].pop("microphone"),
            lambda d: d["indicators"]["camera"].update(count=0),
            lambda d: d["indicators"]["camera"].update(count=True),
            lambda d: d["indicators"]["camera"].update(active=False),
            lambda d: d["indicators"]["camera"]["sessions"][0].update(channel="microphone"),
            lambda d: d.pop("probes"),
            lambda d: d["probes"]["portal"].update(status="unknown"),
        ]
        for i, mutate in enumerate(mutations):
            with self.subTest(mutation=i):
                doc = copy.deepcopy(valid)
                mutate(doc)
                self._write(doc)
                self._assert_unavailable(self._privacy(), "privacy_snapshot_malformed")

    def test_degraded_probes_do_not_report_idle(self):
        self._write(self._doc(degraded=True))
        self._assert_unavailable(self._privacy(), "privacy_snapshot_probe_degraded")
        self._write(self._doc(("camera",), degraded=True))
        privacy = self._privacy()
        self.assertEqual(privacy["status"], "degraded")
        self.assertEqual(privacy["indicators"]["camera"],
                         {"status": "active", "active": True, "session_count": 1})
        for ch in ("microphone", "screen_capture"):
            self.assertEqual(privacy["indicators"][ch]["status"], "degraded")
            self.assertIsNone(privacy["indicators"][ch]["active"])

    def test_cli_is_optional_and_preserves_other_status(self):
        self._write(self._doc(("camera",), timestamp=int(time.time())))
        base = self._cli()
        self.assertNotIn("privacy", base)
        doc = self._cli("--privacy-snapshot", str(self.snapshot))
        self.assertEqual(doc.pop("privacy")["indicators"]["camera"]["session_count"], 1)
        for item in (base, doc):
            item.pop("generated_at", None)
        self.assertEqual(doc, base)

        missing = self._cli("--privacy-snapshot", str(self.tmp / "missing.json"))
        self._assert_unavailable(missing.pop("privacy"), "privacy_snapshot_missing")
        missing.pop("generated_at", None)
        self.assertEqual(missing, base)

        outdir = self.tmp / "out"
        outdir.mkdir(mode=0o700)
        output = outdir / "status.json"
        result = self._cli("--privacy-snapshot", str(self.snapshot), "--output", str(output), check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        saved = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(saved["privacy"]["status"], "active")

        before = self.snapshot.read_bytes()
        result = self._cli("--privacy-snapshot", str(self.snapshot),
                           "--output", str(self.snapshot), check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.snapshot.read_bytes(), before)

    def test_bounded_output_keeps_privacy_summary(self):
        self._write(self._doc(("camera",)))
        with self._healthy():
            doc = self._status(privacy_snapshot_path=self.snapshot)
        doc["oversized"] = "x" * (self.scs.MAX_DESKTOP_STATUS_BYTES + 1)
        bounded = json.loads(self.scs._bounded_desktop_status(doc))
        self.assertEqual(bounded["privacy"], doc["privacy"])


if __name__ == "__main__":
    unittest.main()
