#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Fault-injection tests for the quarantine store and the scan loop (stdlib only).

For every step of quarantine_file / restore_file a failure is injected (ENOSPC, EIO, EACCES via
monkeypatching os/open/json). The invariant after each injected fault:
  * the user's file is never lost: either it is still at its original path, unchanged, or a complete
    quarantine record (blob + metadata, sha256 matching) exists;
  * the store holds no partial entries;
  * the scanner reports an error for that file and carries on (no exception escapes).
Restart-after-crash of the real services needs systemd and is covered by the QEMU guest tests
planned in testing/M1_SPEC.md; this file covers what can be verified without a VM.
"""
import errno
import hashlib
import json
import os
import sys
import tempfile
import unittest
import warnings
from unittest import mock

warnings.simplefilter("ignore", ResourceWarning)  # test helpers read files inline

HERE = os.path.dirname(os.path.abspath(__file__))
PROTO = os.path.dirname(HERE)
sys.path.insert(0, PROTO)
import quarantine as qm  # noqa: E402
import wcos_scan as ws  # noqa: E402

# split so this source file does not itself match the synthetic marker rule
def _read(path, mode="rb"):
    with open(path, mode) as fh:
        return fh.read()


def _write(path, text):
    with open(path, "w") as fh:
        fh.write(text)


CONTENT = b"WCOS-SYNTHETIC-" + b"MALWARE-" + b"MARKER-" + b"x" * 100


class Env(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = os.path.join(self.tmp.name, "store")
        self.f = os.path.join(self.tmp.name, "victim.bin")
        with open(self.f, "wb") as fh:
            fh.write(CONTENT)

    def store_entries(self):
        return sorted(os.listdir(self.store)) if os.path.isdir(self.store) else []

    def assert_safe(self):
        """The invariant: never lose the file, never leave partial entries."""
        entries = self.store_entries()
        orig_ok = os.path.isfile(self.f) and _read(self.f, "rb") == CONTENT
        blobs = [e for e in entries if e.endswith(".qbin")]
        metas = [e for e in entries if e.endswith(".json")]
        stray = [e for e in entries if not e.endswith((".qbin", ".json"))]
        self.assertEqual(stray, [], f"stray files in store: {stray}")
        self.assertEqual(len(blobs), len(metas), f"partial entry: {entries}")
        if orig_ok:
            self.assertEqual(entries, [], f"original kept but store not clean: {entries}")
        else:
            self.assertEqual(len(metas), 1, "original gone but no complete record")
            with open(os.path.join(self.store, metas[0])) as fh:
                meta = json.load(fh)
            raw = _read(os.path.join(self.store, blobs[0]), "rb")
            self.assertEqual(hashlib.sha256(qm._scramble(raw)).hexdigest(), meta["sha256"])


class QuarantineFaults(Env):
    def test_failure_at_each_step_keeps_file_safe(self):
        real_open, real_replace, real_remove, real_fsync = os.open, os.replace, os.remove, os.fsync
        steps = {
            "open blob": ("os.open", lambda p, *a, **k: (_ for _ in ()).throw(OSError(errno.EACCES, "denied")) if str(p).endswith(".qbin") else real_open(p, *a, **k)),
            "fsync blob (EIO)": ("os.fsync", lambda fd: (_ for _ in ()).throw(OSError(errno.EIO, "io error"))),
            "metadata rename": ("os.replace", lambda a, b: (_ for _ in ()).throw(OSError(errno.ENOSPC, "no space")) if str(b).endswith(".json") else real_replace(a, b)),
            "remove original": ("os.remove", lambda p: (_ for _ in ()).throw(OSError(errno.EPERM, "immutable")) if p == self.f else real_remove(p)),
        }
        for name, (target, repl) in steps.items():
            with self.subTest(step=name):
                with mock.patch(target, side_effect=repl):
                    with self.assertRaises(qm.QuarantineError):
                        qm.quarantine_file(self.f, self.store, [])
                self.assert_safe()
                self.assertTrue(os.path.isfile(self.f))

    def test_disk_full_while_writing_blob(self):
        real = qm._scramble
        with mock.patch.object(qm, "_scramble", side_effect=lambda d: real(d)):
            with mock.patch("os.open", side_effect=self._enospc_on_json()):
                with self.assertRaises(qm.QuarantineError):
                    qm.quarantine_file(self.f, self.store, [])
        self.assert_safe()

    def _enospc_on_json(self):
        real_open = os.open

        def fake(path, *a, **k):
            if str(path).endswith(".tmp"):
                raise OSError(errno.ENOSPC, "no space left on device")
            return real_open(path, *a, **k)
        return fake

    def test_success_path_still_consistent(self):
        meta = qm.quarantine_file(self.f, self.store, [{"engine": "t", "name": "x"}])
        self.assertFalse(os.path.exists(self.f))
        self.assert_safe()
        self.assertEqual(meta["sha256"], hashlib.sha256(CONTENT).hexdigest())

    def test_corrupt_record_does_not_hide_others_and_errors_cleanly(self):
        meta = qm.quarantine_file(self.f, self.store, [])
        _write(os.path.join(self.store, "20000101000000-deadbeef.json"), "{broken")
        items = qm.list_quarantine(self.store)
        self.assertEqual(len(items), 2)
        self.assertTrue(any(i.get("corrupt") for i in items))
        with self.assertRaises(qm.QuarantineError):
            qm.restore_file(self.store, "20000101000000-deadbeef")
        self.assertEqual(qm.restore_file(self.store, meta["id"]), self.f)  # good item still restorable
        self.assertEqual(_read(self.f, "rb"), CONTENT)

    def test_restore_failure_keeps_item(self):
        meta = qm.quarantine_file(self.f, self.store, [])
        for target, kw in (("os.link", {}), ("os.replace", {"overwrite": True})):
            with mock.patch(target, side_effect=OSError(errno.EIO, "io")):
                with self.assertRaises(qm.QuarantineError):
                    qm.restore_file(self.store, meta["id"], **kw)
            self.assertEqual([n for n in os.listdir(self.tmp.name) if n.startswith(".wcos-restore-")], [])
        self.assertEqual(len(qm.list_quarantine(self.store)), 1)  # still quarantined, nothing lost
        self.assertEqual(qm.restore_file(self.store, meta["id"]), self.f)

    def test_tampered_blob_is_detected(self):
        meta = qm.quarantine_file(self.f, self.store, [])
        blob = os.path.join(self.store, meta["id"] + ".qbin")
        with open(blob, "r+b") as fh:
            fh.write(b"\x00")
        with self.assertRaises(qm.QuarantineError):
            qm.restore_file(self.store, meta["id"])


class ScanLoopFaults(Env):
    def test_unreadable_file_is_reported_and_scan_continues(self):
        good = os.path.join(self.tmp.name, "good.txt")
        _write(good, "hello")
        real_os_open = os.open

        def flaky(path, *a, **k):
            if str(path) == self.f:
                raise OSError(errno.EIO, "I/O error")
            return real_os_open(path, *a, **k)
        with mock.patch("os.open", side_effect=flaky):
            r_bad = ws.scan_file(self.f, None, {})
        r_good = ws.scan_file(good, None, {})
        self.assertEqual(r_bad["verdict"], "error")
        self.assertEqual(r_good["verdict"], "clean")

    def test_rule_engine_error_becomes_error_verdict(self):
        if ws.yara is None:
            self.skipTest("yara not installed")

        class Boom:
            def match(self, **k):
                raise ws.yara.Error("injected engine failure")
        r = ws.scan_file(self.f, Boom(), {})
        self.assertEqual(r["verdict"], "error")
        self.assertIn("injected", r["reason"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
