#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline end-to-end test: offline_bundle (pack -> verify -> import) -> security_center_status."""
import io
import json
import os
import shutil
import socket
import sys
import tempfile
import unittest
from unittest import mock

TESTS = os.path.dirname(os.path.abspath(__file__))
PROTO = os.path.dirname(TESTS)
sys.path.insert(0, PROTO)
sys.path.insert(0, TESTS)

import definitions as defs
import defs_fixtures as fx
import offline_bundle as ob
import security_center_status as scs

HAVE_CRYPTO = defs._backend_name() == "cryptography"


class TestOfflineE2EStatus(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wcos-offline-e2e-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

        self.keys_dir = os.path.join(self.tmp, "keys")
        self.key = fx.TestKey(use_openssl=not HAVE_CRYPTO)
        self.addCleanup(self.key.cleanup)
        self.key.write_pub(self.keys_dir)
        self.store_dir = os.path.join(self.tmp, "store")
        self.quar_dir = os.path.join(self.tmp, "quarantine")
        os.makedirs(self.quar_dir, mode=0o700)

        self.broker_file = os.path.join(self.tmp, "broker.json")
        with open(self.broker_file, "w", encoding="utf-8") as fh:
            json.dump({
                "state": "ready",
                "degraded_reason": "",
                "capabilities": ["scan-fd", "amsi-scan-memfd", "amsi-scan-buffer"],
            }, fh)

        self.set1 = os.path.join(self.tmp, "set1")
        self.set2 = os.path.join(self.tmp, "set2")
        fx.make_set(self.set1, self.key, sequence=1, version="2026.12.17-1", created=fx.T0 - 3600, expires=fx.T0 + 86400)
        fx.make_set(self.set2, self.key, sequence=2, version="2026.12.17-2", created=fx.T0 - 1800, expires=fx.T0 + 86400 * 2)

    def test_pack_verify_import_and_status_reflects_ab_activation_zero_network(self):
        b1 = os.path.join(self.tmp, "defs-1.wcosdefs.tar.gz")
        b2 = os.path.join(self.tmp, "defs-2.wcosdefs.tar.gz")

        def _forbid_net(*args, **kwargs):
            raise AssertionError("network I/O is forbidden in offline E2E flow")

        with mock.patch.object(socket, "socket", side_effect=_forbid_net):
            # 1) Pack -> verify -> import seq 1 -> slot A
            ob.pack_bundle(self.set1, b1, keys_dir=self.keys_dir)
            v1 = ob.verify_bundle(b1, self.keys_dir, now_fn=lambda: fx.T0)
            self.assertTrue(v1["valid"])
            self.assertEqual(v1["version"], "2026.12.17-1")

            imp1 = ob.import_bundle(b1, self.store_dir, self.keys_dir, now_fn=lambda: fx.T0)
            self.assertEqual(imp1["slot"], "A")

            st1 = scs.build_status(
                broker_status_path=self.broker_file,
                defs_dir=self.store_dir,
                keys_dir=self.keys_dir,
                quarantine_dir=self.quar_dir,
                now_fn=lambda: fx.T0,
            )
            self.assertEqual(st1["overall"], "protected")
            self.assertIs(st1["telemetry_enabled"], False)
            self.assertIs(st1["network_io"], False)
            self.assertEqual(st1["definitions"]["status"], "ok")
            self.assertEqual(st1["definitions"]["slot"], "A")
            self.assertEqual(st1["definitions"]["sequence"], 1)
            self.assertEqual(st1["definitions"]["version"], "2026.12.17-1")

            # 2) Pack -> verify -> import seq 2 -> slot B
            ob.pack_bundle(self.set2, b2, keys_dir=self.keys_dir)
            v2 = ob.verify_bundle(b2, self.keys_dir, now_fn=lambda: fx.T0)
            self.assertTrue(v2["valid"])
            self.assertEqual(v2["version"], "2026.12.17-2")

            imp2 = ob.import_bundle(b2, self.store_dir, self.keys_dir, now_fn=lambda: fx.T0)
            self.assertEqual(imp2["slot"], "B")

            # 3) Anti-rollback: re-importing seq 1 must fail closed and leave slot B intact
            with self.assertRaises(defs.DefinitionsError):
                ob.import_bundle(b1, self.store_dir, self.keys_dir, now_fn=lambda: fx.T0)

            # 4) Verify Security Center status via CLI & API reports slot B / seq 2
            st2 = scs.build_status(
                broker_status_path=self.broker_file,
                defs_dir=self.store_dir,
                keys_dir=self.keys_dir,
                quarantine_dir=self.quar_dir,
                now_fn=lambda: fx.T0,
            )
            self.assertEqual(st2["overall"], "protected")
            self.assertEqual(st2["definitions"]["slot"], "B")
            self.assertEqual(st2["definitions"]["sequence"], 2)
            self.assertEqual(st2["definitions"]["version"], "2026.12.17-2")

            out = io.StringIO()
            with mock.patch.object(sys, "stdout", out):
                rc = scs.main([
                    "--broker-status", self.broker_file,
                    "--defs-dir", self.store_dir,
                    "--keys-dir", self.keys_dir,
                    "--quarantine-dir", self.quar_dir,
                ])
            self.assertEqual(rc, 0)
            cli_doc = json.loads(out.getvalue())
            self.assertEqual(cli_doc["definitions"]["slot"], "B")
            self.assertEqual(cli_doc["definitions"]["version"], "2026.12.17-2")
            self.assertIs(cli_doc["telemetry_enabled"], False)


if __name__ == "__main__":
    unittest.main()
