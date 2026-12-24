#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Unit and integration tests for Security Center UI v1 offline local status aggregator."""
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
import quarantine as quar
import security_center_status as scs

HAVE_CRYPTO = defs._backend_name() == "cryptography"


def _make_alert(rule_id: str, severity: str, ts: float, pid: int = 1234) -> bytes:
    rec = {
        "rule_id": rule_id,
        "rule_name": f"Rule {rule_id}",
        "severity": severity,
        "verdict": "suspicious",
        "app_id": "wine_test",
        "pid": pid,
        "uid": 1000,
        "exe": "/usr/bin/wine64",
        "ts": ts,
        "reason": f"test alert {rule_id}",
        "evidence": {},
    }
    return (json.dumps(rec) + "\n").encode("utf-8")


class TestSecurityCenterStatus(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wcos-sc-status-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

        # Signed definitions fixture
        self.keys_dir = os.path.join(self.tmp, "keys")
        self.key = fx.TestKey(use_openssl=not HAVE_CRYPTO)
        self.addCleanup(self.key.cleanup)
        self.key.write_pub(self.keys_dir)
        self.keys = defs.load_keys(self.keys_dir)
        self.defs_dir = os.path.join(self.tmp, "defs")
        self.clock = [fx.T0]

        src_set = os.path.join(self.tmp, "src-set-1")
        fx.make_set(src_set, self.key, sequence=7, created=fx.T0 - 3600, expires=fx.T0 + 86400)
        store = defs.DefinitionStore(self.defs_dir, self.keys, now=lambda: self.clock[0])
        store.apply(src_set)

        # Quarantine fixture (non-malicious test sample)
        self.quar_dir = os.path.join(self.tmp, "quarantine")
        quar.ensure_store(self.quar_dir)
        sample = os.path.join(self.tmp, "sample.bin")
        with open(sample, "wb") as fh:
            fh.write(b"harmless-quarantine-test-bytes")
        quar.quarantine_file(sample, self.quar_dir, detections=[{"engine": "test", "name": "Test.Rule"}])

        # Behavioural alerts JSONL (medium severity)
        self.alerts_log = os.path.join(self.tmp, "alerts.jsonl")
        with open(self.alerts_log, "wb") as fh:
            fh.write(_make_alert("BR-001", "medium", 1000))
            fh.write(b"{not-valid-json\n")
            fh.write(_make_alert("BR-002", "low", 2000))

        # Exclusions config JSON
        self.excl_file = os.path.join(self.tmp, "exclusions.json")
        with open(self.excl_file, "w", encoding="utf-8") as fh:
            json.dump({
                "exclusions": {
                    "paths": ["/var/cache/build"],
                    "extensions": [".pdb", ".log"],
                    "app_ids": ["trusted_builder"],
                }
            }, fh)

        # Broker status JSON
        self.broker_file = os.path.join(self.tmp, "broker_status.json")
        with open(self.broker_file, "w", encoding="utf-8") as fh:
            json.dump({
                "state": "ready",
                "degraded_reason": "",
                "capabilities": ["scan-fd", "amsi-scan-memfd", "amsi-scan-buffer"],
            }, fh)

    def test_protected_full_aggregation_and_zero_network_io(self):
        def _forbid_net(*args, **kwargs):
            raise AssertionError("network I/O is forbidden in offline status aggregator")

        with mock.patch.object(socket, "socket", side_effect=_forbid_net):
            doc = scs.build_status(
                broker_status_path=self.broker_file,
                defs_dir=self.defs_dir,
                keys_dir=self.keys_dir,
                quarantine_dir=self.quar_dir,
                alerts_log_path=self.alerts_log,
                exclusions_path=self.excl_file,
                now_fn=lambda: self.clock[0],
            )

        self.assertEqual(doc["schema"], scs.SCHEMA_NAME)
        self.assertEqual(doc["schema_version"], 1)
        self.assertEqual(doc["overall"], "protected")
        self.assertEqual(doc["reasons"], [])
        self.assertIs(doc["telemetry_enabled"], False)
        self.assertIs(doc["network_io"], False)

        # Protection
        self.assertEqual(doc["protection"]["state"], "ready")
        self.assertFalse(doc["protection"]["degraded"])
        self.assertTrue(doc["protection"]["fail_closed"])
        self.assertIn("amsi-scan-memfd", doc["protection"]["capabilities"])

        # Definitions
        self.assertEqual(doc["definitions"]["status"], "ok")
        self.assertEqual(doc["definitions"]["sequence"], 7)
        self.assertFalse(doc["definitions"]["expired"])
        self.assertEqual(doc["definitions"]["seconds_until_expiry"], 86400)
        self.assertGreaterEqual(doc["definitions"]["rule_files"], 1)

        # Quarantine
        self.assertEqual(doc["quarantine"]["status"], "ok")
        self.assertEqual(doc["quarantine"]["count"], 1)
        self.assertEqual(doc["quarantine"]["valid_count"], 1)
        self.assertEqual(doc["quarantine"]["corrupt_count"], 0)
        self.assertEqual(doc["quarantine"]["total_bytes"], len(b"harmless-quarantine-test-bytes"))

        # Behavioural alerts (newest first)
        self.assertEqual(doc["behavioural_alerts"]["status"], "ok")
        self.assertEqual(doc["behavioural_alerts"]["total_valid"], 2)
        self.assertEqual(doc["behavioural_alerts"]["malformed_lines"], 1)
        self.assertEqual(doc["behavioural_alerts"]["recent"][0]["rule_id"], "BR-002")

        # Exclusions
        self.assertEqual(doc["exclusions"]["status"], "ok")
        self.assertEqual(doc["exclusions"]["total_count"], 4)
        self.assertEqual(doc["exclusions"]["paths_count"], 1)
        self.assertEqual(doc["exclusions"]["extensions_count"], 2)
        self.assertEqual(doc["exclusions"]["app_ids_count"], 1)

    def test_degraded_on_missing_or_degraded_broker_and_corrupt_definitions(self):
        # Missing broker status -> fail-closed degraded
        doc_missing = scs.build_status(
            defs_dir=self.defs_dir,
            keys_dir=self.keys_dir,
            now_fn=lambda: self.clock[0],
        )
        self.assertEqual(doc_missing["overall"], "degraded")
        self.assertEqual(doc_missing["protection"]["state"], "unavailable")
        self.assertTrue(doc_missing["protection"]["degraded"])
        self.assertIn("broker_status_missing", doc_missing["reasons"])

        # Degraded broker
        doc_deg = scs.build_status(
            broker_status={"state": "degraded", "degraded_reason": "engine_crash"},
            defs_dir=self.defs_dir,
            keys_dir=self.keys_dir,
            now_fn=lambda: self.clock[0],
        )
        self.assertEqual(doc_deg["overall"], "degraded")
        self.assertIn("engine_crash", doc_deg["reasons"])

        # Tampered active definition signature -> corrupt + read-only (state.json unchanged)
        state_path = os.path.join(self.defs_dir, "state.json")
        with open(state_path, "rb") as sfh:
            before_state = sfh.read()
        active_slot = json.loads(before_state)["active"]
        sig_path = os.path.join(self.defs_dir, "slots", active_slot, "manifest.sig")
        with open(sig_path, "wb") as fh:
            fh.write(b"tampered-signature\n")

        doc_bad_defs = scs.build_status(
            broker_status_path=self.broker_file,
            defs_dir=self.defs_dir,
            keys_dir=self.keys_dir,
            now_fn=lambda: self.clock[0],
        )
        self.assertEqual(doc_bad_defs["overall"], "degraded")
        self.assertEqual(doc_bad_defs["definitions"]["status"], "corrupt")
        self.assertIn("definitions_corrupt", doc_bad_defs["reasons"])
        with open(state_path, "rb") as sfh:
            self.assertEqual(sfh.read(), before_state)

    def test_attention_on_expired_defs_corrupt_quarantine_high_alerts_and_bad_exclusions(self):
        # Advance clock past expiry
        expired_now = fx.T0 + 86400 + 10
        # Inject corrupt quarantine metadata
        with open(os.path.join(self.quar_dir, "badrec.json"), "w", encoding="utf-8") as fh:
            fh.write("{corrupt")
        # Append high-severity alert
        with open(self.alerts_log, "ab") as fh:
            fh.write(_make_alert("BR-005", "high", 3000))
        # Invalid exclusion spec
        bad_excl = os.path.join(self.tmp, "bad_excl.json")
        with open(bad_excl, "w", encoding="utf-8") as fh:
            json.dump({"paths": ["/"]}, fh)

        doc = scs.build_status(
            broker_status_path=self.broker_file,
            defs_dir=self.defs_dir,
            keys_dir=self.keys_dir,
            quarantine_dir=self.quar_dir,
            alerts_log_path=self.alerts_log,
            exclusions_path=bad_excl,
            now_fn=lambda: expired_now,
        )
        self.assertEqual(doc["overall"], "attention")
        self.assertEqual(doc["definitions"]["status"], "stale")
        self.assertTrue(doc["definitions"]["expired"])
        self.assertEqual(doc["quarantine"]["corrupt_count"], 1)
        self.assertEqual(doc["exclusions"]["status"], "invalid")
        for expected in (
            "definitions_expired",
            "quarantine_corrupt",
            "behavioural_high_alerts",
            "exclusions_invalid",
        ):
            self.assertIn(expected, doc["reasons"])

    def test_symlink_refusal_and_cli_roundtrip(self):
        link_alerts = os.path.join(self.tmp, "alerts_link.jsonl")
        os.symlink(self.alerts_log, link_alerts)
        link_broker = os.path.join(self.tmp, "broker_link.json")
        os.symlink(self.broker_file, link_broker)

        doc = scs.build_status(
            broker_status_path=link_broker,
            alerts_log_path=link_alerts,
            defs_dir=self.defs_dir,
            keys_dir=self.keys_dir,
            now_fn=lambda: self.clock[0],
        )
        self.assertEqual(doc["protection"]["state"], "unavailable")
        self.assertEqual(doc["behavioural_alerts"]["status"], "unreadable")

        buf = io.StringIO()
        with mock.patch.object(sys, "stdout", buf):
            rc = scs.main([
                "--broker-status", self.broker_file,
                "--defs-dir", self.defs_dir,
                "--keys-dir", self.keys_dir,
                "--quarantine-dir", self.quar_dir,
                "--alerts-log", self.alerts_log,
                "--exclusions-file", self.excl_file,
                "--recent-limit", "5",
                "--pretty",
            ])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["schema"], scs.SCHEMA_NAME)
        self.assertIs(parsed["telemetry_enabled"], False)

        err = io.StringIO()
        with mock.patch.object(sys, "stderr", err):
            rc_bad = scs.main(["--recent-limit", "0"])
        self.assertEqual(rc_bad, 2)


    def test_fifo_inputs_fail_closed_without_blocking(self):
        fifo_broker = os.path.join(self.tmp, "broker.fifo")
        fifo_alerts = os.path.join(self.tmp, "alerts.fifo")
        fifo_excl = os.path.join(self.tmp, "excl.fifo")
        for p in (fifo_broker, fifo_alerts, fifo_excl):
            os.mkfifo(p)

        doc = scs.build_status(
            broker_status_path=fifo_broker,
            alerts_log_path=fifo_alerts,
            exclusions_path=fifo_excl,
            defs_dir=self.defs_dir,
            keys_dir=self.keys_dir,
            now_fn=lambda: self.clock[0],
        )
        self.assertEqual(doc["overall"], "degraded")
        self.assertEqual(doc["protection"]["state"], "unavailable")
        self.assertEqual(doc["behavioural_alerts"]["status"], "unreadable")
        self.assertEqual(doc["exclusions"]["status"], "invalid")

    def test_duplicate_json_keys_fail_closed_in_broker_and_exclusions(self):
        dup_broker = os.path.join(self.tmp, "dup_broker.json")
        with open(dup_broker, "w", encoding="utf-8") as fh:
            fh.write('{"state":"degraded","state":"ready"}')
        dup_excl = os.path.join(self.tmp, "dup_excl.json")
        with open(dup_excl, "w", encoding="utf-8") as fh:
            fh.write('{"paths":[],"paths":["/tmp/x"]}')

        doc = scs.build_status(
            broker_status_path=dup_broker,
            exclusions_path=dup_excl,
            defs_dir=self.defs_dir,
            keys_dir=self.keys_dir,
            now_fn=lambda: self.clock[0],
        )
        self.assertEqual(doc["protection"]["state"], "unavailable")
        self.assertEqual(doc["protection"]["degraded_reason"], "broker_status_invalid")
        self.assertEqual(doc["exclusions"]["status"], "invalid")

    def test_symlinked_defs_keys_and_quarantine_dirs_fail_closed(self):
        link_defs = os.path.join(self.tmp, "link_defs")
        link_keys = os.path.join(self.tmp, "link_keys")
        link_quar = os.path.join(self.tmp, "link_quar")
        os.symlink(self.defs_dir, link_defs)
        os.symlink(self.keys_dir, link_keys)
        os.symlink(self.quar_dir, link_quar)

        d1 = scs.summarize_definitions(defs_dir=link_defs, keys_dir=self.keys_dir, now_fn=lambda: self.clock[0])
        self.assertEqual((d1["status"], d1["error"]), ("corrupt", "definitions_dir_symlink"))

        d2 = scs.summarize_definitions(defs_dir=self.defs_dir, keys_dir=link_keys, now_fn=lambda: self.clock[0])
        self.assertEqual((d2["status"], d2["error"]), ("corrupt", "keys_dir_symlink"))

        q1 = scs.summarize_quarantine(quarantine_dir=link_quar)
        self.assertEqual((q1["status"], q1["corrupt_count"]), ("corrupt", 1))

if __name__ == "__main__":
    unittest.main()
