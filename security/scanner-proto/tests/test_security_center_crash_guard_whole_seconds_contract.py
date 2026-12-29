#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract: Security Center publishes crash-guard timings as whole seconds (no JSON floats).

The desktop shell's status reader accepts integers only, so a single float anywhere in
status.json makes it reject the whole document and drop every optional section.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
TESTS = os.path.dirname(os.path.abspath(__file__))
PROTO = os.path.dirname(TESTS)
sys.path.insert(0, PROTO)
sys.path.insert(0, TESTS)

import crash_rollback as cr  # noqa: E402
import definitions as defs  # noqa: E402
import defs_fixtures as fx  # noqa: E402
import security_center_status as scs  # noqa: E402

HAVE_CRYPTO = defs._backend_name() == "cryptography"


def _floats(value, path="$"):
    if isinstance(value, bool):
        return []
    if isinstance(value, float):
        return [path]
    if isinstance(value, dict):
        return [p for k, v in value.items() for p in _floats(v, f"{path}.{k}")]
    if isinstance(value, list):
        return [p for i, v in enumerate(value) for p in _floats(v, f"{path}[{i}]")]
    return []


class TestCrashGuardWholeSeconds(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="wcos-cg-int-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.keys_dir = os.path.join(self.tmp, "keys")
        self.key = fx.TestKey(use_openssl=not HAVE_CRYPTO)
        self.addCleanup(self.key.cleanup)
        self.key.write_pub(self.keys_dir)
        keys = defs.load_keys(self.keys_dir)
        self.store_dir = os.path.join(self.tmp, "store")
        self.clock = [float(fx.T0)]
        self.store = defs.DefinitionStore(self.store_dir, keys, now=lambda: self.clock[0])
        for seq, name in ((1, "set1"), (2, "set2")):
            src = os.path.join(self.tmp, name)
            fx.make_set(src, self.key, sequence=seq, version=f"2026.12.29-{seq}",
                        created=fx.T0 - 60, expires=fx.T0 + 86400 * seq)
            self.store.apply(src)
            self.clock[0] += 10.0

    def test_helper_rounds_up_and_keeps_other_types(self) -> None:
        doc = {"a": 300.0, "b": 287.25, "c": 0.0, "d": True, "e": None, "f": "x", "g": 3,
               "h": [1.5, {"i": float("nan")}], "j": -0.5}
        out = scs._whole_seconds(doc)
        self.assertEqual(out, {"a": 300, "b": 288, "c": 0, "d": True, "e": None, "f": "x", "g": 3,
                               "h": [2, {"i": None}], "j": -1})
        self.assertIs(out["d"], True)
        self.assertEqual(_floats(out), [])

    def test_guard_results_are_whole_seconds(self) -> None:
        guard = cr.CrashLoopGuard(self.store, probation_seconds=300.0, crash_threshold=3,
                                  now_fn=lambda: self.clock[0])
        self.clock[0] += 2.5
        self.assertEqual(_floats(guard.status()), [])
        res = guard.record_engine_crash("engine_crashed")
        self.assertEqual(_floats(res), [])
        self.assertIsInstance(res.get("probation_remaining_seconds"), int)
        self.assertEqual(_floats(guard.record_healthy_scan()), [])

    def test_summary_in_probation_is_integer_only(self) -> None:
        self.clock[0] += 2.5
        summary = scs.summarize_definitions(self.store_dir, self.keys_dir, now_fn=lambda: self.clock[0])
        cg = summary["crash_guard"]
        self.assertIsInstance(cg, dict)
        self.assertTrue(cg["in_probation"])
        self.assertIsInstance(cg["probation_seconds"], int)
        self.assertEqual(cg["probation_seconds"], int(cr.DEFAULT_PROBATION_SECONDS))
        self.assertIsInstance(cg["probation_remaining_seconds"], int)
        self.assertGreater(cg["probation_remaining_seconds"], 0)
        self.assertLessEqual(cg["probation_remaining_seconds"], cg["probation_seconds"])
        self.assertEqual(_floats(summary), [])

    def test_summary_after_rollback_is_integer_only(self) -> None:
        guard = cr.CrashLoopGuard(self.store, probation_seconds=300.0, crash_threshold=2,
                                  now_fn=lambda: self.clock[0])
        for _ in range(2):
            self.clock[0] += 1.25
            guard.record_engine_crash("engine_crashed")
        summary = scs.summarize_definitions(self.store_dir, self.keys_dir, now_fn=lambda: self.clock[0])
        cg = summary["crash_guard"]
        self.assertIsNotNone(cg["last_rollback"])
        self.assertIsInstance(cg["last_rollback"]["elapsed_seconds"], int)
        self.assertEqual(_floats(summary), [])

    def test_full_status_document_has_no_floats(self) -> None:
        self.clock[0] += 2.5
        doc = scs.build_status(defs_dir=self.store_dir, keys_dir=self.keys_dir,
                               now_fn=lambda: self.clock[0])
        self.assertEqual(_floats(doc), [])
        text = json.dumps(doc)
        self.assertNotIn("300.0", text)


if __name__ == "__main__":
    unittest.main()
