#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Tests for the engine load benchmark (measure_engine_load.py) with a small synthetic set. They check that it measures
what it says; they set no time limit, because that would make the suite depend on how busy the machine is."""
import contextlib
import io
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import measure_engine_load as m  # noqa: E402
import wcos_broker as wb  # noqa: E402
import wcos_scan as ws  # noqa: E402


@unittest.skipIf(ws.yara is None, "yara module not installed")
class EngineLoad(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(prefix="wcos-bench-test-")
        self.addCleanup(t.cleanup)
        self.tmp = t.name

    def test_real_worker_loads_the_whole_set(self):
        r = m.measure(200, 1000, runs=1)
        self.assertEqual((r["rules"], r["hashes"]), (200, 1000))
        for k in ("start_ms", "compile_ms", "hashes_ms", "load_ms", "scan_ms", "peak_mb"):
            self.assertGreater(r[k], 0, k)

    def test_a_partly_loaded_set_gives_no_number(self):
        real = m.write_set

        def drop_last_rule(*a, **k):
            rules, hashes = real(*a, **k)
            with open(rules) as f:
                text = f.read()
            with open(rules, "w") as f:
                f.write(text[:text.index(f"rule {m.LAST_RULE}")])
            return rules, hashes
        with mock.patch.object(m, "write_set", drop_last_rule):
            with self.assertRaisesRegex(RuntimeError, "last entry did not detect"):
                m.measure(20, 20, runs=1)

    def test_sets_are_reproducible(self):
        def read(paths):
            return [pathlib.Path(p).read_bytes() for p in paths]
        with contextlib.ExitStack() as es:
            a, b, c = (es.enter_context(tempfile.TemporaryDirectory(dir=self.tmp)) for _ in range(3))
            first = read(m.write_set(a, 50, 50))
            self.assertEqual(first, read(m.write_set(b, 50, 50)))
            self.assertNotEqual(first, read(m.write_set(c, 50, 50, seed=1)))

    def test_worker_loads_200_000_hashes(self):
        r = m.measure(1, 200_000, runs=1)      # fails unless the last hash detects its marker
        self.assertEqual(r["hashes"], 200_000)

    def test_hash_list_over_the_size_limit_is_refused_by_the_worker(self):
        rules, hashes = m.write_set(self.tmp, 1, 1)
        with open(hashes, "a") as f:
            f.write(" " * ws.MAX_HASH_LIST_BYTES)
        eng = wb.Engine(rules=[rules], hashes=hashes)
        self.addCleanup(eng.close)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaisesRegex(wb.BrokerError, "hash list too large"):
            eng.start()

    def test_busy_machine_is_refused(self):
        err = io.StringIO()
        with mock.patch.object(m, "busy_reason", return_value="qemu-system-x86 is running"), \
                mock.patch.object(m, "measure") as run, contextlib.redirect_stderr(err):
            self.assertEqual(m.main(["--sizes", "10:10"]), 3)
        run.assert_not_called()
        self.assertIn("qemu-system-x86", err.getvalue())

    def test_sizes(self):
        self.assertEqual(m.parse_sizes("0:0,5:10"), [(0, 0), (5, 10)])
        for bad in ("5", "0:5", "a:b", "-1:2"):
            with self.assertRaises(m.argparse.ArgumentTypeError):
                m.parse_sizes(bad)


if __name__ == "__main__":
    unittest.main(verbosity=1)
