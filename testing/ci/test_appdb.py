#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for testing/appdb/gen_list.py (App Compatibility Center list skeleton). Temp dirs only."""
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "appdb"))
import gen_list  # noqa: E402

CORPUS = '''[[app]]
id = "a"
arch = "x64"
[[app]]
id = "b"
[[bundle]]
id = "c"
checks = ["c-one"]
[[app]]
id = "d"
[[tool]]
id = "t"
'''
MAP = '[map]\na = ["a-one", "a-two"]\nb = ["b-one"]\n'
LOG = ("WCOS-WINE: CHECK a-one PASS (1s)\r\nWCOS-WINE: CHECK a-two PASS (1s) - ok\n"
       "WCOS-WINE: CHECK b-one FAIL (2s)\nWCOS-WINE: CHECK c-one SKIP (0s)\n  | WCOS-WINE: CHECK d-x PASS\n")


def make(d, log=LOG):
    (d / "corpus.toml").write_text(CORPUS)
    (d / "map.toml").write_text(MAP)
    run = d / "results" / "20990101-000000-box-0000"
    run.mkdir(parents=True)
    (run / "summary.json").write_text(json.dumps({"git_full": "f" * 40, "results": [{"name": gen_list.ENTRY}],
                                                 "build_artifacts": {"rootfs": {"sha256": "e" * 64}}}))
    (run / f"{gen_list.ENTRY}.log").write_text(log)
    return ["--corpus", str(d / "corpus.toml"), "--map", str(d / "map.toml"), "--results-dir", str(d / "results")]


class GenList(unittest.TestCase):
    def test_statuses(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            args = make(d)
            gen_list.main(args + ["--json", "--out", str(d / "o.json")])
            doc = json.loads((d / "o.json").read_text())
            st = {r["id"]: r["status"] for r in doc["apps"]}
            self.assertEqual(st, {"a": "pass", "b": "fail", "c": "skip", "d": "no-check"})
            self.assertEqual(doc["source"]["run"], "20990101-000000-box-0000")
            self.assertEqual(doc["source"]["rootfs_sha256"], "e" * 64)

    def test_check_detects_stale(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            args = make(d)
            out = d / "LIST.md"
            self.assertEqual(gen_list.main(args + ["--out", str(out)]), 0)
            self.assertEqual(gen_list.main(args + ["--check", str(out)]), 0)
            out.write_text(out.read_text().replace("| pass |", "| fail |"))
            self.assertEqual(gen_list.main(args + ["--check", str(out)]), 1)

    def test_no_runs(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            args = make(d)
            empty = d / "none"
            empty.mkdir()
            gen_list.main(args[:4] + ["--results-dir", str(empty), "--json", "--out", str(d / "o.json")])
            doc = json.loads((d / "o.json").read_text())
            self.assertIsNone(doc["source"])
            self.assertEqual({r["status"] for r in doc["apps"]}, {"not-run", "no-check"})


if __name__ == "__main__":
    unittest.main()
