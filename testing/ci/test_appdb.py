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


LS_FIELDS = ('launch_scan_status = "passes-in-guest (2099-01-01 box TCG, boot.qemu.launch-scan.7zip PASS)"\n'
             'launch_scan_image_sha256 = "1234abcd"\n'
             'launch_scan_log = "testing/evidence/20261215-182452-box-f2f3/ (git-ignored evidence copy)"\n'
             'launch_scan_record = "testing/regression/RUN_20261215-1824-box-tcg-7zip-launchscan-PASS-8e5d43ab.md"\n'
             'launch_scan_first_launch_s = 61.2\n')
LS_CORPUS = CORPUS.replace('id = "a"\n', 'id = "a"\n' + LS_FIELDS, 1)
STATUS_LINE = LS_FIELDS.splitlines(True)[0]


def make_args(d):
    return ["--corpus", str(d / "corpus.toml"), "--map", str(d / "map.toml"), "--results-dir", str(d / "results")]


class LaunchScan(unittest.TestCase):
    def run_md(self, d, corpus):
        args = make_args(d) if (d / "results").is_dir() else make(d)
        (d / "corpus.toml").write_text(corpus)
        out = d / "LIST.md"
        self.assertEqual(gen_list.main(args + ["--out", str(out)]), 0)
        gen_list.main(args + ["--json", "--out", str(d / "o.json")])
        return out, {r["id"]: r for r in json.loads((d / "o.json").read_text())["apps"]}

    @staticmethod
    def row(md, app):
        return [l for l in md.splitlines() if l.startswith(f"| {app} |")][0]

    def test_column_separate_dir_log_and_record(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            out, rows = self.run_md(d, LS_CORPUS)
            md = out.read_text()
            self.assertIn("| App | Arch | Kind | Status | Checks | Launcher path |", md)
            self.assertIn("| pass | a-one PASS, a-two PASS | pass; image 1234abcd; first launch 61.2 s; "
                          "log `testing/evidence/20261215-182452-box-f2f3/`; record `testing/regression/RUN_20261215-1824-box-tcg-7zip-launchscan-PASS-8e5d43ab.md` |", self.row(md, "a"))
            self.assertEqual(rows["a"]["status"], "pass")
            self.assertEqual(rows["a"]["launch_scan"]["log"], {"path": "testing/evidence/20261215-182452-box-f2f3/", "kind": "dir"})
            self.assertEqual(rows["a"]["launch_scan"]["record"]["kind"], "file")
            for app in ("b", "c", "d"):
                self.assertIsNone(rows[app]["launch_scan"])
                self.assertTrue(self.row(md, app).endswith("| not run |"))
            self.assertEqual(gen_list.main(make_args(d) + ["--check", str(out)]), 0)
            out.write_text(md.replace("record `testing/regression/RUN_20261215-1824-box-tcg-7zip-launchscan-PASS-8e5d43ab.md` |", "record `other` |"))
            self.assertEqual(gen_list.main(make_args(d) + ["--check", str(out)]), 1)

    def test_file_log_path_and_missing(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            gone = LS_CORPUS.replace('"testing/evidence/20261215-182452-box-f2f3/ (git-ignored evidence copy)"',
                                     '"testing/results/no-such-run/x.log (git-ignored; serial in res/y/)"')
            out, rows = self.run_md(d, gone)
            self.assertEqual(rows["a"]["launch_scan"]["log"],
                             {"path": "testing/results/no-such-run/x.log", "kind": "missing"})
            self.assertIn("log `testing/results/no-such-run/x.log` (not on this box)", out.read_text())
            corpus = LS_CORPUS.replace('"testing/evidence/20261215-182452-box-f2f3/ (git-ignored evidence copy)"',
                                       '"testing/appdb/checks.toml (git-ignored; serial in res/y/)"')
            out, rows = self.run_md(d, corpus)
            self.assertEqual(rows["a"]["launch_scan"]["log"]["kind"], "file")
            self.assertIn("log `testing/appdb/checks.toml`; record `testing/regression/RUN_20261215-1824-box-tcg-7zip-launchscan-PASS-8e5d43ab.md` |", out.read_text())

    def test_never_pass_without_pass_status(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            for raw, want in (("fails-in-guest (rc=53)", "fail"), ("skipped", "skip"),
                              ("something else", "unknown"), ("", "not run")):
                out, rows = self.run_md(d, LS_CORPUS.replace(STATUS_LINE, f'launch_scan_status = "{raw}"\n'))
                self.assertEqual(rows["a"]["launch_scan"]["status"], want, raw)
                self.assertEqual(rows["a"]["status"], "pass")  # plain-Wine column untouched
            out, rows = self.run_md(d, LS_CORPUS.replace(STATUS_LINE, ""))  # only a log, no status
            self.assertEqual(rows["a"]["launch_scan"]["status"], "not run")
            self.assertTrue(self.row(out.read_text(), "a").endswith("| not run |"))

    def test_plain_wine_pass_does_not_imply_launcher_pass(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            out, rows = self.run_md(d, CORPUS)
            self.assertEqual(rows["a"]["status"], "pass")
            self.assertIsNone(rows["a"]["launch_scan"])
            self.assertTrue(self.row(out.read_text(), "a").endswith("| not run |"))


if __name__ == "__main__":
    unittest.main()
