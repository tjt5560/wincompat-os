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


class FixtureRoot:
    """Point gen_list.ROOT at a temp dir so path checks never look at git-ignored or box-only repo folders
    (testing/evidence, testing/results, compat/launcher/work, ...). Subclasses call setUp/tearDown via super()."""

    def setUp(self):
        self._root_tmp = tempfile.TemporaryDirectory()
        self.fixture_root = pathlib.Path(self._root_tmp.name)
        self._saved_root = gen_list.ROOT
        self._saved_default = gen_list.launch_scan.__defaults__
        gen_list.ROOT = self.fixture_root
        gen_list.launch_scan.__defaults__ = (self.fixture_root,) + tuple(self._saved_default[1:])

    def tearDown(self):
        gen_list.ROOT = self._saved_root
        gen_list.launch_scan.__defaults__ = self._saved_default
        self._root_tmp.cleanup()

    def fixture(self, rel, kind):
        q = self.fixture_root / rel
        if kind == "dir":
            q.mkdir(parents=True, exist_ok=True)
        else:
            q.parent.mkdir(parents=True, exist_ok=True)
            q.write_text("x")


def make_args(d):
    return ["--corpus", str(d / "corpus.toml"), "--map", str(d / "map.toml"), "--results-dir", str(d / "results")]


class LaunchScan(FixtureRoot, unittest.TestCase):
    @staticmethod
    def cells(md, app):
        return [c.strip() for c in md.strip().strip("|").split("|")]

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
            self.fixture("testing/evidence/20261215-182452-box-f2f3/", "dir")
            self.fixture("testing/regression/RUN_20261215-1824-box-tcg-7zip-launchscan-PASS-8e5d43ab.md", "file")
            out, rows = self.run_md(d, LS_CORPUS)
            md = out.read_text()
            self.assertIn("| App | Arch | Kind | Status | Checks | Launcher path |", md)
            self.assertIn("| pass | a-one PASS, a-two PASS | pass; image 1234abcd; first launch 61.2 s; "
                          "log `testing/evidence/20261215-182452-box-f2f3/`; record `testing/regression/RUN_20261215-1824-box-tcg-7zip-launchscan-PASS-8e5d43ab.md` |", self.row(md, "a"))
            self.assertEqual(rows["a"]["status"], "pass")
            self.assertEqual(rows["a"]["launch_scan"]["log"], {"path": "testing/evidence/20261215-182452-box-f2f3/", "kind": "dir"})
            self.assertEqual(rows["a"]["launch_scan"]["record"]["kind"], "file")
            self.assertNotIn("(not on this box)", self.row(md, "a"))
            for app in ("b", "c", "d"):
                self.assertIsNone(rows[app]["launch_scan"])
                self.assertEqual(self.cells(md, app)[-2:], ["not run", "not run"])
            self.assertEqual(gen_list.main(make_args(d) + ["--check", str(out)]), 0)
            out.write_text(md.replace("record `testing/regression/RUN_20261215-1824-box-tcg-7zip-launchscan-PASS-8e5d43ab.md` |", "record `other` |"))
            self.assertEqual(gen_list.main(make_args(d) + ["--check", str(out)]), 1)

    def test_file_log_path_and_missing(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            gone = LS_CORPUS.replace('"testing/evidence/20261215-182452-box-f2f3/ (git-ignored evidence copy)"',
                                     '"testing/results/no-such-run/x.log (git-ignored; serial in res/y/)"')
            self.fixture("testing/regression/RUN_20261215-1824-box-tcg-7zip-launchscan-PASS-8e5d43ab.md", "file")
            out, rows = self.run_md(d, gone)
            self.assertEqual(rows["a"]["launch_scan"]["log"],
                             {"path": "testing/results/no-such-run/x.log", "kind": "missing"})
            self.assertIn("log `testing/results/no-such-run/x.log` (not on this box)", out.read_text())
            corpus = LS_CORPUS.replace('"testing/evidence/20261215-182452-box-f2f3/ (git-ignored evidence copy)"',
                                       '"testing/appdb/checks.toml (git-ignored; serial in res/y/)"')
            self.fixture("testing/appdb/checks.toml", "file")
            out, rows = self.run_md(d, corpus)
            self.assertEqual(rows["a"]["launch_scan"]["log"]["kind"], "file")
            self.assertIn("log `testing/appdb/checks.toml`; record `testing/regression/RUN_20261215-1824-box-tcg-7zip-launchscan-PASS-8e5d43ab.md` |", out.read_text())
            # directory log: missing branch, then present branch (fixture root only)
            out, rows = self.run_md(d, LS_CORPUS)
            self.assertEqual(rows["a"]["launch_scan"]["log"],
                             {"path": "testing/evidence/20261215-182452-box-f2f3/", "kind": "missing"})
            self.assertIn("log `testing/evidence/20261215-182452-box-f2f3/` (not on this box)", out.read_text())
            self.fixture("testing/evidence/20261215-182452-box-f2f3/", "dir")
            out, rows = self.run_md(d, LS_CORPUS)
            self.assertEqual(rows["a"]["launch_scan"]["log"]["kind"], "dir")
            self.assertNotIn("(not on this box)", self.row(out.read_text(), "a"))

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
            self.assertEqual(self.cells(self.row(out.read_text(), "a"), "a")[-2], "not run")

    def test_plain_wine_pass_does_not_imply_launcher_pass(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            out, rows = self.run_md(d, CORPUS)
            self.assertEqual(rows["a"]["status"], "pass")
            self.assertIsNone(rows["a"]["launch_scan"])
            self.assertEqual(self.cells(self.row(out.read_text(), "a"), "a")[-2], "not run")


KVM_FIELDS = ('launch_scan_kvm_status = "passes-in-guest under KVM on the test PC (2099-01-01)"\n'
              'launch_scan_kvm_log = "compat/launcher/work/minipc-7zip/results-v3/ (git-ignored box copy)"\n'
              'launch_scan_kvm_first_launch_s = 6.1\n'
              'launch_scan_kvm_record = "testing/regression/RUN_20261215-1851-minipc-kvm-7zip-launchscan-PASS-8e5d43ab.md"\n')
KVM_STATUS_LINE = KVM_FIELDS.splitlines(True)[0]


class LaunchScanKvm(FixtureRoot, unittest.TestCase):
    run_md = LaunchScan.run_md
    row = staticmethod(LaunchScan.row)

    def cells(self, md, app):
        return [c.strip() for c in self.row(md, app).strip().strip("|").split("|")]

    def test_kvm_pass(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            self.fixture("compat/launcher/work/minipc-7zip/results-v3/", "dir")
            self.fixture("testing/regression/RUN_20261215-1851-minipc-kvm-7zip-launchscan-PASS-8e5d43ab.md", "file")
            out, rows = self.run_md(d, CORPUS.replace('id = "a"\n', 'id = "a"\n' + KVM_FIELDS, 1))
            md = out.read_text()
            self.assertIn("| Launcher path | Launcher path (KVM) |", md)
            c = self.cells(md, "a")
            self.assertEqual(c[-2], "not run")  # TCG column: no TCG data
            self.assertEqual(c[-1], "pass; first launch 6.1 s; log `compat/launcher/work/minipc-7zip/results-v3/`; "
                                    "record `testing/regression/RUN_20261215-1851-minipc-kvm-7zip-launchscan-PASS-8e5d43ab.md`")
            self.assertEqual(rows["a"]["launch_scan_kvm"]["status"], "pass")
            self.assertEqual(rows["a"]["launch_scan_kvm"]["log"]["kind"], "dir")
            self.assertIsNone(rows["a"]["launch_scan"])
            self.assertEqual(gen_list.main(make_args(d) + ["--check", str(out)]), 0)
            out.write_text(md.replace("first launch 6.1 s", "first launch 9.9 s"))
            self.assertEqual(gen_list.main(make_args(d) + ["--check", str(out)]), 1)

    def test_kvm_not_run(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            out, rows = self.run_md(d, CORPUS)
            for app in ("a", "b", "c", "d"):
                self.assertEqual(self.cells(out.read_text(), app)[-1], "not run")
                self.assertIsNone(rows[app]["launch_scan_kvm"])
            # a KVM log without a KVM status, or a status that is not a pass, never shows pass
            base = CORPUS.replace('id = "a"\n', 'id = "a"\n' + KVM_FIELDS, 1)
            out, rows = self.run_md(d, base.replace(KVM_STATUS_LINE, ""))
            self.assertEqual(self.cells(out.read_text(), "a")[-1], "not run")
            out, rows = self.run_md(d, base.replace(KVM_STATUS_LINE, 'launch_scan_kvm_status = "unclear"\n'))
            self.assertTrue(self.cells(out.read_text(), "a")[-1].startswith("unknown"))
            # KVM directory log missing in the fixture root: marked, never dropped
            out, rows = self.run_md(d, base)
            self.assertEqual(rows["a"]["launch_scan_kvm"]["log"]["kind"], "missing")
            self.assertIn("log `compat/launcher/work/minipc-7zip/results-v3/` (not on this box)", self.cells(out.read_text(), "a")[-1])

    def test_tcg_and_kvm_independent(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            tcg_only = LS_CORPUS
            both = LS_CORPUS.replace('id = "a"\n', 'id = "a"\n' + KVM_FIELDS, 1)
            kvm_fail = both.replace(KVM_STATUS_LINE, 'launch_scan_kvm_status = "fails-in-guest (rc=53)"\n')
            out, rows = self.run_md(d, tcg_only)
            c = self.cells(out.read_text(), "a")
            self.assertTrue(c[-2].startswith("pass; image 1234abcd; first launch 61.2 s"))
            self.assertEqual(c[-1], "not run")
            out, rows = self.run_md(d, both)
            c = self.cells(out.read_text(), "a")
            self.assertTrue(c[-2].startswith("pass; image 1234abcd; first launch 61.2 s"))
            self.assertTrue(c[-1].startswith("pass; first launch 6.1 s"))
            out, rows = self.run_md(d, kvm_fail)
            c = self.cells(out.read_text(), "a")
            self.assertTrue(c[-2].startswith("pass;"))  # TCG pass unaffected by a KVM fail
            self.assertTrue(c[-1].startswith("fail;"))
            self.assertEqual(rows["a"]["launch_scan"]["status"], "pass")
            self.assertEqual(rows["a"]["launch_scan_kvm"]["status"], "fail")

    def test_windows_path_guard(self):
        import contextlib, io
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            bad = KVM_FIELDS.replace('"compat/launcher/work/minipc-7zip/results-v3/ (git-ignored box copy)"',
                                     '"C:' + chr(92) * 2 + 'WCOS' + chr(92) * 2 + 'logs' + chr(92) * 2 + 'x.log"')
            bad = bad.replace('"testing/regression/RUN_20261215-1851-minipc-kvm-7zip-launchscan-PASS-8e5d43ab.md"',
                              '"logs' + chr(92) * 2 + 'RUN.md"')
            corpus = CORPUS.replace('id = "a"\n', 'id = "a"\n' + bad, 1)
            args = make(d)
            (d / "corpus.toml").write_text(corpus)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                gen_list.main(args + ["--out", str(d / "LIST.md")])
                gen_list.main(args + ["--json", "--out", str(d / "o.json")])
            md = (d / "LIST.md").read_text()
            js = (d / "o.json").read_text()
            self.assertNotIn(chr(92), md)
            self.assertNotIn(chr(92) * 2, js)
            self.assertNotIn("WCOS", md)
            self.assertEqual(self.cells(md, "a")[-1],
                             "pass; first launch 6.1 s; log `(path withheld)`; record `(path withheld)`")
            self.assertIn("warning: a: Launcher path (KVM) log looks like a Windows or drive path", err.getvalue())
            self.assertIn("warning: a: Launcher path (KVM) record looks like a Windows or drive path", err.getvalue())
            rows = {r["id"]: r for r in json.loads(js)["apps"]}
            self.assertEqual(rows["a"]["launch_scan_kvm"]["log"], {"path": "(path withheld)", "kind": "withheld"})


if __name__ == "__main__":
    unittest.main()
