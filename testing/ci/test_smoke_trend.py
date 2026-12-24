# SPDX-License-Identifier: MPL-2.0
"""Offline unit tests for testing/smoke/trend_report.py (smoke trend and flake report).

Uses temporary results directories with synthetic summary.json and pc-jobs/*/result.json files only.
"""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
TOOL = ROOT / "testing" / "smoke" / "trend_report.py"
sys.path[:0] = [str(TOOL.parent), str(pathlib.Path(__file__).resolve().parent)]
import trend_report  # noqa: E402
from test_corpus_signoff import GOOD  # noqa: E402

SIGNOFF_LOG = GOOD + "".join(
    f"WCOS-WINE: CHECK {c} PASS (1s)\n"
    for a in trend_report.corpus_signoff.entries(tomllib.loads(trend_report.DEFAULT_CORPUS.read_text())) for c in a["checks"])


def run_dir(i):
    return f"20261217-{10 + i // 60:02d}{i % 60:02d}00-box-{i:04x}"


class TrendCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.res = pathlib.Path(self.tmp.name) / "results"
        self.res.mkdir()
        self.n = 0

    def tearDown(self):
        self.tmp.cleanup()

    def add_run(self, tests, runner="box", started=None, name=None, schema=3, extra=None):
        """tests: list of (name, status) or (name, status, seconds)."""
        i = self.n
        self.n += 1
        d = self.res / (name or run_dir(i).replace("-box-", f"-{runner}-"))
        d.mkdir()
        results = []
        for t in tests:
            results.append({"name": t[0], "status": t[1], "seconds": t[2] if len(t) > 2 else 1.0,
                            "reason": "", "exit": 0})
        data = {"run_id": d.name, "results": results, "counts": {}}
        if schema is not None:
            data["schema"] = schema
            data["runner_label"] = runner
        if started is not None:
            data["started"] = started
        elif schema is not None:
            data["started"] = f"2026-12-17T{10 + i // 60:02d}:{i % 60:02d}:00-05:00"
        if extra:
            data.update(extra)
        (d / "summary.json").write_text(json.dumps(data))
        return d

    def add_pc_job(self, dirname, **fields):
        d = self.res / "pc-jobs" / dirname
        d.mkdir(parents=True)
        (d / "result.json").write_text(json.dumps(fields))
        return d

    def tool(self, *args):
        return subprocess.run([sys.executable, str(TOOL), "--results-dir", str(self.res), *args],
                              capture_output=True, text=True, cwd=ROOT)

    def report(self, *args):
        r = self.tool("--format", "json", *args)
        self.assertIn(r.returncode, (0, 1), r.stderr)
        return r, json.loads(r.stdout)

    @staticmethod
    def by_name(rep):
        return {t["name"]: t for t in rep["tests"]}


class Counting(TrendCase):
    def test_status_counts_and_rates(self):
        seq = ["pass", "pass", "fail", "skip", "xfail", "xpass", "pass", "timeout"]
        for s in seq:
            self.add_run([("a.one", s)])
        _, rep = self.report("--recent", "0")
        t = self.by_name(rep)["a.one"]
        self.assertEqual(t["runs"], 8)
        self.assertEqual((t["pass"], t["fail"], t["skip"], t["xfail"], t["xpass"], t["other"]), (3, 1, 1, 1, 1, 1))
        self.assertEqual(t["pass_rate"], 0.375)
        self.assertEqual(t["fail_rate"], 0.125)
        self.assertEqual(t["skip_rate"], 0.125)
        self.assertEqual(t["xfail_rate"], 0.125)
        self.assertEqual(t["xpass_rate"], 0.125)
        self.assertEqual(t["recent_sequence"], "PPFSXYPT")
        self.assertEqual(rep["runs_scanned"], 8)
        self.assertEqual(rep["tests_tracked"], 1)

    def test_percentiles_exact(self):
        for v in [1.0, 2.0, 3.0, 4.0, 100.0]:
            self.add_run([("p", "pass", v)])
        self.add_run([("p", "skip", "n/a")])  # non-numeric duration ignored
        _, rep = self.report()
        t = self.by_name(rep)["p"]
        # n=5: p50 index 2.0 -> 3.0; p95 index 3.8 -> 4 + 0.8 * (100 - 4) = 80.8
        self.assertEqual(t["p50_seconds"], 3.0)
        self.assertEqual(t["p95_seconds"], 80.8)
        self.assertAlmostEqual(trend_report.percentile([1, 2, 3, 4], 0.5), 2.5)
        self.assertAlmostEqual(trend_report.percentile([1, 2, 3, 4], 0.95), 3.85)
        self.assertEqual(trend_report.percentile([7.5], 0.95), 7.5)
        self.assertIsNone(trend_report.percentile([], 0.5))

    def test_chronological_order_by_started_not_dirname(self):
        self.add_run([("o", "fail")], name="zzz-later-name", started="2026-12-17T12:00:00-05:00")
        self.add_run([("o", "pass")], name="aaa-earlier-name", started="2026-12-17T11:00:00-05:00")
        self.add_run([("o", "skip")], name="20261217-130000-box-0001", schema=None)  # oldest form: dir stamp
        _, rep = self.report("--recent", "0")
        self.assertEqual(self.by_name(rep)["o"]["recent_sequence"], "PFS")
        self.assertEqual(rep["first_run"], "aaa-earlier-name")
        self.assertEqual(rep["last_run"], "20261217-130000-box-0001")

    def test_latest_symlink_not_counted_twice(self):
        d = self.add_run([("s", "pass")])
        os.symlink(d.name, self.res / "latest")
        _, rep = self.report()
        self.assertEqual(rep["runs_scanned"], 1)
        self.assertEqual(self.by_name(rep)["s"]["runs"], 1)


class Flaky(TrendCase):
    def seq(self, name, statuses):
        for s in statuses:
            self.add_run([(name, s)])

    def test_alternating_pass_fail_is_flaky(self):
        self.seq("alt", ["pass", "fail", "pass", "fail", "pass"])
        r, rep = self.report()
        t = self.by_name(rep)["alt"]
        self.assertTrue(t["flaky"])
        self.assertEqual(t["transitions"], 4)
        self.assertEqual((t["recent_pass"], t["recent_fail"]), (3, 2))
        self.assertEqual(rep["flaky_tests"], ["alt"])

    def test_single_failure_between_passes_is_flaky(self):
        self.seq("one", ["pass", "pass", "fail", "pass"])
        _, rep = self.report()
        t = self.by_name(rep)["one"]
        self.assertTrue(t["flaky"])
        self.assertEqual(t["transitions"], 2)

    def test_timeout_counts_as_fail(self):
        self.seq("to", ["pass", "timeout", "pass"])
        _, rep = self.report()
        self.assertTrue(self.by_name(rep)["to"]["flaky"])

    def test_steady_results_not_flaky(self):
        self.seq("steady.pass", ["pass"] * 5)
        self.seq("steady.fail", ["fail"] * 4)
        self.seq("steady.xfail", ["xfail"] * 4)
        self.seq("pass.skip", ["pass", "skip", "pass", "skip"])
        self.seq("pass.xfail.xpass", ["pass", "xfail", "xpass", "pass"])
        self.seq("fail.skip", ["fail", "skip", "fail"])
        self.seq("only.skip", ["skip", "skip"])
        _, rep = self.report("--recent", "0")
        for name in ("steady.pass", "steady.fail", "steady.xfail", "pass.skip", "pass.xfail.xpass",
                     "fail.skip", "only.skip"):
            self.assertFalse(self.by_name(rep)[name]["flaky"], name)
        self.assertEqual(rep["flaky_tests"], [])

    def test_recent_window(self):
        self.seq("w", ["fail", "fail", "pass", "pass", "pass"])
        _, rep = self.report("--recent", "3")
        t = self.by_name(rep)["w"]
        self.assertEqual(t["recent_sequence"], "PPP")
        self.assertFalse(t["flaky"])
        self.assertEqual(t["fail"], 2)  # totals still cover all runs
        _, rep = self.report("--recent", "4")
        self.assertTrue(self.by_name(rep)["w"]["flaky"])
        _, rep = self.report("--recent", "0")
        self.assertEqual(self.by_name(rep)["w"]["recent_sequence"], "FFPPP")
        self.assertTrue(self.by_name(rep)["w"]["flaky"])

    def test_fail_on_flaky_exit_code(self):
        self.seq("ok", ["pass", "pass"])
        self.assertEqual(self.tool("--fail-on-flaky").returncode, 0)
        self.seq("bad", ["pass", "fail"])
        r = self.tool("--fail-on-flaky")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.tool().returncode, 0)


class Filters(TrendCase):
    def test_runner_filter(self):
        self.add_run([("r", "pass")], runner="box")
        self.add_run([("r", "fail")], runner="minipc-kvm")
        self.add_run([("r", "pass")], runner="box")
        self.add_run([("r", "fail")], runner="minipc-kvm", schema=None)  # old form: runner from dir name
        _, rep = self.report("--runner", "box", "--recent", "0")
        self.assertEqual(rep["runs_scanned"], 2)
        self.assertFalse(self.by_name(rep)["r"]["flaky"])
        _, rep = self.report("--runner", "MINIPC-KVM", "--recent", "0")
        self.assertEqual(rep["runs_scanned"], 2)
        self.assertEqual(self.by_name(rep)["r"]["fail"], 2)
        self.assertEqual(rep["runner_filter"], "MINIPC-KVM")
        _, rep = self.report("--recent", "0")
        self.assertEqual(rep["runs_scanned"], 4)
        self.assertTrue(self.by_name(rep)["r"]["flaky"])


class PcJobs(TrendCase):
    def test_pc_jobs_aggregation(self):
        self.add_pc_job("aaaaaaaaaaaa", schema=1, commit="a" * 40, short_sha="aaaaaaaaaaaa", team="testing",
                        job="full suite", status="fail", recorded_et="2026-12-17 17:31:50 EST", summary=None)
        self.add_pc_job("bbbbbbbbbbbb", commit="b" * 40, status="pass", recorded_et="2026-12-17 19:38:00 EST")
        self.add_pc_job("cccccccccccc", short_sha="cccccccccccc", team="kernel")  # missing status
        (self.res / "pc-jobs" / "dddddddddddd").mkdir()  # no result.json
        _, rep = self.report()
        pc = rep["pc_jobs"]
        self.assertEqual(pc["scanned"], 3)
        self.assertEqual(pc["status_counts"], {"fail": 1, "pass": 1, "unknown": 1})
        self.assertEqual([j["dir"] for j in pc["jobs"]], ["cccccccccccc", "aaaaaaaaaaaa", "bbbbbbbbbbbb"])
        self.assertEqual(pc["jobs"][1]["commit"], "aaaaaaaaaaaa")
        self.assertEqual(pc["jobs"][2]["commit"], "bbbbbbbbbbbb")
        md = self.tool("--format", "md").stdout
        self.assertIn("## PC Jobs Summary", md)
        self.assertIn("| 2026-12-17 19:38:00 EST | bbbbbbbbbbbb |", md)
        self.assertLess(md.index("bbbbbbbbbbbb |"), md.index("| 2026-12-17 17:31:50 EST"))  # newest first
        self.assertTrue(any("no result.json" in w for w in rep["warnings"]))


class Malformed(TrendCase):
    def test_malformed_json_tolerated(self):
        self.add_run([("m", "pass")])
        bad = self.res / "20261217-150000-box-bad1"
        bad.mkdir()
        (bad / "summary.json").write_text('{"results": [{"name": "m", "stat')  # truncated
        lst = self.res / "20261217-150100-box-bad2"
        lst.mkdir()
        (lst / "summary.json").write_text("[1, 2, 3]")
        nores = self.res / "20261217-150200-box-bad3"
        nores.mkdir()
        (nores / "summary.json").write_text('{"schema": 3, "results": "nope"}')
        odd = self.res / "20261217-150300-box-odd1"
        odd.mkdir()
        (odd / "summary.json").write_text(json.dumps({"results": [{"status": "pass"}, "x",
                                                                   {"name": "m", "status": "fail", "seconds": None},
                                                                   {"name": "m"}]}))
        pc = self.res / "pc-jobs" / "eeeeeeeeeeee"
        pc.mkdir(parents=True)
        (pc / "result.json").write_text("{not json")
        r = self.tool("--format", "json")
        self.assertEqual(r.returncode, 0, r.stderr)
        rep = json.loads(r.stdout)
        self.assertEqual(rep["runs_scanned"], 2)
        self.assertEqual(len(rep["warnings"]), 6)  # truncated, list, no results, 2 nameless entries, pc job
        self.assertEqual(r.stderr.count("trend_report: warning:"), 6)
        t = self.by_name(rep)["m"]
        self.assertEqual((t["runs"], t["pass"], t["fail"], t["other"]), (3, 1, 1, 1))
        self.assertEqual(rep["pc_jobs"]["scanned"], 0)
        self.assertNotIn("Traceback", r.stderr)

    def test_empty_dir(self):
        r = self.tool("--format", "md")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Runs scanned: 0", r.stdout)
        self.assertIn("No smoke runs found.", r.stdout)
        self.assertIn("No PC job records found.", r.stdout)
        rep = json.loads(self.tool("--format", "json").stdout)
        self.assertEqual((rep["runs_scanned"], rep["tests_tracked"], rep["pc_jobs"]["scanned"]), (0, 0, 0))
        self.assertEqual(self.tool("--fail-on-flaky").returncode, 0)

    def test_missing_dir_and_bad_args_exit_2(self):
        r = subprocess.run([sys.executable, str(TOOL), "--results-dir", str(self.res / "nope")],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(self.tool("--recent", "-1").returncode, 2)
        self.assertEqual(self.tool("--format", "xml").returncode, 2)


class Output(TrendCase):
    def test_json_and_markdown_output(self):
        self.add_run([("x.a", "pass", 1.0), ("x.b", "pass", 2.0)])
        self.add_run([("x.a", "fail", 1.5), ("x.b", "skip", 0.0)])
        self.add_pc_job("ffffffffffff", short_sha="ffffffffffff", status="pass",
                        recorded_et="2026-12-17 18:00:00 EST", job="j", team="testing")
        md = self.tool("--format", "md")
        self.assertEqual(md.returncode, 0, md.stderr)
        for s in ("# Smoke trend and flake report", "## Flaky Tests", "## Per-Test Summary", "## PC Jobs Summary",
                  "| x.a |", "Runs scanned: 2", "Flaky tests: 1"):
            self.assertIn(s, md.stdout)
        js = self.tool("--format", "json")
        rep = json.loads(js.stdout)
        self.assertEqual(rep["flaky_tests"], ["x.a"])
        self.assertEqual(js.stdout, self.tool("--format", "json").stdout)  # deterministic
        both = self.tool("--format", "both")
        self.assertIn('"runs_scanned": 2', both.stdout)
        self.assertIn("# Smoke trend and flake report", both.stdout)
        jout, mout = self.res.parent / "out.json", self.res.parent / "out.md"
        r = self.tool("--format", "both", "--json-out", str(jout), "--md-out", str(mout))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "")
        self.assertEqual(json.loads(jout.read_text())["tests_tracked"], 2)
        self.assertIn("## Per-Test Summary", mout.read_text())


if __name__ == "__main__":
    unittest.main()



CORPUS_FIXTURE = """
[[app]]
id = "7zip-7zr"
arch = "x86"
kind = "console"
guest_check = "add + extract"
status = "passes-in-guest (7zr-add-extract-verify PASS)"

[[app]]
id = "plink"
arch = "x64"
kind = "console"
status = "passes-in-guest (plink-version PASS)"

[[app]]
id = "curl"
arch = "x64"
kind = "console"
status = "passes-in-guest (curl-version-and-file-download PASS)"

[[app]]
id = "putty"
arch = "x64"
kind = "gui"
status = "passes-in-guest (putty-config-window PASS)"

[[bundle]]
id = "notepadpp-x64"
arch = "x64"
kind = "gui"
status = "passes-in-guest (notepadpp-window, notepadpp-close PASS)"

[[bundle]]
id = "winscp"
arch = "x86"
kind = "gui"
guest_check = "WinSCP.com /help (winscp-console-help); window (winscp-window); close (winscp-close)"
"""
APP_CHECKS = {
    "7zip-7zr": ["7zr-add-extract-verify"],
    "plink": ["plink-version"],
    "curl": ["curl-version-and-file-download"],
    "putty": ["putty-config-window"],
    "notepadpp-x64": ["notepadpp-window", "notepadpp-close"],
    "winscp": ["winscp-console-help", "winscp-window", "winscp-close"],
}


def wine_log(apps=None, checks=None, ansi=False):
    """Real-style guest log. apps: {app: PASS|FAIL|SKIP}; checks: {check: status} overrides."""
    lines = ["WCOS-GUEST: kernel 7.3.9-wcos", "WCOS-WINE: CHECK disk-space PASS (0s) - 5484 MB free"]
    st = {a: "PASS" for a in APP_CHECKS}
    st.update(apps or {})
    per = {}
    for a, names in APP_CHECKS.items():
        if st.get(a) is None:
            continue
        for c in names:
            per[c] = st[a]
    per.update(checks or {})
    for c, v in per.items():
        line = f"WCOS-WINE: CHECK {c} {v} (1s) - detail"
        lines.append(("\x1b[32m" + line + "\x1b[0m\r") if ansi else line)
    lines += ["WCOS-WINE: summary 9 passed, 0 failed", "WCOS-WINE: done"]
    return "\n".join(lines) + "\n"


class Phase2(TrendCase):
    WINE = "boot.qemu.wine-7zip"

    def setUp(self):
        super().setUp()
        self.corpus = pathlib.Path(self.tmp.name) / "corpus.toml"
        self.corpus.write_text(CORPUS_FIXTURE)
        self.logs = True

    def write_log(self, d, text):
        (d / "boot.qemu.wine-7zip.log").write_text(text)

    def add_phase_run(self, runner, tests, accel=None, non_root=None, image=None, tags=None, only="", counts=None,
                      git="abc1234"):
        extra = {"tags": tags or ["slow"], "only": only, "git": git}
        machine = {}
        if accel is not None:
            machine["qemu_accel"] = accel
        if non_root is not None:
            machine["non_root"] = non_root
        extra["machine"] = machine
        if image:
            extra["images"] = {"kernel/boot/work/rootfs-wine.ext4": {"sha256": image * 8}}
        if counts is not None:
            extra["counts"] = counts
        d = self.add_run(tests, runner=runner, extra=extra)
        if self.logs and any(t[0] == self.WINE and t[1] != "skip" for t in tests):
            self.write_log(d, wine_log())
        return d

    def green_world(self, box=("pass", "pass", "pass"), pc=("pass", "pass", "pass")):
        for st in box:
            self.add_phase_run("box", [(self.WINE, st)], accel="tcg", non_root=True, image="aa")
        for st in pc:
            self.add_phase_run("minipc-kvm", [(self.WINE, st)], accel="kvm", non_root=True, image="aa")
        self.add_phase_run("box", [("compat.corpus", "pass"), ("compat.launcher-unit", "pass"),
                                   ("compat.compat-center", "pass")], tags=["fast"],
                           counts={"pass": 38, "fail": 0, "skip": 0})
        self.add_phase_run("minipc-kvm", [("boot.qemu.systemd-image", "pass")], accel="kvm", non_root=True)
        for runner, accel in (("box", "tcg"), ("minipc-kvm", "kvm")):
            for n in "123":
                self.signoff_run(runner, n, accel=accel)

    def signoff_run(self, runner, n, log=None, **info):
        """One corpus_signoff.py run folder: every check of the real corpus passes unless log says otherwise."""
        d = self.res / trend_report.SIGNOFF_DIRS[runner] / n
        d.mkdir(parents=True, exist_ok=True)
        info = {"image_sha256": trend_report.signoff_image(), "accel": "kvm", "commit": "abc1234", "image_unchanged": True,
                **info}
        (d / "run.json").write_text(json.dumps(info))
        (d / "serial.log").write_text(SIGNOFF_LOG if log is None else log)

    def signoff(self, rep, runner):
        return self.crit(rep, f"3 corpus sign-off runs in a row on {runner}")

    def test_signoff_runs_from_another_image_fail(self):
        self.green_world()
        for n in "123":  # three clean runs, but all on some other image
            self.signoff_run("box", n, accel="tcg", image_sha256="bb" * 32)
        r, rep = self.p2()
        box = self.signoff(rep, "box")
        self.assertEqual((r.returncode, box["status"], self.signoff(rep, "minipc-kvm")["status"]), (1, "FAIL", "PASS"))
        self.assertIn("1: image bbbbbbbb is not the sign-off image " + trend_report.signoff_image()[:8], box["detail"])
        self.assertEqual([x["wine_image"] for x in box["runs"]], ["bbbbbbbb"] * 3)

    def test_signoff_needs_three_latest_good_runs_on_the_right_machine(self):
        self.green_world()
        cases = (({"n": "3", "accel": "kvm"}, "accel=kvm, not tcg"),
                 ({"n": "4", "accel": "tcg", "image_unchanged": None}, "4: did not finish"),
                 ({"n": "5", "accel": "tcg", "log": SIGNOFF_LOG.replace("winscp-window PASS", "winscp-window FAIL")},
                  "winscp-window FAIL"))
        for kw, want in cases:
            with self.subTest(want):
                self.signoff_run("box", **kw)
                self.assertIn(want, self.signoff(self.p2()[1], "box")["detail"])

    def test_signoff_missing_runs_fail(self):
        self.green_world()
        shutil.rmtree(self.res / "corpus-signoff" / "2")
        self.assertIn("only 2 corpus sign-off run(s)", self.signoff(self.p2()[1], "box")["detail"])

    def test_wine_7zip_runs_on_different_disks_fail(self):
        self.green_world(box=("pass", "pass"))
        self.add_phase_run("box", [(self.WINE, "pass")], accel="tcg", non_root=True, image="bb")
        c = self.crit(self.p2()[1], "3 consecutive green boot.qemu.wine-7zip on box")
        self.assertEqual(c["status"], "FAIL")
        self.assertIn("the runs used different images", c["detail"])

    def p2(self, *args):
        if "--corpus" not in args:
            args = ("--corpus", str(self.corpus)) + tuple(args)
        r = self.tool("--phase2-check", "--format", "json", *args)
        return r, json.loads(r.stdout)

    @staticmethod
    def crit(rep, prefix):
        return next(c for c in rep["criteria"] if c["criterion"].startswith(prefix))

    def test_pass_case_exit_0(self):
        self.green_world()
        r, rep = self.p2()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(rep["overall"], "PASS")
        self.assertEqual(rep["failed_criteria"], [])
        self.assertEqual(len(rep["criteria"]), 12)
        box = self.crit(rep, "3 consecutive green boot.qemu.wine-7zip on box")
        self.assertEqual((box["status"], box["streak"]), ("PASS", 3))
        self.assertIn("(same image)", box["detail"])
        pc = self.crit(rep, "3 consecutive green boot.qemu.wine-7zip on minipc-kvm")
        self.assertEqual(pc["status"], "PASS")
        self.assertTrue(all(x["accel"] == "kvm" and x["non_root"] is True for x in pc["runs"]))

    def test_skipped_runs_do_not_break_streak(self):
        self.green_world()
        self.add_phase_run("box", [(self.WINE, "skip")], accel="tcg")
        r, rep = self.p2()
        self.assertEqual(r.returncode, 0)
        self.assertEqual(self.crit(rep, "3 consecutive green boot.qemu.wine-7zip on box")["status"], "PASS")

    def test_only_two_consecutive_passes_fails(self):
        self.green_world(box=("fail", "pass", "pass"))
        r, rep = self.p2()
        self.assertEqual(r.returncode, 1)
        box = self.crit(rep, "3 consecutive green boot.qemu.wine-7zip on box")
        self.assertEqual((box["status"], box["streak"]), ("FAIL", 2))

    def test_fewer_than_three_runs_fails(self):
        self.green_world(box=("pass", "pass"))
        r, rep = self.p2()
        self.assertEqual(r.returncode, 1)
        self.assertIn("only 2 non-skipped run(s) on box",
                      self.crit(rep, "3 consecutive green boot.qemu.wine-7zip on box")["detail"])

    def test_fail_breaking_streak(self):
        self.green_world(pc=("pass", "fail", "pass", "pass"))
        r, rep = self.p2()
        self.assertEqual(r.returncode, 1)
        pc = self.crit(rep, "3 consecutive green boot.qemu.wine-7zip on minipc-kvm")
        self.assertEqual((pc["status"], pc["streak"]), ("FAIL", 2))
        self.assertIn(": fail", pc["detail"])
        self.assertEqual(self.crit(rep, "latest boot.qemu.wine-7zip run passes")["status"], "PASS")

    def test_missing_minipc_runs_fails(self):
        self.green_world(pc=())
        r, rep = self.p2()
        self.assertEqual(r.returncode, 1)
        pc = self.crit(rep, "3 consecutive green boot.qemu.wine-7zip on minipc-kvm")
        self.assertEqual(pc["status"], "FAIL")
        self.assertIn("only 0 non-skipped run(s) on minipc-kvm", pc["detail"])

    def test_minipc_requires_kvm_and_nonroot_when_recorded(self):
        self.green_world(pc=())
        self.add_phase_run("minipc-kvm", [(self.WINE, "pass")], accel="kvm", non_root=True)
        self.add_phase_run("minipc-kvm", [(self.WINE, "pass")], accel="tcg", non_root=True)
        self.add_phase_run("minipc-kvm", [(self.WINE, "pass")], accel="kvm", non_root=False)
        r, rep = self.p2()
        pc = self.crit(rep, "3 consecutive green boot.qemu.wine-7zip on minipc-kvm")
        self.assertEqual(pc["status"], "FAIL")
        self.assertIn("accel=tcg, not kvm", pc["detail"])
        self.assertIn("non_root=false", pc["detail"])
        self.assertEqual(r.returncode, 1)
        # not recorded: older runs without accel / non_root are not failed for that
        self.n = 0
        for d in self.res.iterdir():
            if d.is_dir():
                import shutil
                shutil.rmtree(d)
        self.green_world(pc=())
        for _ in range(3):
            self.add_phase_run("minipc-kvm", [(self.WINE, "pass")])
        r, rep = self.p2()
        self.assertEqual(self.crit(rep, "3 consecutive green boot.qemu.wine-7zip on minipc-kvm")["status"], "PASS")
        self.assertEqual(r.returncode, 0)

    def test_latest_fast_smoke_failure_fails(self):
        self.green_world()
        self.add_phase_run("box", [("compat.corpus", "fail")], tags=["fast"], counts={"pass": 37, "fail": 1, "skip": 0})
        r, rep = self.p2()
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.crit(rep, "latest full fast smoke")["status"], "FAIL")
        self.assertEqual(self.crit(rep, "latest compat.corpus")["status"], "FAIL")

    def test_text_md_json_output(self):
        self.green_world()
        text = self.tool("--phase2-check", "--corpus", str(self.corpus))  # default format for --phase2-check is text
        self.assertEqual(text.returncode, 0, text.stderr)
        self.assertIn("Phase 2 automated check", text.stdout)
        self.assertIn("[PASS] 1. 3 consecutive green boot.qemu.wine-7zip on box streak=3", text.stdout)
        self.assertIn("overall: PASS", text.stdout)
        md = self.tool("--phase2-check", "--format", "md", "--corpus", str(self.corpus))
        self.assertEqual(md.returncode, 0)
        self.assertIn("# Phase 2 automated check", md.stdout)
        self.assertIn("| # | Criterion | Status | Streak | Runs (oldest first) | Detail |", md.stdout)
        self.assertIn("| 2 | 3 consecutive green boot.qemu.wine-7zip on minipc-kvm", md.stdout)
        self.assertIn("- Overall: **PASS**", md.stdout)
        r, rep = self.p2()
        self.assertEqual(set(rep) >= {"criteria", "overall", "failed_criteria", "runs_scanned", "not_checked"}, True)
        for c in rep["criteria"]:
            self.assertTrue({"criterion", "status", "streak", "runs", "detail"} <= set(c), c)
        self.assertIn("older test root disk", rep["not_checked"][0])
        self.assertIn("[PASS] 12. 3 corpus sign-off runs in a row on minipc-kvm", text.stdout)
        self.assertIn(f"image={trend_report.signoff_image()[:8]}", text.stdout)
        self.assertIn("- Corpus: ", md.stdout)
        self.assertIn("[PASS] 9. >= 5 corpus apps", text.stdout)
        self.assertIn("[PASS] 10. at least one 32-bit GUI app", text.stdout)
        self.assertEqual(self.tool("--format", "text").returncode, 2)
        self.assertEqual(self.tool("--phase2-check", "--format", "both").returncode, 2)
        out = self.res.parent / "p2.md"
        w = self.tool("--phase2-check", "--format", "md", "--md-out", str(out))
        self.assertEqual((w.returncode, w.stdout), (0, ""))
        self.assertIn("# Phase 2 automated check", out.read_text())


    def test_make_smoke_trend_and_phase2_check(self):
        if shutil.which("make") is None:
            self.skipTest("make binary not installed on this runner")
        self.green_world()
        dry_trend = subprocess.run(
            ["make", "-n", "smoke-trend", "TREND_ARGS=--format json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(dry_trend.returncode, 0, dry_trend.stderr)
        self.assertIn("testing/smoke/trend_report.py", dry_trend.stdout)
        self.assertIn("--format json", dry_trend.stdout)

        dry_p2 = subprocess.run(
            ["make", "-n", "phase2-check", "PHASE2_ARGS=--format json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(dry_p2.returncode, 0, dry_p2.stderr)
        self.assertIn("--phase2-check", dry_p2.stdout)
        self.assertIn("--format json", dry_p2.stdout)

        run_trend = subprocess.run(
            ["make", "-s", "smoke-trend", f"TREND_ARGS=--results-dir {self.res} --format json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(run_trend.returncode, 0, run_trend.stderr)
        trend_data = json.loads(run_trend.stdout)
        self.assertGreaterEqual(trend_data["runs_scanned"], 7)

        run_p2 = subprocess.run(
            ["make", "-s", "phase2-check", f"PHASE2_ARGS=--results-dir {self.res} --format json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(run_p2.returncode, 0, run_p2.stderr)
        p2_data = json.loads(run_p2.stdout)
        self.assertEqual(p2_data["overall"], "PASS")
        self.assertEqual(p2_data["failed_criteria"], [])

    # ---------------------------------------------------------- per-app (Phase 2 exits 2 and 3)

    def wine_dirs(self, runner):
        out = []
        for d in sorted(self.res.iterdir()):
            if d.is_dir() and f"-{runner}-" in d.name:
                data = json.loads((d / "summary.json").read_text())
                if any(t["name"] == self.WINE for t in data["results"]):
                    out.append(d)
        return out

    def set_apps(self, runner, index, apps=None, checks=None, ansi=False):
        self.write_log(self.wine_dirs(runner)[index], wine_log(apps, checks, ansi))

    def exit2(self, rep):
        return next(c for c in rep["criteria"] if c["criterion"].startswith(">= 5 corpus apps"))

    def exit3(self, rep):
        return next(c for c in rep["criteria"] if c["criterion"].startswith("at least one 32-bit GUI app"))

    def test_parse_real_style_log_lines(self):
        text = ("\x1b[2JWCOS-GUEST: kernel\r\n"
                "WCOS-WINE: CHECK disk-space PASS (0s) - 5484 MB free\r\n"
                "  | WCOS-WINE: CHECK not-a-line-start?\n"
                "\x1b[32mWCOS-WINE: CHECK winscp-close FAIL (96s) - exit-path=none\x1b[0m\r\n"
                "WCOS-WINE: CHECK psftp-version SKIP - no psftp.exe in this rootfs\n"
                "WCOS-WINE: CHECK plink-version PASS (0s) - plink: Release 0.85\n"
                "WCOS-WINE: CHECK plink-version FAIL (0s)\n"
                "WCOS-WINE: summary 1 passed, 2 failed\n")
        self.assertEqual(trend_report.parse_wine_checks(text), {
            "disk-space": "PASS", "winscp-close": "FAIL", "psftp-version": "SKIP", "plink-version": "FAIL"})
        real = ROOT / "testing" / "results" / "20261217-204210-minipc-kvm-7025" / "boot.qemu.wine-7zip.log"
        if real.is_file():
            checks = trend_report.parse_wine_checks(real.read_text(errors="replace"))
            self.assertEqual(checks.get("winscp-window"), "PASS")
            self.assertEqual(checks.get("7zr-add-extract-verify"), "PASS")

    def test_corpus_mapping_arch_kind(self):
        apps, err = trend_report.load_corpus_apps(self.corpus, [])
        self.assertIsNone(err)
        by = {a["id"]: a for a in apps}
        self.assertEqual(by["winscp"]["checks"], ["winscp-console-help", "winscp-window", "winscp-close"])
        self.assertEqual((by["7zip-7zr"]["arch"], by["7zip-7zr"]["kind"]), ("x86", "console"))
        self.assertEqual(by["notepadpp-x64"]["checks"], ["notepadpp-window", "notepadpp-close"])
        apps, err = trend_report.load_corpus_apps(pathlib.Path(self.tmp.name) / "missing.toml", [])
        self.assertIsNone(apps)
        self.assertIn("corpus not found", err)

    def test_per_app_from_summary_json(self):
        self.green_world()
        for runner in ("box", "minipc-kvm"):
            for d in self.wine_dirs(runner):
                (d / "boot.qemu.wine-7zip.log").unlink()
                data = json.loads((d / "summary.json").read_text())
                for t in data["results"]:
                    if t["name"] == self.WINE:
                        t["per_app"] = {"source": "boot.qemu.wine-7zip.log",
                                        "checks": {c: "PASS" for cs in APP_CHECKS.values() for c in cs}}
                (d / "summary.json").write_text(json.dumps(data))
        r, rep = self.p2()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.exit2(rep)["status"], "PASS")
        self.assertTrue(all(x["per_app_source"] == "summary.json per_app" for x in self.exit2(rep)["runs"]))
        # recorded per_app wins over the log
        d = self.wine_dirs("box")[-1]
        self.write_log(d, wine_log({"winscp": "FAIL"}))
        r, rep = self.p2()
        self.assertEqual(self.exit2(rep)["status"], "PASS")

    def test_exit2_pass_lists_apps(self):
        self.green_world()
        r, rep = self.p2()
        c = self.exit2(rep)
        self.assertEqual(c["status"], "PASS")
        self.assertEqual(c["apps"], sorted(APP_CHECKS))
        self.assertEqual(len(c["apps"]), 6)
        self.assertIn("6 app(s) with 3/3 PASS on both runners", c["detail"])
        self.assertEqual(r.returncode, 0)

    def test_exit2_fewer_than_five_apps(self):
        self.green_world()
        for runner in ("box", "minipc-kvm"):
            self.set_apps(runner, -1, {"curl": "FAIL", "putty": "SKIP"})
        r, rep = self.p2()
        c = self.exit2(rep)
        self.assertEqual(c["status"], "FAIL")
        self.assertEqual(len(c["apps"]), 4)
        self.assertIn("only 4 app(s) qualify on both runners", c["detail"])
        self.assertEqual(r.returncode, 1)

    def test_exit2_broken_streak_on_one_runner(self):
        self.green_world()
        # minipc-kvm middle run of the latest 3: two apps fail -> only 4 apps keep 3/3 there
        self.set_apps("minipc-kvm", -2, checks={"notepadpp-close": "FAIL", "plink-version": "FAIL"})
        r, rep = self.p2()
        c = self.exit2(rep)
        self.assertEqual(c["status"], "FAIL")
        self.assertEqual(len(c["apps_by_runner"]["box"]), 6)
        self.assertEqual(c["apps_by_runner"]["minipc-kvm"], ["7zip-7zr", "curl", "putty", "winscp"])
        self.assertEqual(len(c["apps"]), 4)
        self.assertEqual(r.returncode, 1)

    def test_exit2_missing_log(self):
        self.green_world()
        (self.wine_dirs("box")[-1] / "boot.qemu.wine-7zip.log").unlink()
        r, rep = self.p2()
        self.assertEqual(self.exit2(rep)["status"], "FAIL")
        self.assertIn("no per-app CHECK lines", self.exit2(rep)["detail"])
        self.assertEqual(r.returncode, 1)

    def test_exit2_different_images_fail(self):
        self.green_world()
        d = self.wine_dirs("box")[-1]
        data = json.loads((d / "summary.json").read_text())
        data["images"]["kernel/boot/work/rootfs-wine.ext4"]["sha256"] = "bb" * 8
        (d / "summary.json").write_text(json.dumps(data))
        r, rep = self.p2()
        self.assertEqual(self.exit2(rep)["status"], "FAIL")
        self.assertIn("different rootfs-wine images", self.exit2(rep)["detail"])

    def test_exit3_pass(self):
        self.green_world()
        r, rep = self.p2()
        c = self.exit3(rep)
        self.assertEqual(c["status"], "PASS")
        self.assertEqual(c["gui_32"], {"box": ["winscp"], "minipc-kvm": ["winscp"]})
        self.assertEqual(c["console_32"], {"box": ["7zip-7zr"], "minipc-kvm": ["7zip-7zr"]})
        self.assertEqual(r.returncode, 0)

    def test_exit3_missing_32bit_gui(self):
        self.green_world()
        self.set_apps("box", -1, checks={"winscp-close": "FAIL"})
        r, rep = self.p2()
        c = self.exit3(rep)
        self.assertEqual(c["status"], "FAIL")
        self.assertEqual(c["gui_32"]["box"], [])
        self.assertIn("box", c["detail"])
        self.assertIn("no passing 32-bit GUI app", c["detail"])
        self.assertEqual(r.returncode, 1)

    def test_exit3_missing_32bit_console(self):
        self.green_world()
        self.set_apps("minipc-kvm", -1, {"7zip-7zr": "SKIP"}, ansi=True)
        r, rep = self.p2()
        c = self.exit3(rep)
        self.assertEqual(c["status"], "FAIL")
        self.assertEqual(c["console_32"]["minipc-kvm"], [])
        self.assertIn("no passing 32-bit console/CLI app", c["detail"])
        self.assertEqual(r.returncode, 1)

    def test_missing_corpus_fails_exits_2_and_3(self):
        self.green_world()
        r, rep = self.p2("--corpus", str(pathlib.Path(self.tmp.name) / "nope.toml"))
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.exit2(rep)["status"], "FAIL")
        self.assertEqual(self.exit3(rep)["status"], "FAIL")
        self.assertIn("corpus not found", self.exit2(rep)["detail"])
        self.assertEqual(len(rep["criteria"]), 12)


class FlakeWindowTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.results = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def tool(self, *args):
        return subprocess.run(
            [sys.executable, str(TOOL), "--results-dir", str(self.results), *args],
            text=True,
            capture_output=True,
        )

    def add_run(self, idx, outcomes):
        stamp = f"20261218-12{idx:02d}00"
        d = self.results / f"{stamp}-box-{idx:04x}"
        d.mkdir(parents=True, exist_ok=True)
        (d / "summary.json").write_text(
            json.dumps({
                "schema_version": 3,
                "started": f"2026-12-18T12:{idx:02d}:00-05:00",
                "runner_label": "box",
                "results": [{"name": k, "status": v, "seconds": 1.0} for k, v in outcomes.items()],
            }),
            encoding="utf-8",
        )

    def by_name(self, rep):
        return {t["name"]: t for t in rep["tests"]}

    def test_resolved_vs_active_and_steady_classification(self):
        # resolved_t: F then 5 P -> resolved at window=5
        # active_t:   P F P P -> active at window=5 (only 2 trailing P)
        # regressed:  P F F F -> active (previously passed, now failing — never resolved)
        # steady_p:   P P P P -> none
        # steady_f:   F F F F -> none
        seq = {
            "resolved_t": ["fail", "pass", "pass", "pass", "pass", "pass"],
            "active_t": ["pass", "fail", "pass", "pass"],
            "regressed": ["pass", "fail", "fail", "fail"],
            "steady_p": ["pass", "pass", "pass", "pass"],
            "steady_f": ["fail", "fail", "fail", "fail"],
        }
        for i in range(6):
            row = {k: v[i] for k, v in seq.items() if i < len(v)}
            self.add_run(i, row)

        r = self.tool("--window", "5", "--format", "json")
        self.assertEqual(r.returncode, 0, r.stderr)
        rep = json.loads(r.stdout)
        self.assertEqual(rep["flake_window"], 5)
        self.assertEqual(rep["resolved_flaky_tests"], ["resolved_t"])
        self.assertEqual(rep["active_flaky_tests"], ["active_t", "regressed"])

        t = self.by_name(rep)
        self.assertEqual(t["resolved_t"]["flake_status"], "resolved")
        self.assertEqual(t["resolved_t"]["window_sequence"], "PPPPP")
        self.assertEqual(t["resolved_t"]["trailing_passes"], 5)
        self.assertEqual(t["active_t"]["flake_status"], "active")
        self.assertEqual(t["active_t"]["window_sequence"], "PFPP")
        self.assertEqual(t["active_t"]["trailing_passes"], 2)
        self.assertEqual(t["regressed"]["flake_status"], "active")
        self.assertEqual(t["regressed"]["trailing_passes"], 0)
        self.assertEqual(t["steady_p"]["flake_status"], "none")
        self.assertEqual(t["steady_f"]["flake_status"], "none")

    def test_window_size_and_zero_all_runs(self):
        for i, st in enumerate(["fail", "pass", "pass", "pass"]):
            self.add_run(i, {"t": st})
        r3 = json.loads(self.tool("--window", "3", "--format", "json").stdout)
        self.assertEqual(r3["resolved_flaky_tests"], ["t"])
        self.assertEqual(r3["active_flaky_tests"], [])

        r4 = json.loads(self.tool("--window", "4", "--format", "json").stdout)
        self.assertEqual(r4["resolved_flaky_tests"], [])
        self.assertEqual(r4["active_flaky_tests"], ["t"])

        r0 = json.loads(self.tool("--window", "0", "--format", "json").stdout)
        self.assertEqual(r0["resolved_flaky_tests"], [])
        self.assertEqual(r0["active_flaky_tests"], ["t"])

    def test_skips_ignored_and_timeouts_count_as_fail(self):
        # F, S, S, S, P, P, P -> non-skipped window of 3 is PPP (resolved)
        for i, st in enumerate(["fail", "skip", "skip", "skip", "pass", "pass", "pass"]):
            self.add_run(i, {"skip_resolved": st})
        # T, P, P -> non-skipped window of 3 is TPP (active)
        for i, st in enumerate(["timeout", "pass", "pass"]):
            self.add_run(10 + i, {"timeout_active": st})
        rep = json.loads(self.tool("--window", "3", "--format", "json").stdout)
        t = self.by_name(rep)
        self.assertEqual(t["skip_resolved"]["flake_status"], "resolved")
        self.assertEqual(t["skip_resolved"]["window_sequence"], "PPP")
        self.assertEqual(t["timeout_active"]["flake_status"], "active")
        self.assertEqual(t["timeout_active"]["window_sequence"], "TPP")

    def test_fail_on_active_flaky_ignores_resolved_historical(self):
        for i, st in enumerate(["fail", "pass", "pass", "pass"]):
            self.add_run(i, {"fixed": st})
        # --fail-on-flaky still sees FPPP in recent window -> exit 1
        self.assertEqual(self.tool("--window", "3", "--fail-on-flaky").returncode, 1)
        # --fail-on-active-flaky sees 3 trailing passes -> resolved -> exit 0
        self.assertEqual(self.tool("--window", "3", "--fail-on-active-flaky").returncode, 0)
        # With window=4, the failure is inside the window -> active -> exit 1
        self.assertEqual(self.tool("--window", "4", "--fail-on-active-flaky").returncode, 1)

    def test_markdown_includes_active_vs_resolved_section(self):
        for i, st in enumerate(["fail", "pass", "pass", "pass"]):
            self.add_run(i, {"fixed": st})
        r = self.tool("--window", "3", "--format", "md")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("### Active vs Resolved Historical Flakes", r.stdout)
        self.assertIn("0 active, 1 resolved historical", r.stdout)
        self.assertIn("| fixed | resolved | `PPP` | 3 |", r.stdout)


class SinceFilterTest(TrendCase):
    def add_dated_run(self, dirname, started, statuses, runner="box"):
        d = self.res / dirname
        d.mkdir(parents=True, exist_ok=True)
        summary = {
            "started": started,
            "runner_label": runner,
            "results": [{"name": k, "status": v, "seconds": 1.0} for k, v in statuses.items()],
        }
        (d / "summary.json").write_text(json.dumps(summary), encoding="utf-8")

    def test_since_excludes_earlier_runs_and_clears_pre_fix_flakes(self):
        self.add_dated_run("20261216-100000-box-a001", "2026-12-16T10:00:00-05:00", {"a": "fail", "old_only": "pass"})
        self.add_dated_run("20261217-235959-box-a002", "2026-12-17T23:59:59-05:00", {"a": "fail"})
        self.add_dated_run("20261218-000000-box-a003", "2026-12-18T00:00:00-05:00", {"a": "pass"})
        self.add_dated_run("20261219-090000-box-a004", "2026-12-19T09:00:00-05:00", {"a": "pass"})

        # Without --since: a is active flaky (FFPP)
        full = json.loads(self.tool("--window", "5", "--format", "json").stdout)
        self.assertEqual(full["runs_scanned"], 4)
        self.assertIsNone(full["since_filter"])
        self.assertEqual(full["active_flaky_tests"], ["a"])

        # With --since 2026-12-18: inclusive of midnight 2026-12-18, excludes Dec 16 & Dec 17
        cut = json.loads(self.tool("--since", "2026-12-18", "--window", "5", "--format", "json").stdout)
        self.assertEqual(cut["runs_scanned"], 2)
        self.assertEqual(cut["since_filter"], "2026-12-18")
        self.assertEqual(cut["first_run"], "20261218-000000-box-a003")
        self.assertEqual(cut["active_flaky_tests"], [])
        self.assertEqual(cut["flaky_tests"], [])
        self.assertNotIn("old_only", self.by_name(cut))
        self.assertEqual(self.tool("--since", "2026-12-18", "--fail-on-active-flaky").returncode, 0)

    def test_since_supports_iso_timestamp_cutoff(self):
        self.add_dated_run("20261218-080000-box-b001", "2026-12-18T08:00:00-05:00", {"a": "fail"})
        self.add_dated_run("20261218-120000-box-b002", "2026-12-18T12:00:00-05:00", {"a": "pass"})
        rep = json.loads(self.tool("--since", "2026-12-18T12:00:00", "--format", "json").stdout)
        self.assertEqual(rep["runs_scanned"], 1)
        self.assertEqual(rep["since_filter"], "2026-12-18T12:00:00")
        self.assertEqual(rep["first_run"], "20261218-120000-box-b002")

    def test_since_markdown_mentions_cutoff(self):
        self.add_dated_run("20261218-090000-box-c001", "2026-12-18T09:00:00-05:00", {"a": "pass"})
        r = self.tool("--since", "2026-12-18", "--format", "md")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("since `2026-12-18`", r.stdout)

    def test_since_rejects_invalid_date(self):
        r = self.tool("--since", "2026-02-30")
        self.assertEqual(r.returncode, 2)
        r2 = self.tool("--since", "not-a-date")
        self.assertEqual(r2.returncode, 2)

    def test_since_rejected_with_phase2_check(self):
        r = self.tool("--phase2-check", "--since", "2026-12-18")
        self.assertEqual(r.returncode, 2)
