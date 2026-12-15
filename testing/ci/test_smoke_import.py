#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for smoke.py import mode (logs produced on another machine, e.g. tjt5560's mini PC).

Synthetic logs mimic the console output of kernel/minipc/run-wcos.ps1 plus the WCOS-RUN trailer.
A throw-away suite mirrors the expect_stdout of boot.qemu.wcos-kernel and boot.qemu.wine-7zip, and
results go to a temp dir, so the real suite and testing/results/ are not touched and no QEMU runs.

Run:  python3 -m unittest discover -s testing/ci -p 'test_*.py' -v
"""
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

HERE = pathlib.Path(__file__).resolve().parent
SMOKE = HERE.parent / "smoke" / "smoke.py"
sys.path.insert(0, str(SMOKE.parent))
import smoke  # noqa: E402

SUITE = """
[[test]]
name = "boot.qemu.wcos-kernel"
cmd = "false  # must never run in import mode"
requires = ["definitely-not-installed-tool"]
expect_stdout = ["boot-test: 5 passed, 0 failed", "via binfmt_misc", "/dev/ntsync present"]
tags = ["slow", "kernel", "boot"]

[[test]]
name = "boot.qemu.wine-7zip"
cmd = "false  # must never run in import mode"
expect_stdout = ["wine-boot-test: 6 passed, 0 failed", "7zr checksum verify PASS", "WCOS-WINE: summary 15 passed, 0 failed"]
tags = ["slow", "compat", "boot", "app-corpus"]

[[test]]
name = "skippy"
cmd = "false"
skip_exit_code = 77
tags = ["slow"]
"""

BOOT_BODY = [
    "booting test=boot accel=whpx cpu=host smp=4 mem=512M timeout=300s",
    "boot finished in 12s, log: C:\\WCOS-VM\\logs\\boot.log",
    "  ok   WCOS-INIT: started on kernel",
    "  | WCOS-INIT: /dev/ntsync present",
    "  | WCOS-INIT: hello_min.exe exit=42 (via binfmt_misc)",
    "  ok   WCOS-BOOT-OK",
    "boot-test: 5 passed, 0 failed",
    "accelerator in effect: whpx (cpu host, smp 4, mem 512M)",
]
WINE_BODY = [
    "qemu exit=0 after 41s; log: C:\\WCOS-VM\\logs\\wine.log; results: C:\\WCOS-VM\\logs\\wine-results",
    "WCOS-GUEST: kernel 7.3.9-wcos, 4 cpus, 2909 MB",
    "WCOS-WINE: wine-10.0",
    "WCOS-WINE: 7zr checksum verify PASS",
    "wine-boot-test: 6 passed, 0 failed (41s)",
    "WCOS-WINE: summary 15 passed, 0 failed",
    "accelerator in effect: whpx (cpu host, smp 4, mem 3G)",
]


def make_log(body, trailer="WCOS-RUN: test=boot accel=whpx exit=0 secs=12.5", crlf=False, trailing_blank=True):
    lines = list(body) + ([trailer] if trailer is not None else []) + ([""] if trailing_blank else [])
    sep = "\r\n" if crlf else "\n"
    return sep.join(lines).encode()


class ParseTrailer(unittest.TestCase):
    def test_basic_and_extra_keys(self):
        f, err = smoke.parse_wcos_run("x\nWCOS-RUN: test=wine accel=WHPX exit=0 secs=41 host=test-pc\n\n")
        self.assertIsNone(err)
        self.assertEqual((f["test"], f["accel"], f["exit"], f["secs"], f["host"]),
                         ("wine", "whpx", 0, 41.0, "test-pc"))

    def test_crlf(self):
        f, err = smoke.parse_wcos_run("a\r\nb\r\nWCOS-RUN: test=boot accel=tcg exit=1 secs=3\r\n")
        self.assertIsNone(err)
        self.assertEqual((f["accel"], f["exit"]), ("tcg", 1))

    def test_missing(self):
        self.assertEqual(smoke.parse_wcos_run("boot-test: 5 passed, 0 failed\n"), (None, "no WCOS-RUN line"))
        # a trailer that is not the last non-empty line does not count
        self.assertEqual(smoke.parse_wcos_run("WCOS-RUN: test=boot accel=tcg exit=0 secs=1\nlater\n")[1],
                         "no WCOS-RUN line")

    def test_malformed(self):
        self.assertIn("missing exit", smoke.parse_wcos_run("WCOS-RUN: test=boot accel=tcg secs=1")[1])
        self.assertIn("not an integer", smoke.parse_wcos_run("WCOS-RUN: test=boot accel=tcg exit=x secs=1")[1])

    def test_label_accel(self):
        self.assertEqual(smoke.label_accel("minipc-whpx"), "whpx")
        self.assertEqual(smoke.label_accel("minipc-tcg"), "tcg")
        self.assertIsNone(smoke.label_accel("box"))


class ImportMode(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.suite = self.dir / "suite.toml"
        self.suite.write_text(SUITE)
        self.results = self.dir / "results"

    def tearDown(self):
        self.tmp.cleanup()

    def log(self, name, data):
        p = self.dir / name
        p.write_bytes(data)
        return p

    def run_import(self, *args):
        env = {k: v for k, v in os.environ.items() if k not in ("WCOS_RUNNER", "WCOS_QEMU_ACCEL")}
        return subprocess.run([sys.executable, str(SMOKE), "--suite", str(self.suite), "--results-dir",
                               str(self.results), *args], capture_output=True, text=True, env=env, timeout=60)

    def runs(self):
        return sorted(d for d in self.results.iterdir() if d.is_dir() and not d.is_symlink()) if self.results.exists() else []

    def summary(self):
        runs = self.runs()
        self.assertEqual(len(runs), 1, runs)
        return runs[0], json.loads((runs[0] / "summary.json").read_text())

    def test_pass_boot(self):
        lg = self.log("boot.log", make_log(BOOT_BODY))
        p = self.run_import("--import-log", str(lg), "--entry", "boot.qemu.wcos-kernel", "--exit-code", "0",
                            "--runner", "minipc-whpx", "--machine-host", "test-pc")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("PASS  boot.qemu.wcos-kernel", p.stdout)   # requires ignored, cmd not run
        self.assertIn("smoke: 1 passed, 0 failed, 0 skipped", p.stdout)
        run, s = self.summary()
        self.assertRegex(run.name, r"^\d{8}-\d{6}-minipc-whpx-[0-9a-f]{4}$")
        self.assertEqual((s["schema"], s["mode"], s["runner_label"]), (3, "import", "minipc-whpx"))
        r = s["results"][0]
        self.assertEqual((r["status"], r["seconds"], r["exit"]), ("pass", 12.5, 0))
        self.assertEqual(r["source_log"], str(lg))
        self.assertEqual(r["source_log_sha256"], hashlib.sha256(lg.read_bytes()).hexdigest())
        self.assertEqual((run / r["copied_log"]).read_bytes(), lg.read_bytes())
        m = s["machine"]
        self.assertEqual((m["source"], m["hostname"], m["qemu_accel"], m["qemu_accel_source"]),
                         ("import", "test-pc", "whpx", "log"))
        self.assertEqual(s["warnings"], [])
        props = {e.get("name"): e.get("value") for e in ET.parse(run / "junit.xml").getroot().find("properties")}
        self.assertEqual((props["mode"], props["machine.qemu_accel"], props["machine.hostname"]),
                         ("import", "whpx", "test-pc"))

    def test_machine_host_defaults_to_runner_label(self):
        lg = self.log("boot.log", make_log(BOOT_BODY))
        p = self.run_import("--import-log", str(lg), "--entry", "boot.qemu.wcos-kernel", "--exit-code", "0",
                            "--runner", "minipc-whpx")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.summary()[1]["machine"]["hostname"], "minipc-whpx")

    def test_pass_wine_two_pairs_one_run(self):
        b = self.log("boot.log", make_log(BOOT_BODY))
        w = self.log("wine.log", make_log(WINE_BODY, "WCOS-RUN: test=wine accel=whpx exit=0 secs=41"))
        p = self.run_import("--import-log", str(b), "--entry", "boot.qemu.wcos-kernel", "--exit-code", "0",
                            "--import-log", str(w), "--entry", "boot.qemu.wine-7zip", "--exit-code", "0",
                            "--runner", "minipc-whpx")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("smoke: 2 passed, 0 failed, 0 skipped", p.stdout)
        _, s = self.summary()
        self.assertEqual([r["seconds"] for r in s["results"]], [12.5, 41.0])
        self.assertEqual(len(s["imports"]), 2)

    def test_expect_mismatch_fails(self):
        body = [l for l in BOOT_BODY if "ntsync" not in l]
        lg = self.log("boot.log", make_log(body))
        p = self.run_import("--import-log", str(lg), "--entry", "boot.qemu.wcos-kernel", "--exit-code", "0",
                            "--runner", "minipc-whpx")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        r = self.summary()[1]["results"][0]
        self.assertEqual(r["status"], "fail")
        self.assertIn("missing output '/dev/ntsync present'", r["reason"])

    def test_exit_code_vs_expect_exit_fails(self):
        lg = self.log("boot.log", make_log(BOOT_BODY, "WCOS-RUN: test=boot accel=whpx exit=1 secs=12"))
        p = self.run_import("--import-log", str(lg), "--entry", "boot.qemu.wcos-kernel", "--exit-code", "1",
                            "--runner", "minipc-whpx")
        self.assertEqual(p.returncode, 1)
        r = self.summary()[1]["results"][0]
        self.assertEqual(r["status"], "fail")
        self.assertIn("exit 1 != 0", r["reason"])

    def test_exit_code_arg_disagrees_with_log_fails(self):
        lg = self.log("boot.log", make_log(BOOT_BODY, "WCOS-RUN: test=boot accel=whpx exit=1 secs=12"))
        p = self.run_import("--import-log", str(lg), "--entry", "boot.qemu.wcos-kernel", "--exit-code", "0",
                            "--runner", "minipc-whpx")
        self.assertEqual(p.returncode, 1)
        r = self.summary()[1]["results"][0]
        self.assertEqual(r["status"], "fail")
        self.assertIn("exit code mismatch: --exit-code 0 but WCOS-RUN exit=1", r["reason"])

    def test_missing_wcos_run_fails(self):
        lg = self.log("boot.log", make_log(BOOT_BODY, trailer=None))
        p = self.run_import("--import-log", str(lg), "--entry", "boot.qemu.wcos-kernel", "--exit-code", "0",
                            "--runner", "minipc-whpx")
        self.assertEqual(p.returncode, 1)
        _, s = self.summary()
        self.assertEqual(s["results"][0]["status"], "fail")
        self.assertIn("no WCOS-RUN line", s["results"][0]["reason"])
        self.assertEqual(s["machine"]["qemu_accel"], "unknown")

    def test_accel_mismatch_warns_but_passes(self):
        lg = self.log("boot.log", make_log(BOOT_BODY, "WCOS-RUN: test=boot accel=tcg exit=0 secs=95"))
        p = self.run_import("--import-log", str(lg), "--entry", "boot.qemu.wcos-kernel", "--exit-code", "0",
                            "--runner", "minipc-whpx")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("WARN  boot.qemu.wcos-kernel: runner label 'minipc-whpx' says accel whpx but WCOS-RUN accel=tcg",
                      p.stdout)
        _, s = self.summary()
        self.assertEqual(s["results"][0]["status"], "pass")
        self.assertEqual(len(s["warnings"]), 1)
        self.assertEqual(s["machine"]["qemu_accel"], "tcg")   # the log is authoritative

    def test_crlf_log_passes(self):
        lg = self.log("wine.log", make_log(WINE_BODY, "WCOS-RUN: test=wine accel=whpx exit=0 secs=41.5", crlf=True))
        p = self.run_import("--import-log", str(lg), "--entry", "boot.qemu.wine-7zip", "--exit-code", "0",
                            "--runner", "minipc-whpx")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        run, s = self.summary()
        self.assertEqual((s["results"][0]["status"], s["results"][0]["seconds"]), ("pass", 41.5))
        self.assertIn(b"\r\n", (run / s["results"][0]["copied_log"]).read_bytes())

    def test_skip_exit_code_is_honoured(self):
        lg = self.log("s.log", make_log(["SKIP: no wine image"], "WCOS-RUN: test=wine accel=whpx exit=77 secs=1"))
        p = self.run_import("--import-log", str(lg), "--entry", "skippy", "--exit-code", "77", "--runner", "minipc-whpx")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        r = self.summary()[1]["results"][0]
        self.assertEqual((r["status"], r["reason"]), ("skip", "SKIP: no wine image"))

    def test_unreadable_log_fails(self):
        p = self.run_import("--import-log", str(self.dir / "nope.log"), "--entry", "boot.qemu.wcos-kernel",
                            "--exit-code", "0", "--runner", "minipc-whpx")
        self.assertEqual(p.returncode, 1)
        self.assertIn("cannot read log", self.summary()[1]["results"][0]["reason"])

    def test_usage_errors(self):
        lg = self.log("boot.log", make_log(BOOT_BODY))
        for args in (["--import-log", str(lg), "--entry", "boot.qemu.wcos-kernel"],          # no --exit-code
                     ["--import-log", str(lg), "--entry", "no.such.entry", "--exit-code", "0"],
                     ["--import-log", str(lg), "--entry", "boot.qemu.wcos-kernel", "--exit-code", "0", "--list"],
                     ["--machine-host", "x"]):
            with self.subTest(args=args):
                p = self.run_import(*args)
                self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertEqual(self.runs(), [])

    def test_normal_run_records_mode_run(self):
        env = {k: v for k, v in os.environ.items() if k not in ("WCOS_RUNNER", "WCOS_QEMU_ACCEL")}
        suite = self.dir / "fast.toml"
        suite.write_text('[[test]]\nname = "ok"\ncmd = "true"\ntags = ["fast"]\n')
        p = subprocess.run([sys.executable, str(SMOKE), "--suite", str(suite), "--results-dir", str(self.results)],
                           capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        _, s = self.summary()
        self.assertEqual(s["mode"], "run")
        self.assertEqual(s["machine"]["source"], "local")
        self.assertNotIn("imports", s)


class LatestLinks(unittest.TestCase):
    """Imports must not replace results/latest; they update results/latest-import instead."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.suite = self.dir / "suite.toml"
        self.suite.write_text('[[test]]\nname = "boot.qemu.wcos-kernel"\ncmd = "false"\n'
                              'expect_stdout = ["boot-test: 5 passed, 0 failed"]\ntags = ["slow", "boot"]\n\n'
                              '[[test]]\nname = "fast.ok"\ncmd = "true"\ntags = ["fast"]\n')
        self.results = self.dir / "results"
        self.log = self.dir / "boot.log"
        self.log.write_bytes(make_log(["  | WCOS-INIT: /dev/ntsync present", "boot-test: 5 passed, 0 failed"]))

    def tearDown(self):
        self.tmp.cleanup()

    def smoke(self, *args):
        env = {k: v for k, v in os.environ.items() if k not in ("WCOS_RUNNER", "WCOS_QEMU_ACCEL")}
        p = subprocess.run([sys.executable, str(SMOKE), "--suite", str(self.suite), "--results-dir",
                            str(self.results), *args], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p

    def link(self, name):
        p = self.results / name
        return os.readlink(p) if p.is_symlink() else None

    def newest(self, needle):
        return sorted(d.name for d in self.results.iterdir() if d.is_dir() and not d.is_symlink() and needle in d.name)[-1]

    def test_import_leaves_latest_alone_and_sets_latest_import(self):
        self.smoke("--tags", "fast")
        box = self.link("latest")
        self.assertIn("-box-", box)
        self.assertIsNone(self.link("latest-import"))
        self.smoke("--import-log", str(self.log), "--entry", "boot.qemu.wcos-kernel", "--exit-code", "0",
                   "--runner", "minipc-whpx")
        imp = self.newest("-minipc-whpx-")
        self.assertEqual(self.link("latest"), box)
        self.assertEqual(self.link("latest-import"), imp)
        # a later local run moves latest again, and leaves latest-import alone
        self.smoke("--tags", "fast")
        self.assertNotEqual(self.link("latest"), box)
        self.assertIn("-box-", self.link("latest"))
        self.assertEqual(self.link("latest-import"), imp)

    def test_import_without_prior_local_run_creates_no_latest(self):
        self.smoke("--import-log", str(self.log), "--entry", "boot.qemu.wcos-kernel", "--exit-code", "0",
                   "--runner", "minipc-tcg")
        self.assertIsNone(self.link("latest"))
        self.assertEqual(self.link("latest-import"), self.newest("-minipc-tcg-"))


if __name__ == "__main__":
    unittest.main()
