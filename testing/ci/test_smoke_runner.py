#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for the smoke runner's runner/machine labelling (smoke.py --runner, schema 3).

Each end-to-end case runs smoke.py against a one-line throw-away suite in a temp results dir,
so nothing under testing/results/ of the real repo is touched and no QEMU is started.

Run:  python3 -m unittest discover -s testing/ci -p 'test_*.py' -v
"""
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

RUN_DIR = re.compile(r"^\d{8}-\d{6}-(?P<label>.+)-[0-9a-f]{4}$")
SCHEMA2_KEYS = {"schema", "tags", "only", "run_id", "started", "git", "git_full", "branch", "dirty",
                "dirty_files", "dirty_file_count", "dirty_diff_sha256", "runner_host", "runner_id", "runner",
                "finished", "suite", "suite_sha256", "images", "rerun", "counts", "results"}


def clean_env(**extra):
    env = {k: v for k, v in os.environ.items() if k not in ("WCOS_RUNNER", "WCOS_QEMU_ACCEL", "QEMU_ACCEL")}
    env.update(extra)
    return env


class LabelResolution(unittest.TestCase):
    def test_cli_beats_env(self):
        self.assertEqual(smoke.runner_label("Cli-Name", {"WCOS_RUNNER": "env-name"}), "cli-name")

    def test_env_used_when_no_cli(self):
        self.assertEqual(smoke.runner_label(None, {"WCOS_RUNNER": "minipc-whpx"}), "minipc-whpx")

    def test_blank_env_falls_back_to_default(self):
        want = "box" if sys.platform.startswith("linux") else sys.platform
        self.assertEqual(smoke.runner_label(None, {"WCOS_RUNNER": "  "}), want)
        self.assertEqual(smoke.runner_label(None, {}), want)

    def test_invalid_labels_rejected(self):
        for bad in ("../x", "a/b", "-lead", ".dot", "has space", "x" * 41, "semi;colon", "a\\b"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                smoke.runner_label(bad, {})

    def test_valid_labels_accepted(self):
        for ok in ("box", "minipc-whpx", "minipc_tcg", "pc.1", "a" * 40):
            with self.subTest(ok=ok):
                self.assertEqual(smoke.runner_label(ok, {}), ok)


class MachineBlock(unittest.TestCase):
    def test_fields(self):
        m = smoke.machine_info("box", {})
        for k in ("runner", "hostname", "platform", "os", "os_release", "arch", "cpu_model", "cpus",
                  "qemu_accel", "qemu_accel_source"):
            self.assertIn(k, m)
        self.assertEqual(m["runner"], "box")
        self.assertTrue(m["hostname"])

    def test_accel_default_and_env(self):
        m = smoke.machine_info("box", {})
        self.assertEqual(m["qemu_accel"], "tcg" if sys.platform.startswith("linux") else "unknown")
        self.assertEqual(m["qemu_accel_source"], "default")
        m = smoke.machine_info("minipc-whpx", {"WCOS_QEMU_ACCEL": "WHPX"})
        self.assertEqual((m["qemu_accel"], m["qemu_accel_source"]), ("whpx", "WCOS_QEMU_ACCEL"))

    def test_run_dir_contains_label(self):
        with tempfile.TemporaryDirectory() as d:
            run_id, path = smoke.new_run_dir(pathlib.Path(d), "minipc-whpx")
            self.assertTrue(path.is_dir())
            self.assertEqual(RUN_DIR.match(run_id).group("label"), "minipc-whpx")


class AccelResolution(unittest.TestCase):
    """machine.qemu_accel label: WCOS_QEMU_ACCEL, else QEMU_ACCEL, else default."""

    def m(self, **env):
        return smoke.machine_info("box", env)

    def test_neither_set(self):
        m = self.m()
        self.assertEqual(m["qemu_accel"], "tcg" if sys.platform.startswith("linux") else "unknown")
        self.assertEqual(m["qemu_accel_source"], "default")
        self.assertNotIn("qemu_accel_conflict", m)

    def test_only_wcos_set(self):
        m = self.m(WCOS_QEMU_ACCEL="KVM")
        self.assertEqual((m["qemu_accel"], m["qemu_accel_source"]), ("kvm", "WCOS_QEMU_ACCEL"))
        self.assertNotIn("qemu_accel_conflict", m)

    def test_only_qemu_accel_set(self):
        m = self.m(QEMU_ACCEL="kvm")
        self.assertEqual((m["qemu_accel"], m["qemu_accel_source"]), ("kvm", "QEMU_ACCEL"))
        self.assertNotIn("qemu_accel_conflict", m)

    def test_blank_wcos_falls_back_to_qemu_accel(self):
        m = self.m(WCOS_QEMU_ACCEL="  ", QEMU_ACCEL="kvm")
        self.assertEqual((m["qemu_accel"], m["qemu_accel_source"]), ("kvm", "QEMU_ACCEL"))

    def test_both_set_and_agreeing(self):
        m = self.m(WCOS_QEMU_ACCEL="kvm", QEMU_ACCEL="KVM")
        self.assertEqual((m["qemu_accel"], m["qemu_accel_source"]), ("kvm", "WCOS_QEMU_ACCEL"))
        self.assertNotIn("qemu_accel_conflict", m)

    def test_both_set_and_disagreeing(self):
        m = self.m(WCOS_QEMU_ACCEL="tcg", QEMU_ACCEL="kvm")
        # coordinator ruling: on a conflict the label follows QEMU_ACCEL (reverses the earlier accel-label fix)
        self.assertEqual((m["qemu_accel"], m["qemu_accel_source"]), ("kvm", "QEMU_ACCEL"))
        c = m["qemu_accel_conflict"]
        self.assertEqual((c["WCOS_QEMU_ACCEL"], c["QEMU_ACCEL"], c["labelled"]), ("tcg", "kvm", "kvm"))

    def test_conflict_the_other_way_also_follows_qemu_accel(self):
        m = self.m(WCOS_QEMU_ACCEL="kvm", QEMU_ACCEL="tcg")
        self.assertEqual((m["qemu_accel"], m["qemu_accel_source"]), ("tcg", "QEMU_ACCEL"))
        self.assertEqual(m["qemu_accel_conflict"]["labelled"], "tcg")


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.suite = self.dir / "suite.toml"
        self.suite.write_text('[[test]]\nname = "ok"\ncmd = "echo hello"\nexpect_stdout = ["hello"]\ntags = ["fast"]\n')
        self.results = self.dir / "results"

    def tearDown(self):
        self.tmp.cleanup()

    def run_smoke(self, *args, env=None):
        p = subprocess.run([sys.executable, str(SMOKE), "--suite", str(self.suite), "--results-dir",
                            str(self.results), *args], capture_output=True, text=True, env=env or clean_env(),
                           timeout=60)
        return p

    def only_run(self):
        runs = [d for d in self.results.iterdir() if d.is_dir() and not d.is_symlink()]
        self.assertEqual(len(runs), 1, runs)
        return runs[0]

    def test_default_label_box(self):
        p = self.run_smoke()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("smoke: 1 passed, 0 failed, 0 skipped", p.stdout)
        run = self.only_run()
        want = "box" if sys.platform.startswith("linux") else sys.platform
        self.assertEqual(RUN_DIR.match(run.name).group("label"), want)
        s = json.loads((run / "summary.json").read_text())
        self.assertEqual(s["schema"], 3)
        self.assertEqual(s["runner_label"], want)
        self.assertEqual(s["machine"]["runner"], want)
        self.assertTrue(SCHEMA2_KEYS <= set(s), SCHEMA2_KEYS - set(s))
        self.assertIsInstance(s["runner"], dict)          # schema 2 meaning of "runner" kept
        self.assertEqual(os.readlink(self.results / "latest"), run.name)
        self.assertIn(f"--runner {want}", s["rerun"])

    def test_env_label_lands_in_dir_summary_and_junit(self):
        p = self.run_smoke(env=clean_env(WCOS_RUNNER="test-label", WCOS_QEMU_ACCEL="whpx"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("[runner test-label, accel whpx]", p.stdout)
        run = self.only_run()
        self.assertEqual(RUN_DIR.match(run.name).group("label"), "test-label")
        s = json.loads((run / "summary.json").read_text())
        self.assertEqual(s["run_id"], run.name)
        self.assertEqual(s["runner_label"], "test-label")
        self.assertEqual(s["machine"]["qemu_accel"], "whpx")
        self.assertEqual(s["machine"]["hostname"], s["runner_host"])
        props = {e.get("name"): e.get("value")
                 for e in ET.parse(run / "junit.xml").getroot().find("properties")}
        self.assertEqual(props["runner_label"], "test-label")
        self.assertEqual(props["machine.qemu_accel"], "whpx")
        self.assertEqual(props["machine.hostname"], s["runner_host"])
        for k in ("git_full", "dirty", "runner_id", "run_id"):
            self.assertIn(k, props)

    def test_cli_overrides_env(self):
        p = self.run_smoke("--runner", "minipc-tcg", env=clean_env(WCOS_RUNNER="other"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(RUN_DIR.match(self.only_run().name).group("label"), "minipc-tcg")

    def test_invalid_label_is_usage_error_and_writes_nothing(self):
        p = self.run_smoke("--runner", "../escape")
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("invalid runner label", p.stderr)
        self.assertFalse(self.results.exists())

    def test_list_writes_nothing(self):
        p = self.run_smoke("--list", "--runner", "test-label")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertFalse(self.results.exists())


class AccelEndToEnd(EndToEnd):
    def summary(self):
        return json.loads((self.only_run() / "summary.json").read_text())

    def test_only_qemu_accel_is_labelled_from_it(self):
        p = self.run_smoke(env=clean_env(QEMU_ACCEL="kvm"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("[runner box, accel kvm]", p.stdout)
        self.assertNotIn("WARNING", p.stderr)
        m = self.summary()["machine"]
        self.assertEqual((m["qemu_accel"], m["qemu_accel_source"]), ("kvm", "QEMU_ACCEL"))
        self.assertNotIn("qemu_accel_conflict", m)

    def test_neither_set_is_default(self):
        p = self.run_smoke(env=clean_env())
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        m = self.summary()["machine"]
        self.assertEqual(m["qemu_accel_source"], "default")
        self.assertNotIn("qemu_accel_conflict", m)

    def test_disagreement_warns_and_is_recorded(self):
        p = self.run_smoke(env=clean_env(WCOS_QEMU_ACCEL="tcg", QEMU_ACCEL="kvm"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("smoke: WARNING: WCOS_QEMU_ACCEL=tcg and QEMU_ACCEL=kvm disagree", p.stderr)
        self.assertIn("run-uefi-qemu.sh) boot with QEMU_ACCEL=kvm", p.stderr)
        s = self.summary()
        self.assertIn("labelling accel kvm from QEMU_ACCEL", p.stderr)
        self.assertIn("[runner box, accel kvm]", p.stdout)
        self.assertEqual((s["machine"]["qemu_accel"], s["machine"]["qemu_accel_source"]),
                         ("kvm", "QEMU_ACCEL"))
        self.assertEqual(s["machine"]["qemu_accel_conflict"]["QEMU_ACCEL"], "kvm")
        # summary.json records the conflict in the machine block (top-level "warnings" is import-only)
        self.assertEqual(s["machine"]["qemu_accel_conflict"]["WCOS_QEMU_ACCEL"], "tcg")

    def test_agreement_gives_no_warning(self):
        p = self.run_smoke(env=clean_env(WCOS_QEMU_ACCEL="kvm", QEMU_ACCEL="kvm"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertNotIn("WARNING", p.stderr)
        self.assertNotIn("qemu_accel_conflict", self.summary()["machine"])


class PerTestAccel(unittest.TestCase):
    """Each boot test records the accel it printed, or "unknown"."""

    def test_parse_boot_lines(self):
        cases = {
            "booting kernel/boot/work/bzImage-wcos with accel=tcg\n": "tcg",
            "booting kernel/boot/work/bzImage-wcos + /x/rootfs-wine.ext4 (accel=tcg)\n": "tcg",
            "booting /x/wcos-systemd.img (UEFI, accel=kvm, smp=4), serial log: /x/log\n": "kvm",
            "booting /x/wcos-systemd.img (UEFI, accel=KVM, smp=4)\r\n": "kvm",
            "guest output\nWCOS-RUN: test=boot accel=whpx exit=0 secs=12.5\n": "whpx",
            "run-wcos: accel=auto -> kvm (/dev/kvm usable)\nrun-wcos: booting test=boot accel=kvm cpu=max\n": "kvm",
            "run-wcos: accel=auto -> kvm (/dev/kvm usable)\n": "unknown",
            "qemu-system-x86_64 -machine q35,accel=kvm -cpu max\n": "unknown",  # not a boot announcement
            "nothing about the accelerator\n": "unknown",
            "": "unknown",
        }
        for out, want in cases.items():
            with self.subTest(out=out):
                self.assertEqual(smoke.parse_test_accel(out), want)

    def test_two_different_accels_are_mixed(self):
        out = "booting a (accel=tcg)\nbooting b (accel=kvm)\n"
        self.assertEqual(smoke.parse_test_accel(out), "mixed")
        self.assertEqual(smoke.parse_test_accel("booting a (accel=tcg)\nbooting b (accel=tcg)\n"), "tcg")

    def test_which_tests_are_boot_tests(self):
        self.assertTrue(smoke.is_boot_test({"name": "x", "tags": ["slow", "boot"]}))
        self.assertTrue(smoke.is_boot_test({"name": "boot.qemu.fwcheck", "tags": ["slow", "qemu"]}))
        self.assertFalse(smoke.is_boot_test({"name": "compat.peloader", "tags": ["fast", "compat"]}))

    def test_summary_records_per_test_accel_for_boot_tests_only(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            suite = d / "suite.toml"
            suite.write_text(
                '[[test]]\nname = "boot.qemu.fake-tcg"\n'
                '''cmd = "echo 'booting fake.img (UEFI, accel=tcg, smp=4)'"''' + '\ntags = ["slow", "boot"]\n\n'
                '[[test]]\nname = "boot.qemu.fake-silent"\ncmd = "echo no accel here"\ntags = ["slow"]\n\n'
                '[[test]]\nname = "boot.qemu.fake-skipped"\ncmd = "echo SKIP: nope; exit 77"\ntags = ["boot"]\n\n'
                '''[[test]]\nname = "plain"\ncmd = "echo 'booting x with accel=kvm'"''' + '\ntags = ["fast"]\n')
            p = subprocess.run([sys.executable, str(SMOKE), "--suite", str(suite), "--tags", "all",
                                "--results-dir", str(d / "results")], capture_output=True, text=True,
                               env=clean_env(), timeout=60)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            runs = [x for x in (d / "results").iterdir() if x.is_dir() and not x.is_symlink()]
            self.assertEqual(len(runs), 1, runs)
            res = {r["name"]: r for r in json.loads((runs[0] / "summary.json").read_text())["results"]}
            self.assertEqual(res["boot.qemu.fake-tcg"]["accel"], "tcg")
            self.assertEqual(res["boot.qemu.fake-silent"]["accel"], "unknown")
            self.assertEqual(res["boot.qemu.fake-skipped"]["status"], "skip")
            self.assertEqual(res["boot.qemu.fake-skipped"]["accel"], "unknown")
            self.assertNotIn("accel", res["plain"])


class MixedAccelList(unittest.TestCase):
    """summary.json lists tests whose per-test accel is mixed, and the console summary warns."""

    def run_suite(self, body):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = pathlib.Path(tmp.name)
        suite = d / "suite.toml"
        suite.write_text(body)
        p = subprocess.run([sys.executable, str(SMOKE), "--suite", str(suite), "--tags", "all",
                            "--results-dir", str(d / "results")], capture_output=True, text=True,
                           env=clean_env(), timeout=60)
        runs = [x for x in (d / "results").iterdir() if x.is_dir() and not x.is_symlink()]
        self.assertEqual(len(runs), 1, runs)
        return p, json.loads((runs[0] / "summary.json").read_text())

    def test_mixed_tests_are_listed_and_warned(self):
        p, s = self.run_suite(
            '[[test]]\nname = "boot.qemu.fake-mixed"\n'
            '''cmd = "echo 'booting a (accel=tcg)'; echo 'booting b (accel=kvm)'"''' + '\ntags = ["boot"]\n\n'
            '[[test]]\nname = "kernel.fake-mixed"\n'
            '''cmd = "echo 'booting a (accel=tcg)'; echo 'booting b (accel=whpx)'"''' + '\ntags = ["slow", "boot"]\n\n'
            '[[test]]\nname = "boot.qemu.fake-tcg"\n'
            '''cmd = "echo 'booting a (accel=tcg)'"''' + '\ntags = ["boot"]\n')
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        res = {r["name"]: r for r in s["results"]}
        self.assertEqual(res["boot.qemu.fake-mixed"]["accel"], "mixed")   # mixed value kept
        self.assertEqual(res["boot.qemu.fake-tcg"]["accel"], "tcg")
        self.assertEqual(s["accel_mixed_tests"], ["boot.qemu.fake-mixed", "kernel.fake-mixed"])
        warn = [l for l in p.stdout.splitlines() if "mixed accel" in l]
        self.assertEqual(len(warn), 1, p.stdout)
        self.assertTrue(warn[0].startswith("smoke: WARNING:"), warn)
        self.assertIn("boot.qemu.fake-mixed, kernel.fake-mixed", warn[0])
        self.assertNotIn("boot.qemu.fake-tcg", warn[0])

    def test_no_mixed_gives_empty_list_and_no_warning(self):
        p, s = self.run_suite(
            '[[test]]\nname = "boot.qemu.fake-tcg"\n'
            '''cmd = "echo 'booting a (accel=tcg)'"''' + '\ntags = ["boot"]\n\n'
            '[[test]]\nname = "plain"\ncmd = "echo hello"\ntags = ["fast"]\n')
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(s["accel_mixed_tests"], [])
        self.assertNotIn("mixed accel", p.stdout + p.stderr)


class NonRootExecution(unittest.TestCase):
    def test_user_privs_helper(self):
        self.assertEqual(smoke.user_privs(1000, 1000), (1000, 1000, True))
        self.assertEqual(smoke.user_privs(0, 0), (0, 0, False))
        self.assertEqual(smoke.user_privs(1000, 0), (1000, 0, False))
        self.assertEqual(smoke.user_privs(0, 1000), (0, 1000, False))

    def test_machine_info_records_uid_euid_and_non_root(self):
        m = smoke.machine_info("box", env={})
        self.assertEqual(m["uid"], os.getuid())
        self.assertEqual(m["euid"], os.geteuid())
        self.assertEqual(m["non_root"], (os.getuid() != 0 and os.geteuid() != 0))

    def test_require_non_root_passes_for_normal_user(self):
        if os.getuid() == 0 or os.geteuid() == 0:
            self.skipTest("test host is running as root")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = pathlib.Path(tmp.name)
        suite = d / "suite.toml"
        suite.write_text('[[test]]\nname = "ok"\ncmd = "echo hi"\ntags = ["fast"]\n')
        p = subprocess.run(
            [sys.executable, str(SMOKE), "--suite", str(suite), "--tags", "fast",
             "--results-dir", str(d / "results"), "--require-non-root"],
            capture_output=True, text=True, env=clean_env(), timeout=60,
        )
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        runs = [x for x in (d / "results").iterdir() if x.is_dir() and not x.is_symlink()]
        self.assertEqual(len(runs), 1)
        s = json.loads((runs[0] / "summary.json").read_text())
        self.assertTrue(s["machine"]["non_root"])
        self.assertEqual(s["machine"]["uid"], os.getuid())
        self.assertEqual(s["machine"]["euid"], os.geteuid())
        self.assertIn("--require-non-root", s["rerun"])

    def test_require_non_root_refuses_root_and_writes_nothing(self):
        import io
        from unittest import mock

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = pathlib.Path(tmp.name)
        suite = d / "suite.toml"
        suite.write_text('[[test]]\nname = "ok"\ncmd = "echo hi"\ntags = ["fast"]\n')
        results_dir = d / "results"
        err = io.StringIO()
        argv = ["smoke.py", "--suite", str(suite), "--tags", "fast",
                "--results-dir", str(results_dir), "--require-non-root"]
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(smoke, "user_privs", return_value=(0, 0, False)), \
             mock.patch.object(sys, "stderr", err):
            rc = smoke.main()
        self.assertEqual(rc, 2)
        self.assertIn("refusing to run as root", err.getvalue())
        self.assertFalse(results_dir.exists())

    def test_require_non_root_rejected_in_import_mode(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = pathlib.Path(tmp.name)
        log = d / "a.log"
        log.write_text("hi\n")
        p = subprocess.run(
            [sys.executable, str(SMOKE), "--import-log", str(log), "--entry", "ok",
             "--exit-code", "0", "--require-non-root"],
            capture_output=True, text=True, env=clean_env(), timeout=60,
        )
        self.assertEqual(p.returncode, 2)
        self.assertIn("--require-non-root", p.stderr)


if __name__ == "__main__":
    unittest.main()
