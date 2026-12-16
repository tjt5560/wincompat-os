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
        self.assertEqual((m["qemu_accel"], m["qemu_accel_source"]), ("tcg", "WCOS_QEMU_ACCEL"))
        c = m["qemu_accel_conflict"]
        self.assertEqual((c["WCOS_QEMU_ACCEL"], c["QEMU_ACCEL"], c["labelled"]), ("tcg", "kvm", "tcg"))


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
        self.assertEqual((s["machine"]["qemu_accel"], s["machine"]["qemu_accel_source"]),
                         ("tcg", "WCOS_QEMU_ACCEL"))
        self.assertEqual(s["machine"]["qemu_accel_conflict"]["QEMU_ACCEL"], "kvm")
        # summary.json records the conflict in the machine block (top-level "warnings" is import-only)
        self.assertEqual(s["machine"]["qemu_accel_conflict"]["WCOS_QEMU_ACCEL"], "tcg")

    def test_agreement_gives_no_warning(self):
        p = self.run_smoke(env=clean_env(WCOS_QEMU_ACCEL="kvm", QEMU_ACCEL="kvm"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertNotIn("WARNING", p.stderr)
        self.assertNotIn("qemu_accel_conflict", self.summary()["machine"])


if __name__ == "__main__":
    unittest.main()
