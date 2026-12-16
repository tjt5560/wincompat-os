#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for check_change_ships_test.py (classification table + real throw-away git repos).

Run:  python3 -m unittest discover -s testing/ci -p 'test_*.py' -v
"""
import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_change_ships_test as g  # noqa: E402

CLASSES = {
    # source
    "compat/peloader/src/pe.c": "source", "compat/peloader/src/pe.h": "source",
    "security/scanner-proto/wcos_scan.py": "source", "kernel/boot/build-kernel.sh": "source",
    "kernel/config/wcos.config": "source", "Makefile": "source", "compat/peloader/Makefile": "source",
    "tools/install-deps.sh": "source", "testing/ci_local.sh": "test",
    # tests
    "compat/peloader/tests/test_pe.c": "test", "compat/peloader/tests/fuzz_pe.c": "test",
    "security/scanner-proto/tests/smoke.sh": "test", "testing/smoke/suite.toml": "test",
    "testing/smoke/smoke.py": "test", "kernel/boot/verify-config.sh": "test",
    "kernel/boot/guest/check-7z.sh": "test", "compat/peloader/fixtures/src/hello_min.c": "test",
    "shell/test_panel.py": "test", "foo/bar_test.go": "test",
    "shell/mockup/baseline/screenshot-desktop.png": "test", "x/y/baseline/ref.bin": "test",
    "baseline": "other",                                        # a file named baseline is not a baseline dir
    "shell/mockup/screenshot.py": "test", "other/mockup/screenshot.py": "source",
    # kernel test scripts in kernel/systemd-image/ (only *-test.sh directly there)
    "kernel/systemd-image/systemd-boot-test.sh": "test", "kernel/systemd-image/pstore-test.sh": "test",
    "kernel/systemd-image/build-image.sh": "source", "kernel/systemd-image/run-uefi-qemu.sh": "source",
    "kernel/systemd-image/guest/wcos-selftest": "other", "kernel/systemd-image/sub/x-test.sh": "source",
    "kernel/other/boot-test.sh": "source", "kernel/systemd-image/test.sh": "source",
    # exempt
    "docs/WORKBOARD.md": "exempt", "README.md": "exempt", "docs/adr/0004.md": "exempt", "legal/NOTICE": "exempt",
    ".github/workflows/ci.yml": "exempt", ".gitignore": "exempt", "shell/mockup/panel.png": "exempt",
    "LICENSE": "exempt",
    # other
    "compat/apps/corpus.json": "other", "shell/mockup/index.html": "other",
}


class Classify(unittest.TestCase):
    def test_table(self):
        for path, want in CLASSES.items():
            with self.subTest(path=path):
                self.assertEqual(g.classify(path), want)

    def test_test_dir_beats_source_ext(self):
        self.assertEqual(g.classify("x/y/tests/helper.py"), "test")

    def test_escape_reason(self):
        self.assertIsNone(g.escape_reason("subject\n\nNo-Test: x"))
        self.assertIsNone(g.escape_reason("subject\n\nNo-Test: refactor"))      # one word, too vague
        self.assertEqual(g.escape_reason("s\n\nno-test: pure rename of a file"), "pure rename of a file")
        self.assertIsNone(g.escape_reason("mentions the No-Test marker mid-sentence"))


class BaselineAndRunner(unittest.TestCase):
    def test_baseline_dir_counts_as_test(self):
        v = g.judge([("M", "shell/mockup/baseline/screenshot-desktop.png"), ("M", "compat/peloader/src/pe.c")], "")
        self.assertEqual(v["status"], "pass")

    def test_mockup_runner_counts_as_test_even_alone(self):
        self.assertEqual(g.judge([("M", "shell/mockup/screenshot.py")], "")["status"], "pass")

    def test_other_screenshot_py_is_source(self):
        self.assertEqual(g.judge([("M", "other/screenshot.py")], "")["status"], "fail")

    def test_shell_mockup_baselines_commit_shape(self):
        # real shape of the shell mockup baselines commit: runner changed, baselines moved into baseline/, spec doc changed
        v = g.judge([("M", "shell/M1_SPEC.md"), ("A", "shell/mockup/baseline/screenshot-desktop.png"),
                     ("M", "shell/mockup/screenshot.py")], "")
        self.assertEqual(v["status"], "pass")


class SystemdImageTests(unittest.TestCase):
    def test_systemd_boot_test_counts_as_test(self):
        v = g.judge([("A", "kernel/systemd-image/build-image.sh"),
                     ("A", "kernel/systemd-image/systemd-boot-test.sh")], "")
        self.assertEqual(v["status"], "pass")

    def test_pstore_test_counts_as_test(self):
        self.assertEqual(g.judge([("M", "kernel/systemd-image/run-uefi-qemu.sh"),
                                  ("M", "kernel/systemd-image/pstore-test.sh")], "")["status"], "pass")

    def test_build_script_alone_is_source(self):
        self.assertEqual(g.judge([("M", "kernel/systemd-image/build-image.sh")], "")["status"], "fail")

    def test_systemd_uefi_image_shape_passes_without_escape_hatch(self):
        # Kernel's systemd UEFI guest image commit needed a No-Test line; with the new rule its own test scripts count
        files = [("A", p) for p in ("kernel/systemd-image/build-image.sh", "kernel/systemd-image/run-uefi-qemu.sh",
                                    "kernel/systemd-image/guest/wcos-selftest",
                                    "kernel/systemd-image/systemd-boot-test.sh", "kernel/systemd-image/pstore-test.sh")]
        files.append(("A", "kernel/systemd-image/README.md"))
        v = g.judge(files, "")
        self.assertEqual(v["status"], "pass")
        self.assertNotIn("escape hatch", v["why"])


class Judge(unittest.TestCase):
    def test_source_only_fails(self):
        v = g.judge([("M", "compat/peloader/src/pe.c")], "fix")
        self.assertEqual(v["status"], "fail")

    def test_source_plus_test_passes(self):
        v = g.judge([("M", "compat/peloader/src/pe.c"), ("A", "compat/peloader/tests/test_pe.c")], "fix")
        self.assertEqual(v["status"], "pass")

    def test_suite_toml_counts(self):
        v = g.judge([("A", "kernel/boot/x.sh"), ("M", "testing/smoke/suite.toml")], "")
        self.assertEqual(v["status"], "pass")

    def test_docs_only_exempt(self):
        v = g.judge([("M", "docs/a.md"), ("M", "README.md"), ("M", ".github/workflows/ci.yml")], "")
        self.assertEqual(v["status"], "pass")
        self.assertIn("docs/exempt", v["why"])

    def test_deleted_test_does_not_count(self):
        v = g.judge([("M", "a.c"), ("D", "tests/test_a.c")], "")
        self.assertEqual(v["status"], "fail")

    def test_deleted_source_needs_no_test(self):
        self.assertEqual(g.judge([("D", "a.c")], "")["status"], "pass")

    def test_escape_hatch(self):
        v = g.judge([("M", "a.c")], "x\n\nNo-Test: comment-only change, no behaviour")
        self.assertEqual(v["status"], "pass")
        self.assertIn("escape hatch", v["why"])

    def test_rename_reports_new_path(self):
        v = g.judge([("R", "compat/new.c")], "")
        self.assertEqual(v["source"], ["compat/new.c"])


class GitRepo(unittest.TestCase):
    """End-to-end on a throw-away repository (never touches the real one)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.sh("init", "-q", "-b", "main")
        self.commit({"README.md": "x\n"}, "docs: init")
        self.base = self.rev()

    def tearDown(self):
        self.tmp.cleanup()

    def sh(self, *a):
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@e", GIT_COMMITTER_NAME="t",
                   GIT_COMMITTER_EMAIL="t@e", GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")
        return subprocess.run(["git", *a], cwd=self.root, env=env, check=True, capture_output=True).stdout.decode()

    def rev(self):
        return self.sh("rev-parse", "HEAD").strip()

    def commit(self, files, msg):
        for p, c in files.items():
            fp = os.path.join(self.root, p)
            os.makedirs(os.path.dirname(fp), exist_ok=True)
            with open(fp, "w") as f:
                f.write(c)
        self.sh("add", "-A")
        self.sh("commit", "-q", "-m", msg)

    def run_gate(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = g.main(list(args), root=self.root)
        return rc, out.getvalue(), err.getvalue()

    def test_range_fail_then_pass(self):
        self.commit({"src/a.c": "int a;\n"}, "feat: a")
        rc, out, _ = self.run_gate("--base", self.base)
        self.assertEqual(rc, 1, out)
        self.commit({"src/tests/test_a.c": "int t;\n"}, "test: a")
        rc, out, _ = self.run_gate("--base", self.base)
        self.assertEqual(rc, 0, out)                                    # range: test arrived in the same PR
        rc, out, _ = self.run_gate("--base", self.base, "--per-commit")
        self.assertEqual(rc, 1, out)                                    # per commit: feat: a had none
        self.assertIn("FAIL", out)

    def test_trailer_in_commit_message(self):
        self.commit({"src/a.c": "int a;\n"}, "refactor: a\n\nNo-Test: comment-only reformat, behaviour unchanged")
        self.assertEqual(self.run_gate("--base", self.base)[0], 0)

    def test_pr_body_escape(self):
        self.commit({"src/a.c": "int a;\n"}, "feat: a")
        os.environ["PR_BODY"] = "Description\n\nNo-Test: build-only change verified by CI link step"
        try:
            self.assertEqual(self.run_gate("--base", self.base)[0], 0)
        finally:
            del os.environ["PR_BODY"]

    def test_docs_only_commit(self):
        self.commit({"docs/a.md": "y\n"}, "docs: a")
        self.assertEqual(self.run_gate("--base", self.base)[0], 0)

    def test_zero_base_falls_back_to_parent(self):
        self.commit({"src/a.c": "int a;\n"}, "feat: a")
        self.assertEqual(self.run_gate("--base", "0" * 40)[0], 1)

    def test_bad_ref_is_usage_error(self):
        rc, _, err = self.run_gate("--base", "nonexistent-ref")
        self.assertEqual(rc, 2)
        self.assertIn("check_change_ships_test:", err)

    def test_rename_of_source_without_test_fails(self):
        self.commit({"src/a.c": "int a;\n"}, "feat: a\n\nNo-Test: seed commit for the rename case")
        base = self.rev()
        self.sh("mv", "src/a.c", "src/b.c")
        self.sh("commit", "-q", "-am", "rename")
        self.assertEqual(self.run_gate("--base", base)[0], 1)

    def test_json_output(self):
        import json
        self.commit({"src/a.c": "int a;\n"}, "feat: a")
        rc, out, _ = self.run_gate("--base", self.base, "--json")
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out)["overall"], "fail")


if __name__ == "__main__":
    unittest.main()
