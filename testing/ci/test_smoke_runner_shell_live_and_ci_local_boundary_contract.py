#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary-hardening contract tests for smoke.py, shell_live.py, desktop_reference.sh, and ci_local.sh."""
import ast
import contextlib
import hashlib
import io
import json
import os
import pathlib
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SMOKE = ROOT / "testing/smoke/smoke.py"
SHELL_LIVE = ROOT / "testing/smoke/shell_live.py"
DESKTOP_REF = ROOT / "testing/smoke/desktop_reference.sh"
CI_LOCAL = ROOT / "testing/ci/ci_local.sh"

sys.path.insert(0, str(ROOT / "testing/smoke"))
import shell_live  # noqa: E402
import smoke  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset({"http", "urllib", "requests", "ftplib", "smtplib", "aiohttp", "httpx"})


def _run_py(script: pathlib.Path, args: list[str], *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-B", str(script), *args],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _run_sh(script: pathlib.Path, args: list[str], *, env: dict[str, str] | None = None, cwd: pathlib.Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", str(script), *args],
        cwd=str(cwd or ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


class SmokeRunnerBoundaryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)
        self.suite = self.tmp / "suite.toml"
        self.suite.write_text(
            '[[test]]\nname = "unit.ok"\ncmd = "echo OK"\nexpect_stdout = ["OK"]\ntags = ["fast"]\ntimeout = 10\n',
            encoding="utf-8",
        )
        self.results = self.tmp / "results"

    def tearDown(self):
        self._tmp.cleanup()

    def test_refuses_unsafe_suite_and_results_paths(self):
        sym_suite = self.tmp / "sym-suite.toml"
        sym_suite.symlink_to(self.suite)
        fifo = self.tmp / "suite.fifo"
        os.mkfifo(fifo)
        anc_real = self.tmp / "real-dir"
        anc_real.mkdir()
        (anc_real / "s.toml").write_text(self.suite.read_text(encoding="utf-8"), encoding="utf-8")
        anc_sym = self.tmp / "sym-dir"
        anc_sym.symlink_to(anc_real)

        bad_suites = [
            "",
            str(self.tmp / ".." / self.tmp.name / "suite.toml"),
            str(sym_suite),
            str(fifo),
            str(anc_sym / "s.toml"),
            "/proc/version",
            "/dev/null",
        ]
        for bad in bad_suites:
            with self.subTest(suite=bad):
                r = _run_py(SMOKE, ["--suite", bad, "--list"])
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

        sym_res = self.tmp / "sym-res"
        sym_res.symlink_to(anc_real)
        for bad_res in (str(sym_res), str(fifo), "/proc/self", str(self.tmp / ".." / "x")):
            with self.subTest(results_dir=bad_res):
                r = _run_py(SMOKE, ["--suite", str(self.suite), "--results-dir", bad_res, "--list"])
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

    def test_refuses_unsafe_import_log_exit_code_and_machine_host(self):
        log = self.tmp / "run.log"
        log.write_text("OK\nWCOS-RUN: test=boot accel=tcg exit=0 secs=1.0\n", encoding="utf-8")
        sym_log = self.tmp / "sym.log"
        sym_log.symlink_to(log)
        fifo = self.tmp / "log.fifo"
        os.mkfifo(fifo)

        for bad_log in (str(sym_log), str(fifo), "/proc/version", str(self.tmp / ".." / "x.log")):
            with self.subTest(import_log=bad_log):
                r = _run_py(SMOKE, [
                    "--suite", str(self.suite), "--results-dir", str(self.results),
                    "--import-log", bad_log, "--entry", "unit.ok", "--exit-code", "0",
                ])
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

        for bad_ec in ("-1", "256"):
            r = _run_py(SMOKE, [
                "--suite", str(self.suite), "--results-dir", str(self.results),
                "--import-log", str(log), "--entry", "unit.ok", "--exit-code", bad_ec,
            ])
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

        for bad_host in ("", "bad\nhost", "x" * 256):
            r = _run_py(SMOKE, [
                "--suite", str(self.suite), "--results-dir", str(self.results),
                "--import-log", str(log), "--entry", "unit.ok", "--exit-code", "0",
                "--machine-host", bad_host,
            ])
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

    def test_refuses_unsafe_test_name_and_timeout_in_suite(self):
        bad_name = self.tmp / "bad-name.toml"
        bad_name.write_text('[[test]]\nname = "../escape"\ncmd = "echo hi"\n', encoding="utf-8")
        r = _run_py(SMOKE, ["--suite", str(bad_name), "--list"])
        self.assertNotEqual(r.returncode, 0)

        bad_to = self.tmp / "bad-timeout.toml"
        bad_to.write_text('[[test]]\nname = "unit.bad"\ncmd = "echo hi"\ntimeout = 0\n', encoding="utf-8")
        r = _run_py(SMOKE, ["--suite", str(bad_to), "--list"])
        self.assertNotEqual(r.returncode, 0)

    def test_parse_wcos_run_rejects_nonfinite_negative_and_bad_exit(self):
        for line in (
            "WCOS-RUN: test=boot accel=tcg exit=0 secs=nan",
            "WCOS-RUN: test=boot accel=tcg exit=0 secs=inf",
            "WCOS-RUN: test=boot accel=tcg exit=0 secs=-1.5",
            "WCOS-RUN: test=boot accel=tcg exit=256 secs=1.0",
            "WCOS-RUN: test=boot accel=tcg exit=-1 secs=1.0",
        ):
            _, err = smoke.parse_wcos_run(line)
            self.assertIsNotNone(err, f"expected error for {line!r}")

    def test_output_permissions_are_restricted_0700_and_0600(self):
        r = _run_py(SMOKE, ["--suite", str(self.suite), "--results-dir", str(self.results), "--tags", "fast"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        runs = [d for d in self.results.iterdir() if d.is_dir() and not d.is_symlink()]
        self.assertEqual(len(runs), 1)
        run_dir = runs[0]
        self.assertEqual(stat.S_IMODE(run_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((run_dir / "summary.json").stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((run_dir / "junit.xml").stat().st_mode), 0o600)


class ShellLiveBoundaryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_refuses_out_of_range_numeric_and_unsafe_paths(self):
        vdir = self.tmp / "vdir"
        vdir.mkdir()
        sym_vdir = self.tmp / "sym-vdir"
        sym_vdir.symlink_to(vdir)
        fifo = self.tmp / "p.fifo"
        os.mkfifo(fifo)
        img = self.tmp / "d.img"
        img.write_bytes(b"img")
        sym_img = self.tmp / "sym.img"
        sym_img.symlink_to(img)

        for args in (
            ["--seconds", "0"],
            ["--seconds", "3601"],
            ["--timeout", "0"],
            ["--timeout", "86401"],
            ["--verdict-only", str(sym_vdir)],
            ["--verdict-only", str(fifo)],
            ["--verdict-only", "/proc/self"],
            ["--verdict-only", str(self.tmp / ".." / "vdir")],
            ["--image", str(sym_img)],
            ["--image", str(fifo)],
            ["--image", "/proc/version"],
            ["--image", str(vdir)],
        ):
            with self.subTest(args=args):
                r = _run_py(SHELL_LIVE, args)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

    def test_verdict_fails_closed_on_duplicate_keys_and_nonfinite_json(self):
        for payload in (
            '{"reference": false, "reference": true}',
            '{"reference": NaN}',
            '["not", "a", "dict"]',
        ):
            d = self.tmp / f"case-{abs(hash(payload))}"
            d.mkdir()
            (d / "facts.json").write_text(payload, encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = shell_live.verdict(d)
            self.assertEqual(rc, 1, f"expected fail for {payload!r}: {buf.getvalue()}")
            self.assertIn("invalid facts.json", buf.getvalue())

    def test_guest_ask_rejects_control_buffer_overflow(self):
        class _FloodSock:
            def settimeout(self, _):
                pass

            def sendall(self, _):
                pass

            def recv(self, n):
                return b"A" * n

        g = shell_live.Guest(None, _FloodSock(), self.tmp / "s.log", None, 5)
        with self.assertRaises(ValueError):
            g.ask("ping")


class DesktopReferenceBoundaryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)
        self.img = self.tmp / "d.img"
        self.img.write_bytes(b"test-image")
        self.sha = hashlib.sha256(self.img.read_bytes()).hexdigest()
        self.kvm = self.tmp / "kvm"
        self.kvm.write_text("", encoding="utf-8")
        self.kvm.chmod(0o600)

    def tearDown(self):
        self._tmp.cleanup()

    def test_refuses_unsafe_paths_and_extra_args_with_exit_2(self):
        sym_img = self.tmp / "sym.img"
        sym_img.symlink_to(self.img)
        fifo = self.tmp / "f.fifo"
        os.mkfifo(fifo)
        real_dir = self.tmp / "real"
        real_dir.mkdir()
        sym_dir = self.tmp / "symdir"
        sym_dir.symlink_to(real_dir)
        sym_kvm = self.tmp / "sym-kvm"
        sym_kvm.symlink_to(self.kvm)

        base_env = os.environ.copy()
        base_env["WCOS_KVM_DEVICE"] = str(self.kvm)

        cases = [
            ([str(self.img), self.sha, str(self.tmp / "out"), "extra"], base_env),
            ([str(sym_img), self.sha, str(self.tmp / "out")], base_env),
            ([str(fifo), self.sha, str(self.tmp / "out")], base_env),
            ([str(real_dir), self.sha, str(self.tmp / "out")], base_env),
            (["/proc/version", self.sha, str(self.tmp / "out")], base_env),
            ([str(self.tmp / ".." / self.tmp.name / "d.img"), self.sha, str(self.tmp / "out")], base_env),
            ([str(self.img), self.sha, str(sym_dir)], base_env),
            ([str(self.img), self.sha, "/dev/null"], base_env),
            ([str(self.img), self.sha, str(self.tmp / "out")], {**base_env, "WCOS_KVM_DEVICE": str(sym_kvm)}),
            ([str(self.img), self.sha, str(self.tmp / "out")], {**base_env, "WCOS_TEST_DISPLAY": "bad\nline"}),
        ]
        for args, env in cases:
            with self.subTest(args=args):
                r = _run_sh(DESKTOP_REF, args, env=env)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)


class CiLocalBoundaryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_refuses_bad_options_paths_and_refs_with_exit_2(self):
        real_file = self.tmp / "x.bundle"
        real_file.write_bytes(b"bundle")
        sym_file = self.tmp / "sym.bundle"
        sym_file.symlink_to(real_file)
        fifo = self.tmp / "b.fifo"
        os.mkfifo(fifo)

        cases = [
            ["run", "--engine"],
            ["run", "--engine", "evil"],
            ["run", "--fuzz-seconds", "0"],
            ["run", "--fuzz-seconds", "86401"],
            ["run", "--fuzz-seconds", "abc"],
            ["run", "--out", "/proc/self"],
            ["run", "--out", str(self.tmp / ".." / "out")],
            ["run", "--kernel-cache", str(fifo)],
            ["run", "--base", "--evil-flag"],
            ["bundle", "HEAD", "extra"],
            ["bundle", "--evil-flag"],
            ["pc-job", "--bundle"],
            ["pc-job", "--bundle", str(sym_file), "--sha", "abcdef123456"],
            ["pc-job", "--bundle", str(fifo), "--sha", "abcdef123456"],
            ["pc-job", "--bundle", str(real_file), "--sha", "../evil"],
            ["pc-job", "--bundle", str(real_file), "--sha", "abcdef123456", "--stage", "/dev/null"],
            ["fetch"],
            ["fetch", "a", "b"],
            ["fetch", str(sym_file)],
            ["fetch", "/proc/version"],
        ]
        for args in cases:
            with self.subTest(args=args):
                r = _run_sh(CI_LOCAL, args)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

    def test_fetch_refuses_symlink_and_traversal_tarballs(self):
        sha12 = "deadbeef1234"
        # 1. Symlink member
        t_sym = self.tmp / "sym.tar.gz"
        with tarfile.open(t_sym, "w:gz") as tf:
            ti = tarfile.TarInfo(f"ci-local-{sha12}/summary.txt")
            ti.type = tarfile.SYMTYPE
            ti.linkname = "/etc/passwd"
            tf.addfile(ti)
        r = _run_sh(CI_LOCAL, ["fetch", str(t_sym)])
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("refusing non-regular", r.stderr)

        # 2. Parent traversal member
        t_trav = self.tmp / "trav.tar.gz"
        with tarfile.open(t_trav, "w:gz") as tf:
            ti0 = tarfile.TarInfo(f"ci-local-{sha12}/summary.txt")
            data = b"ci-local: PASS deadbeef1234\n"
            ti0.size = len(data)
            tf.addfile(ti0, io.BytesIO(data))
            ti1 = tarfile.TarInfo(f"ci-local-{sha12}/../../escape.txt")
            ti1.size = 4
            tf.addfile(ti1, io.BytesIO(b"evil"))
        r = _run_sh(CI_LOCAL, ["fetch", str(t_trav)])
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("parent traversal", r.stderr)

    def test_zero_network_imports(self):
        for target in (pathlib.Path(__file__), SHELL_LIVE):
            tree = ast.parse(target.read_text(encoding="utf-8"), filename=str(target))
            roots = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for a in node.names:
                        roots.add(a.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    roots.add(node.module.split(".")[0])
            self.assertEqual(roots & FORBIDDEN_NET_MODULES, set(), f"{target} imported network modules")


if __name__ == "__main__":
    unittest.main()
