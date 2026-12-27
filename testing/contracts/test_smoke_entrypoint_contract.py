#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Parity between the Python smoke entry point and the Make targets."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


entry = load("wcos_run_smoke", ROOT / "testing/smoke/run_smoke.py")


def target(text: str, name: str) -> tuple[str, list[str]]:
    lines = text.splitlines()
    found = []
    for i, line in enumerate(lines):
        match = re.fullmatch(re.escape(name) + r":(?!=)\s*(.*)", line)
        if match:
            recipe = []
            for following in lines[i + 1:]:
                if following.startswith("\t"):
                    recipe.append(following[1:])
                elif following.startswith("#"):
                    continue
                else:
                    break
            found.append((match.group(1).strip(), recipe))
    if len(found) != 1:
        raise AssertionError(f"expected one Make target {name!r}, found {len(found)}")
    return found[0]


def variable(text: str, name: str, operator: str) -> str:
    values = re.findall(r"(?m)^" + re.escape(name) + r"\s*" + re.escape(operator) + r"\s*(.*?)\s*$", text)
    if len(values) != 1:
        raise AssertionError(f"expected one assignment {name} {operator}, found {len(values)}")
    return values[0]


def expand(value: str, variables: dict[str, str]) -> str:
    for _ in range(10):
        changed = re.sub(r"\$\(([A-Za-z_][A-Za-z0-9_]*)\)", lambda m: variables[m.group(1)], value)
        if changed == value:
            return value
        value = changed
    raise AssertionError("recursive Make variable expansion")


class SmokeEntrypointContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wcos-entrypoint-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.top = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.pe = (ROOT / "compat/peloader/Makefile").read_text(encoding="utf-8")

    def prepare_tree(self):
        variables = {
            "SRC": variable(self.pe, "SRC", "="),
            "HDR": variable(self.pe, "HDR", "="),
        }
        for name in (*variables["SRC"].split(), *variables["HDR"].split(), "src/main.c", "tests/test_pe.c"):
            path = self.root / "compat/peloader" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("/* fixture */\n", encoding="utf-8")

    def invoke(self, argv, make=None, fail_at=None, env=None):
        calls = []

        def fake_run(cmd, cwd):
            calls.append((list(cmd), Path(cwd)))
            if fail_at is not None and len(calls) == fail_at:
                return 3
            if "-o" in cmd:
                (Path(cwd) / cmd[cmd.index("-o") + 1]).write_bytes(b"binary")
            return 0

        environment = dict(os.environ)
        environment.pop("CC", None)
        environment.pop("CFLAGS", None)
        environment.update(env or {})
        with mock.patch.dict(os.environ, environment, clear=True), \
             mock.patch.object(entry.shutil, "which", side_effect=lambda name: make if name == "make" else None), \
             mock.patch.object(entry, "run", side_effect=fake_run), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = entry.main(argv, root=self.root)
        return code, calls

    def expected_builds(self):
        variables = {
            "CC": variable(self.pe, "CC", "?="),
            "CFLAGS": variable(self.pe, "CFLAGS", "?="),
            "SRC": variable(self.pe, "SRC", "="),
            "HDR": variable(self.pe, "HDR", "="),
            "B": variable(self.pe, "B", "="),
        }
        outputs, recipe = target(self.pe, "all")
        self.assertEqual(recipe, [])
        result = []
        raw_outputs = outputs.split()
        for raw in raw_outputs:
            deps, recipes = target(self.pe, raw)
            self.assertEqual(len(recipes), 1)
            output = expand(raw, variables)
            normal, _, order_only = deps.partition("|")
            result.append({
                "output": output,
                "deps": expand(normal, variables).split(),
                "order_only": expand(order_only, variables).split(),
                "cmd": shlex.split(expand(recipes[0].replace("$@", output), variables)),
            })
        return result

    def test_targets_match_top_level_makefile(self):
        self.assertEqual(target(self.top, "all"), ("", ["$(MAKE) -C compat/peloader all"]))
        make_targets = set(re.findall(r"(?m)^(smoke(?:-all)?):", self.top))
        self.assertEqual(set(entry.TARGETS), make_targets)
        self.assertEqual(entry.PELOADER, "compat/peloader")
        for name, tags in entry.TARGETS.items():
            with self.subTest(target=name):
                self.assertEqual(
                    target(self.top, name),
                    ("all", [f"python3 testing/smoke/smoke.py --tags {tags}"]),
                )

    def test_available_make_runs_requested_target(self):
        for name in entry.TARGETS:
            with self.subTest(target=name):
                code, calls = self.invoke([name], make="/fake/make")
                self.assertEqual(code, 0)
                self.assertEqual(calls, [(["/fake/make", name], self.root)])
        code, calls = self.invoke([])
        self.assertNotEqual(code, 0)  # empty fixture tree cannot be built
        self.assertEqual(calls, [])
        code, calls = self.invoke([], make="/fake/make")
        self.assertEqual((code, calls), (0, [(["/fake/make", "smoke"], self.root)]))

    def test_fallback_build_matches_peloader_makefile(self):
        expected = self.expected_builds()
        actual = [
            {"output": out, "deps": [*entry.SRC, extra, *entry.HDR]}
            for out, extra, _ in entry.BUILDS
        ]
        self.assertEqual(actual, [{"output": b["output"], "deps": b["deps"]} for b in expected])
        for b in expected:
            self.assertEqual(b["order_only"], ["build"])
        for name, tags in entry.TARGETS.items():
            with self.subTest(target=name):
                shutil.rmtree(self.root / "compat", ignore_errors=True)
                self.prepare_tree()
                code, calls = self.invoke([name])
                self.assertEqual(code, 0)
                base = self.root / "compat/peloader"
                self.assertEqual(
                    calls,
                    [(b["cmd"], base) for b in expected]
                    + [(["python3", "testing/smoke/smoke.py", "--tags", tags], self.root)],
                )

    def test_fallback_honors_compiler_environment(self):
        self.prepare_tree()
        code, calls = self.invoke(["smoke"], env={"CC": "custom-cc", "CFLAGS": "-O0 -g"})
        self.assertEqual(code, 0)
        for cmd, _ in calls[:2]:
            self.assertEqual(cmd[:3], ["custom-cc", "-O0", "-g"])

    def test_build_failure_stops_before_tests(self):
        for fail_at in (1, 2):
            with self.subTest(fail_at=fail_at):
                shutil.rmtree(self.root / "compat", ignore_errors=True)
                self.prepare_tree()
                code, calls = self.invoke(["smoke-all"], fail_at=fail_at)
                self.assertEqual(code, 3)
                self.assertEqual(len(calls), fail_at)
                self.assertFalse(any("testing/smoke/smoke.py" in cmd for cmd, _ in calls))
        code, calls = self.invoke(["smoke", "--only", "example"], make="/fake/make", fail_at=1)
        self.assertEqual(code, 3)
        self.assertEqual(calls, [(["/fake/make", "all"], self.root)])

    def test_missing_compiler_is_a_failure(self):
        self.prepare_tree()
        with mock.patch.dict(os.environ, {"CC": str(self.root / "no-such-compiler")}), \
             mock.patch.object(entry.shutil, "which", return_value=None), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertNotEqual(entry.main(["smoke"], root=self.root), 0)

    def test_filtered_runs_preserve_target_tags(self):
        for name, tags in entry.TARGETS.items():
            with self.subTest(target=name):
                code, calls = self.invoke([name, "--only", "example"], make="/fake/make")
                self.assertEqual(code, 0)
                self.assertEqual(calls, [
                    (["/fake/make", "all"], self.root),
                    (["python3", "testing/smoke/smoke.py", "--tags", tags, "--only", "example"], self.root),
                ])

    def test_multiple_filters_preserve_suite_entries(self):
        suite = self.root / "testing/smoke/suite.toml"
        suite.parent.mkdir(parents=True)
        suite.write_text(
            '[[test]]\nname = "one"\ncmd = "true"\ntags = ["fast"]\n\n'
            '[[test]]\nname = "two"\ncmd = "make test"\nrequires = ["make"]\ntags = ["fast"]\n\n'
            '[[test]]\nname = "three"\ncmd = "true"\ntags = ["slow"]\n',
            encoding="utf-8",
        )
        selected = tomllib.loads(entry.subset_suite(self.root, ["two", "one"]))["test"]
        original = tomllib.loads(suite.read_text(encoding="utf-8"))["test"]
        self.assertEqual(selected, original[:2])
        with self.assertRaises(ValueError):
            entry.subset_suite(self.root, ["one", "absent"])

    def test_make_dependent_tests_remain_skipped(self):
        with (ROOT / "testing/smoke/suite.toml").open("rb") as fh:
            tests = tomllib.load(fh)["test"]
        dependent = [
            t for t in tests
            if re.search(r"(?:^|[;&|]\s*)make(?:\s|$)", t["cmd"])
        ]
        self.assertTrue(dependent)
        smoke = load("wcos_smoke_for_entrypoint", ROOT / "testing/smoke/smoke.py")
        for t in dependent:
            with self.subTest(test=t["name"]):
                self.assertIn("make", t.get("requires", []))
                with mock.patch.object(smoke.shutil, "which", side_effect=lambda n: None if n == "make" else "/bin/" + n), \
                     mock.patch.object(smoke.subprocess, "Popen", side_effect=AssertionError("test must not run")):
                    result = smoke.run_test(dict(t), self.root)
                self.assertEqual(result["status"], "skip", json.dumps(result))
                self.assertIn("make", result["reason"])


    def test_cli_creates_private_files_for_child_processes(self):
        self.prepare_tree()
        script = self.root / "testing/smoke/run_smoke.py"
        script.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / "testing/smoke/run_smoke.py", script)
        (script.parent / "smoke.py").write_text(
            "import os\n"
            "from pathlib import Path\n"
            "Path('child-file').write_text('private')\n"
            "os.mkdir('child-dir')\n",
            encoding="utf-8",
        )
        bindir = self.root / "bin"
        bindir.mkdir()
        fake_make = bindir / "make"
        fake_make.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_make.chmod(0o755)
        env = dict(os.environ)
        env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
        env.pop("PYTHONPATH", None)
        result = subprocess.run(
            [sys.executable, "-B", str(script), "smoke", "--only", "example"],
            cwd=self.root, env=env, capture_output=True, text=True, timeout=30,
            preexec_fn=lambda: os.umask(0o022),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.root / "child-file").stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.root / "child-dir").stat().st_mode & 0o777, 0o700)

if __name__ == "__main__":
    unittest.main()
