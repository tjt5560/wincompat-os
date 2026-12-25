#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only boundary contract tests for testing/ci/{fuzz.sh,fuzz_tools.sh,
python_fuzz.sh,tsan.sh,container/run-job.sh}.

Verifies fail-closed path/symlink/ancestor/FIFO/virtual-FS validation, strict
CLI/environment numeric & identifier bounds (exit 2), 0700/0600 temp-dir and
cleanup-trap hardening, and zero-network execution.
"""

from __future__ import annotations

import ast
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
FUZZ_SH = REPO_ROOT / "testing/ci/fuzz.sh"
FUZZ_TOOLS_SH = REPO_ROOT / "testing/ci/fuzz_tools.sh"
PYTHON_FUZZ_SH = REPO_ROOT / "testing/ci/python_fuzz.sh"
TSAN_SH = REPO_ROOT / "testing/ci/tsan.sh"
RUN_JOB_SH = REPO_ROOT / "testing/ci/container/run-job.sh"

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "urllib3",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "socket",
        "ftplib",
        "smtplib",
        "ssl",
        "xmlrpc",
    }
)


def _run_sh(
    script: Path,
    args: list[str],
    *,
    env_overrides: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    for k in (
        "FUZZ_SECONDS",
        "FUZZ_ARTIFACT_DIR",
        "WCOS_FUZZ_VENV",
        "PYFUZZ_SECONDS",
        "PYFUZZ_UNIT_TIMEOUT",
        "TSAN_OUT",
        "CC_TSAN",
        "WCOS_CI_STEPS",
        "BASE",
        "WCOS_REQUIRE_DBUS",
    ):
        env.pop(k, None)
    if env_overrides:
        env.update(env_overrides)
    return subprocess.run(
        ["bash", str(script), *args],
        cwd=str(cwd or REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


class TestFuzzTsanAndContainerRunJobBoundaryContract(unittest.TestCase):
    def test_all_five_scripts_are_executable_and_pass_bash_n(self) -> None:
        for script in (FUZZ_SH, FUZZ_TOOLS_SH, PYTHON_FUZZ_SH, TSAN_SH, RUN_JOB_SH):
            self.assertTrue(script.is_file(), f"missing {script}")
            self.assertTrue(os.stat(script).st_mode & stat.S_IXUSR, f"not executable: {script}")
            chk = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(chk.returncode, 0, f"bash -n failed on {script}: {chk.stderr}")

    def test_fuzz_sh_rejects_bad_args_bounds_and_unsafe_artifact_dirs(self) -> None:
        self.assertEqual(_run_sh(FUZZ_SH, ["1", "extra"]).returncode, 2)
        self.assertEqual(_run_sh(FUZZ_SH, ["abc"]).returncode, 2)
        self.assertEqual(_run_sh(FUZZ_SH, ["86401"]).returncode, 2)
        self.assertEqual(_run_sh(FUZZ_SH, ["1"], env_overrides={"FUZZ_ARTIFACT_DIR": ""}).returncode, 2)
        self.assertEqual(_run_sh(FUZZ_SH, ["1"], env_overrides={"FUZZ_ARTIFACT_DIR": "/proc/fuzz"}).returncode, 2)
        self.assertEqual(_run_sh(FUZZ_SH, ["1"], env_overrides={"FUZZ_ARTIFACT_DIR": "/tmp/../etc/fuzz"}).returncode, 2)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            fifo = root / "pipe"
            os.mkfifo(fifo)
            reg = root / "plain.txt"
            reg.write_text("x", encoding="utf-8")

            for bad in (sym_dir, sym_dir / "nested", fifo, reg):
                res = _run_sh(FUZZ_SH, ["1"], env_overrides={"FUZZ_ARTIFACT_DIR": str(bad)})
                self.assertEqual(res.returncode, 2, f"expected exit 2 for {bad}: {res.stdout} {res.stderr}")

        src = FUZZ_SH.read_text(encoding="utf-8")
        self.assertIn("umask 077", src)
        self.assertIn("trap cleanup EXIT INT TERM", src)
        self.assertIn("head -c 16777216", src)

    def test_fuzz_tools_sh_rejects_bad_args_and_unsafe_venv_paths(self) -> None:
        res_bad = _run_sh(FUZZ_TOOLS_SH, ["--bogus"])
        self.assertEqual(res_bad.returncode, 2)
        self.assertIn("usage:", res_bad.stderr)
        self.assertEqual(_run_sh(FUZZ_TOOLS_SH, ["--check", "extra"]).returncode, 2)

        for bad in ("", "/dev/venv", "/sys/venv", "/tmp/../venv"):
            res = _run_sh(FUZZ_TOOLS_SH, ["--check"], env_overrides={"WCOS_FUZZ_VENV": bad})
            self.assertEqual(res.returncode, 2, f"expected exit 2 for {bad!r}: {res.stderr}")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            fifo = root / "pipe"
            os.mkfifo(fifo)
            reg = root / "file"
            reg.write_text("x", encoding="utf-8")

            for bad in (sym_dir, sym_dir / "venv", fifo, reg):
                res = _run_sh(FUZZ_TOOLS_SH, ["--check"], env_overrides={"WCOS_FUZZ_VENV": str(bad)})
                self.assertEqual(res.returncode, 2, f"expected exit 2 for {bad}: {res.stderr}")

            missing = _run_sh(FUZZ_TOOLS_SH, ["--check"], env_overrides={"WCOS_FUZZ_VENV": str(root / "missing")})
            self.assertEqual(missing.returncode, 77)
            self.assertIn("SKIP: fuzz-tools:", missing.stdout)

    def test_python_fuzz_sh_rejects_bad_args_bounds_and_unsafe_venv_paths(self) -> None:
        self.assertEqual(_run_sh(PYTHON_FUZZ_SH, ["1", "extra"]).returncode, 2)
        self.assertEqual(_run_sh(PYTHON_FUZZ_SH, ["not-int"]).returncode, 2)
        self.assertEqual(_run_sh(PYTHON_FUZZ_SH, ["86401"]).returncode, 2)
        self.assertEqual(_run_sh(PYTHON_FUZZ_SH, ["1"], env_overrides={"PYFUZZ_UNIT_TIMEOUT": "0"}).returncode, 2)
        self.assertEqual(_run_sh(PYTHON_FUZZ_SH, ["1"], env_overrides={"PYFUZZ_UNIT_TIMEOUT": "3601"}).returncode, 2)
        self.assertEqual(_run_sh(PYTHON_FUZZ_SH, ["1"], env_overrides={"WCOS_FUZZ_VENV": "/proc/venv"}).returncode, 2)
        self.assertEqual(_run_sh(PYTHON_FUZZ_SH, ["1"], env_overrides={"WCOS_FUZZ_VENV": "/tmp/../venv"}).returncode, 2)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            fifo = root / "pipe"
            os.mkfifo(fifo)
            reg = root / "file"
            reg.write_text("x", encoding="utf-8")

            for bad in (sym_dir, sym_dir / "venv", fifo, reg):
                res = _run_sh(PYTHON_FUZZ_SH, ["1"], env_overrides={"WCOS_FUZZ_VENV": str(bad)})
                self.assertEqual(res.returncode, 2, f"expected exit 2 for {bad}: {res.stderr}")

            missing = _run_sh(PYTHON_FUZZ_SH, ["1"], env_overrides={"WCOS_FUZZ_VENV": str(root / "missing")})
            self.assertEqual(missing.returncode, 77)
            self.assertIn("SKIP: python-fuzz:", missing.stdout)

        src = PYTHON_FUZZ_SH.read_text(encoding="utf-8")
        self.assertIn("umask 077", src)
        self.assertIn('trap \'rm -rf "$ARTIFACTS"\' EXIT INT TERM', src)
        self.assertIn("head -c 16777216", src)

    def test_tsan_sh_rejects_bad_args_unsafe_out_and_unsafe_cc(self) -> None:
        res_bad = _run_sh(TSAN_SH, ["--bogus"])
        self.assertEqual(res_bad.returncode, 2)
        self.assertIn("usage:", res_bad.stderr)
        self.assertEqual(_run_sh(TSAN_SH, ["--probe", "extra"]).returncode, 2)

        for bad_cc in ("gcc;id", "clang --bad", "-clang", "/proc/cc", "/tmp/../bin/cc"):
            res = _run_sh(TSAN_SH, ["--probe"], env_overrides={"CC_TSAN": bad_cc})
            self.assertEqual(res.returncode, 2, f"expected exit 2 for CC_TSAN={bad_cc!r}: {res.stderr}")

        for bad_out in ("", "/proc/tsan", "/dev/tsan", "/tmp/../tsan"):
            res = _run_sh(TSAN_SH, ["--probe"], env_overrides={"TSAN_OUT": bad_out})
            self.assertEqual(res.returncode, 2, f"expected exit 2 for TSAN_OUT={bad_out!r}: {res.stderr}")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            fifo = root / "pipe"
            os.mkfifo(fifo)
            reg = root / "file"
            reg.write_text("x", encoding="utf-8")

            for bad in (sym_dir, sym_dir / "out", fifo, reg):
                res = _run_sh(TSAN_SH, ["--probe"], env_overrides={"TSAN_OUT": str(bad)})
                self.assertEqual(res.returncode, 2, f"expected exit 2 for TSAN_OUT={bad}: {res.stderr}")

            sym_cc = root / "cc-link"
            sym_cc.symlink_to("/bin/true")
            res_cc = _run_sh(TSAN_SH, ["--probe"], env_overrides={"CC_TSAN": str(sym_cc), "TSAN_OUT": str(real_dir)})
            self.assertEqual(res_cc.returncode, 2)

            probe = _run_sh(TSAN_SH, ["--probe"], env_overrides={"TSAN_OUT": str(real_dir)})
            self.assertIn(probe.returncode, (0, 77), probe.stdout + probe.stderr)

        src = TSAN_SH.read_text(encoding="utf-8")
        self.assertIn("umask 077", src)
        self.assertIn("trap cleanup EXIT INT TERM", src)

    def test_run_job_sh_rejects_bad_args_cwd_and_unsafe_env_inputs(self) -> None:
        self.assertEqual(_run_sh(RUN_JOB_SH, []).returncode, 2)
        self.assertEqual(_run_sh(RUN_JOB_SH, ["unknown-job"]).returncode, 2)
        self.assertEqual(_run_sh(RUN_JOB_SH, ["tsan", "extra"]).returncode, 2)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self.assertEqual(_run_sh(RUN_JOB_SH, ["tsan"], cwd=root).returncode, 2)

            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            fifo = root / "steps.fifo"
            os.mkfifo(fifo)

            for bad_steps in (
                "/proc/self/cmdline",
                "/tmp/../steps.tsv",
                str(sym_dir / "steps.tsv"),
                str(fifo),
                str(real_dir),
            ):
                res = _run_sh(RUN_JOB_SH, ["tsan"], env_overrides={"WCOS_CI_STEPS": bad_steps})
                self.assertEqual(res.returncode, 2, f"expected exit 2 for WCOS_CI_STEPS={bad_steps}: {res.stderr}")

        for bad_fuzz in ("abc", "86401"):
            self.assertEqual(_run_sh(RUN_JOB_SH, ["fuzz"], env_overrides={"FUZZ_SECONDS": bad_fuzz}).returncode, 2)

        for bad_base in ("-bad", "main..HEAD", "bad ref", "a;id", "a" * 129):
            self.assertEqual(
                _run_sh(RUN_JOB_SH, ["change-gate"], env_overrides={"BASE": bad_base}).returncode,
                2,
                f"expected exit 2 for BASE={bad_base!r}",
            )

        self.assertEqual(
            _run_sh(RUN_JOB_SH, ["build-test"], env_overrides={"WCOS_REQUIRE_DBUS": "2"}).returncode,
            2,
        )

        src = RUN_JOB_SH.read_text(encoding="utf-8")
        self.assertIn("trap cleanup_tmpdirs EXIT INT TERM", src)
        self.assertIn("-le 65536", src)
        self.assertIn("umask 077", src)

    def test_zero_network_imports(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=str(Path(__file__)))
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name.split(".", 1)[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".", 1)[0])
        self.assertEqual(roots & FORBIDDEN_NET_MODULES, set())


if __name__ == "__main__":
    unittest.main()
