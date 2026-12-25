#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 unit/contract tests for testing/ci/{fuzz_tools.sh,hypothesis_check.py,tsan.sh}
and testing/smoke/{data_partition_layout.py,data_partition_guest.py}.

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import contextlib
import io
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SMOKE_DIR = REPO_ROOT / "testing/smoke"

FORBIDDEN_NET_MODULES = {
    "urllib",
    "urllib3",
    "requests",
    "http",
    "httpx",
    "aiohttp",
    "socket",
    "ftplib",
    "smtplib",
    "ssl",
}


class TestCiFuzzTsanAndDataPartitionContract(unittest.TestCase):
    def test_fuzz_tools_sh_contract(self) -> None:
        script = REPO_ROOT / "testing/ci/fuzz_tools.sh"
        reqs = REPO_ROOT / "testing/ci/requirements-fuzz.txt"
        self.assertTrue(script.is_file())
        self.assertTrue(reqs.is_file())
        self.assertTrue(os.stat(script).st_mode & stat.S_IXUSR)

        chk = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
        self.assertEqual(chk.returncode, 0, chk.stderr)

        src = script.read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", src)
        self.assertIn("requirements-fuzz.txt", src)

        reqs_txt = reqs.read_text(encoding="utf-8")
        self.assertRegex(reqs_txt, r"(?m)^hypothesis==\S+")
        self.assertRegex(reqs_txt, r"(?m)^atheris==\S+")

        bad = subprocess.run([str(script), "--bogus"], capture_output=True, text=True, check=False)
        self.assertEqual(bad.returncode, 2)
        self.assertIn("usage:", bad.stderr)

        with tempfile.TemporaryDirectory() as td:
            env = os.environ.copy()
            env["WCOS_FUZZ_VENV"] = str(Path(td) / "missing-venv")
            missing = subprocess.run(
                [str(script), "--check"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(missing.returncode, 77)
            self.assertIn("SKIP: fuzz-tools:", missing.stdout)

    def test_hypothesis_check_py_contract(self) -> None:
        script = REPO_ROOT / "testing/ci/hypothesis_check.py"
        self.assertTrue(script.is_file())

        src = script.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(script))
        fn_names = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
        self.assertTrue({"roundtrip", "must_fail", "main"}.issubset(fn_names))
        self.assertTrue("sys.exit(77)" in src or "return 77" in src)
        self.assertIn("false property was not caught", src)
        self.assertIn("no examples generated", src)

        # Running with -S (no site-packages) exercises the fail-closed exit-77 path without network.
        res = subprocess.run(
            [sys.executable, "-S", str(script)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 77, res.stdout + res.stderr)
        self.assertIn("SKIP: hypothesis-check: hypothesis not installed", res.stdout)

    def test_tsan_sh_contract(self) -> None:
        script = REPO_ROOT / "testing/ci/tsan.sh"
        selftest = REPO_ROOT / "testing/ci/tsan_selftest.c"
        self.assertTrue(script.is_file())
        self.assertTrue(selftest.is_file())
        self.assertTrue(os.stat(script).st_mode & stat.S_IXUSR)

        chk = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
        self.assertEqual(chk.returncode, 0, chk.stderr)

        src = script.read_text(encoding="utf-8")
        for token in (
            "set -euo pipefail",
            'TSAN_OPTIONS="halt_on_error=1:exitcode=66:second_deadlock_stack=1"',
            "-fsanitize=thread",
            "tsan_selftest.c",
            "ThreadSanitizer: data race",
            "--probe",
        ):
            self.assertIn(token, src)

        st_src = selftest.read_text(encoding="utf-8")
        self.assertIn("clean", st_src)
        self.assertIn("race", st_src)

        with tempfile.TemporaryDirectory() as td:
            env = os.environ.copy()
            env["TSAN_OUT"] = td
            probe = subprocess.run(
                [str(script), "--probe"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertIn(probe.returncode, (0, 77), probe.stdout + probe.stderr)
            if probe.returncode == 0:
                self.assertIn("tsan: probe ok", probe.stdout)
            else:
                self.assertIn("tsan: SKIP", probe.stdout)

    def test_data_partition_layout_contract(self) -> None:
        if str(SMOKE_DIR) not in sys.path:
            sys.path.insert(0, str(SMOKE_DIR))
        import data_partition_layout as dlayout

        self.assertEqual(dlayout.MAX_IMAGE_MIB, 3072)
        self.assertEqual(dlayout.EXPECTED_ESP_MIB, 128)
        self.assertEqual(dlayout.EXPECTED_ROOT_MIB, 1920)
        self.assertEqual(dlayout.EXPECTED_DATA_MIB, 896)
        self.assertEqual(
            len({dlayout.ESP_UUID, dlayout.ROOT_UUID, dlayout.DATA_UUID, dlayout.ZERO_UUID}),
            4,
        )

        old_env = os.environ.pop("WCOS_DATA_IMAGE", None)
        try:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = dlayout.main([])
            self.assertEqual(rc, 77)
            self.assertIn("SKIP:", buf.getvalue())
        finally:
            if old_env is not None:
                os.environ["WCOS_DATA_IMAGE"] = old_env

        with tempfile.TemporaryDirectory() as td:
            missing_img = Path(td) / "no-such.img"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = dlayout.main(["--image", str(missing_img)])
            self.assertEqual(rc, 1)
            self.assertIn("DATA-LAYOUT: FAIL", buf.getvalue())

            tiny_img = Path(td) / "tiny.img"
            tiny_img.write_bytes(b"\x00" * 1024)
            problems, _info = dlayout.check_layout(tiny_img)
            self.assertTrue(any(p.startswith("GPT:") for p in problems), problems)

    def test_data_partition_guest_contract_and_zero_network_ast(self) -> None:
        if str(SMOKE_DIR) not in sys.path:
            sys.path.insert(0, str(SMOKE_DIR))
        import data_partition_guest as dguest

        self.assertEqual(len(dguest.REQUIRED_CASES), 14)
        self.assertEqual(len(dguest.OPTIONAL_GATE_CASES), 2)
        self.assertTrue(set(dguest.REQUIRED_CASES).isdisjoint(dguest.OPTIONAL_GATE_CASES))
        self.assertTrue(set(dguest.SCREENSHOT_CASES).issubset(dguest.REQUIRED_CASES))
        self.assertTrue(dguest.GUEST_SCRIPT.is_file())
        self.assertTrue(dguest.QEMU_RUNNER.is_file())

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = dguest.main(["--list"])
        self.assertEqual(rc, 0)
        self.assertIn("required: mounts", buf.getvalue())
        self.assertIn("optional-gate: gate-three-paths", buf.getvalue())

        old_env = os.environ.pop("WCOS_DATA_IMAGE", None)
        try:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = dguest.main([])
            self.assertEqual(rc, 77)
            self.assertIn("SKIP:", buf.getvalue())
        finally:
            if old_env is not None:
                os.environ["WCOS_DATA_IMAGE"] = old_env

        with tempfile.TemporaryDirectory() as td:
            stage_dir = Path(td) / "staged"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = dguest.main(["--stage-only", str(stage_dir), "--case", "mounts"])
            self.assertEqual(rc, 0)
            self.assertIn("STAGED: mounts", buf.getvalue())
            staged_files = [p for p in stage_dir.rglob("*") if p.is_file()]
            self.assertGreater(len(staged_files), 0)

        for py_path in (
            Path(__file__),
            REPO_ROOT / "testing/ci/hypothesis_check.py",
            REPO_ROOT / "testing/smoke/data_partition_layout.py",
            REPO_ROOT / "testing/smoke/data_partition_guest.py",
        ):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{py_path} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{py_path} imports from {node.module}")


if __name__ == "__main__":
    unittest.main()
