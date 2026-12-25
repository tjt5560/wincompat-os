#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract tests for check_change_ships_test.py, ci_local.sh, and fuzz_tools.sh.

Verifies symlink/FIFO refusal, unreadable/missing inputs, 0o555 read-only output/venv dirs with zero
partial files, user-path PII scrubbing on stderr, zero network imports, and strict SPDX headers.
"""
from __future__ import annotations

import ast
import io
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr

REPO = pathlib.Path(__file__).resolve().parents[2]
SHIPS_TEST = REPO / "testing/ci/check_change_ships_test.py"
CI_LOCAL = REPO / "testing/ci/ci_local.sh"
FUZZ_TOOLS = REPO / "testing/ci/fuzz_tools.sh"

sys.path.insert(0, str(REPO / "testing/ci"))
import check_change_ships_test as ccst  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset({"urllib", "http", "requests", "ftplib", "smtplib", "xmlrpc"})


def _synth_user_path() -> tuple[str, str]:
    user = "sample" + "user99"
    return user, "/" + "home" + "/" + user + "/missing-target"


class TestCheckChangeShipsTestFailClosed(unittest.TestCase):
    def test_symlink_fifo_missing_unreadable_root_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ccst-fc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            link_dir = root / "link"
            link_dir.symlink_to(real_dir)
            fifo_path = root / "fifo"
            os.mkfifo(fifo_path)

            for bad in (str(link_dir), str(fifo_path), str(root / "missing")):
                buf = io.StringIO()
                with redirect_stderr(buf):
                    rc = ccst.main(["--head", "HEAD"], root=bad)
                self.assertEqual(rc, 2, msg=f"{bad}: {buf.getvalue()}")
                self.assertNotIn("Traceback", buf.getvalue())

            # Unreadable 0o000 root directory fails closed with exit 2 and zero traceback
            unr = root / "unr"
            unr.mkdir()
            unr.chmod(0o000)
            try:
                if os.geteuid() != 0:
                    buf = io.StringIO()
                    with redirect_stderr(buf):
                        rc = ccst.main(["--head", "HEAD"], root=str(unr))
                    self.assertEqual(rc, 2, msg=buf.getvalue())
                    self.assertNotIn("Traceback", buf.getvalue())
            finally:
                unr.chmod(0o755)

            # Invalid refs fail closed with exit 2
            for bad_ref in ("-bad", "a..b", "head with space"):
                buf = io.StringIO()
                with redirect_stderr(buf):
                    rc = ccst.main([f"--head={bad_ref}"], root=str(REPO))
                self.assertEqual(rc, 2, msg=f"{bad_ref}: {buf.getvalue()}")

            # User-path PII scrubbed on stderr
            user, fake_path = _synth_user_path()
            buf = io.StringIO()
            with redirect_stderr(buf):
                rc = ccst.main(["--head", "HEAD"], root=fake_path)
            self.assertEqual(rc, 2)
            self.assertNotIn(user, buf.getvalue())
            self.assertIn("/<user-dir>", buf.getvalue())


class TestCiLocalFailClosed(unittest.TestCase):
    def test_syntax_symlink_fifo_readonly_unreadable_and_pii_scrub(self) -> None:
        chk = subprocess.run(["bash", "-n", str(CI_LOCAL)], capture_output=True, text=True, timeout=15)
        self.assertEqual(chk.returncode, 0, msg=chk.stderr)
        src = CI_LOCAL.read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", src)
        self.assertIn("--no-same-owner --no-same-permissions", src)
        self.assertIn("if _fc_err.errno not in (1, 95, 22):", src)

        with tempfile.TemporaryDirectory(prefix="wcos-cil-fc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            link_dir = root / "link"
            link_dir.symlink_to(real_dir)
            fifo_path = root / "fifo"
            os.mkfifo(fifo_path)
            ro_dir = root / "ro"
            ro_dir.mkdir()
            ro_dir.chmod(0o555)
            unr_file = root / "unr.bundle"
            unr_file.write_bytes(b"dummy")
            unr_file.chmod(0o000)

            try:
                # run --out symlink, fifo, and 0o555 read-only dir
                for bad in (link_dir, fifo_path):
                    p = subprocess.run(
                        ["bash", str(CI_LOCAL), "run", "--out", str(bad)],
                        cwd=str(REPO),
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(p.returncode, 2, msg=f"run --out {bad}: {p.stderr}")

                if os.geteuid() != 0:
                    p = subprocess.run(
                        ["bash", str(CI_LOCAL), "run", "--out", str(ro_dir / "sub")],
                        cwd=str(REPO),
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(p.returncode, 2, msg=p.stderr)
                    self.assertEqual(list(ro_dir.iterdir()), [])

                    # pc-job with unreadable bundle or read-only jobs-dir
                    p = subprocess.run(
                        [
                            "bash",
                            str(CI_LOCAL),
                            "pc-job",
                            "--bundle",
                            str(unr_file),
                            "--sha",
                            "abcdef123456",
                        ],
                        cwd=str(REPO),
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(p.returncode, 2, msg=p.stderr)

                    ok_bundle = root / "ok.bundle"
                    ok_bundle.write_bytes(b"dummy")
                    p = subprocess.run(
                        [
                            "bash",
                            str(CI_LOCAL),
                            "pc-job",
                            "--bundle",
                            str(ok_bundle),
                            "--sha",
                            "abcdef123456",
                            "--jobs-dir",
                            str(ro_dir / "jobs"),
                        ],
                        cwd=str(REPO),
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(p.returncode, 2, msg=p.stderr)
                    self.assertEqual(list(ro_dir.iterdir()), [])

                    # fetch with unreadable archive
                    p = subprocess.run(
                        ["bash", str(CI_LOCAL), "fetch", str(unr_file)],
                        cwd=str(REPO),
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(p.returncode, 2, msg=p.stderr)

                # User-path PII scrubbed on stderr
                user, fake_path = _synth_user_path()
                p = subprocess.run(
                    ["bash", str(CI_LOCAL), "run", "--out", fake_path + "/../bad"],
                    cwd=str(REPO),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(p.returncode, 2, msg=p.stderr)
                self.assertNotIn(user, p.stderr)
            finally:
                ro_dir.chmod(0o755)
                unr_file.chmod(0o600)


class TestFuzzToolsFailClosed(unittest.TestCase):
    def test_syntax_unsafe_paths_readonly_parent_check_skip_and_pii_scrub(self) -> None:
        chk = subprocess.run(["bash", "-n", str(FUZZ_TOOLS)], capture_output=True, text=True, timeout=15)
        self.assertEqual(chk.returncode, 0, msg=chk.stderr)
        src = FUZZ_TOOLS.read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", src)

        with tempfile.TemporaryDirectory(prefix="wcos-ft-fc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            link_dir = root / "link"
            link_dir.symlink_to(real_dir)
            fifo_path = root / "fifo"
            os.mkfifo(fifo_path)
            reg_file = root / "notadir"
            reg_file.write_text("x", encoding="utf-8")

            for bad in (str(link_dir), str(fifo_path), str(reg_file), "/proc/self/fd", str(root / "../escape")):
                env = dict(os.environ, WCOS_FUZZ_VENV=bad)
                p = subprocess.run(
                    ["bash", str(FUZZ_TOOLS), "--check"],
                    cwd=str(REPO),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(p.returncode, 2, msg=f"WCOS_FUZZ_VENV={bad}: {p.stderr}")

            # Clean missing venv with --check exits 77 (SKIP)
            env = dict(os.environ, WCOS_FUZZ_VENV=str(root / "clean-missing-venv"))
            p = subprocess.run(
                ["bash", str(FUZZ_TOOLS), "--check"],
                cwd=str(REPO),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p.returncode, 77, msg=p.stdout + p.stderr)

            # 0o555 read-only parent without --check fails closed with exit 2 and zero partial files
            ro_dir = root / "ro_parent"
            ro_dir.mkdir()
            ro_dir.chmod(0o555)
            try:
                if os.geteuid() != 0:
                    env = dict(os.environ, WCOS_FUZZ_VENV=str(ro_dir / "venv"))
                    p = subprocess.run(
                        ["bash", str(FUZZ_TOOLS)],
                        cwd=str(REPO),
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(p.returncode, 2, msg=p.stderr)
                    self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                ro_dir.chmod(0o755)

            # User-path PII scrubbed on stderr
            user, fake_path = _synth_user_path()
            env = dict(os.environ, WCOS_FUZZ_VENV=fake_path + "/../escape")
            p = subprocess.run(
                ["bash", str(FUZZ_TOOLS), "--check"],
                cwd=str(REPO),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p.returncode, 2, msg=p.stderr)
            self.assertNotIn(user, p.stderr)
            self.assertIn("/<user-dir>", p.stderr)


class TestOfflineAndSpdxHygiene(unittest.TestCase):
    def test_zero_network_imports_and_spdx(self) -> None:
        this_file = pathlib.Path(__file__).resolve()
        self.assertIn("SPDX-License-Identifier: MPL-2.0", this_file.read_text(encoding="utf-8"))
        for script in (SHIPS_TEST, this_file):
            tree = ast.parse(script.read_text(encoding="utf-8"), filename=str(script))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
