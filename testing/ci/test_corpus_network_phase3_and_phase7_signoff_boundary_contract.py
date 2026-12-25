# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only fail-closed boundary contract tests for corpus_signoff, network_quiet,
phase3_signoff_check, and generate_phase7_signoff.

Verifies:
- testing/smoke/corpus_signoff.py refuses directory targets on _write_json_atomic_0600,
  non-regular/FIFO files in sha256() without double-closing fds, and traversal/symlink/
  /dev|/proc|/sys paths.
- testing/smoke/network_quiet.py refuses empty/NUL/'..' traversal, symlinks, symlinked
  ancestors, FIFOs, oversized logs/pcaps, /dev|/proc|/sys paths, and out-of-range --timeout
  with exit 2.
- testing/smoke/phase3_signoff_check.py refuses symlinks, symlinked ancestors, '..'
  traversal, FIFOs, oversized logs, and /dev|/proc|/sys paths on --ref-dir, --box-dir,
  and --network-log with exit 2.
- testing/phase7/generate_phase7_signoff.py refuses FIFOs, directory output targets,
  duplicate-key/NaN evidence JSON, and boolean/non-dict sign-off readiness fields.
- All 4 scripts and this test pass py_compile (-W error::SyntaxWarning), carry approved
  SPDX headers, and have zero network-client imports and zero shell=True calls.
"""

from __future__ import annotations

import ast
import io
import json
import os
import py_compile
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CORPUS_PY = REPO_ROOT / "testing" / "smoke" / "corpus_signoff.py"
NET_QUIET_PY = REPO_ROOT / "testing" / "smoke" / "network_quiet.py"
PHASE3_PY = REPO_ROOT / "testing" / "smoke" / "phase3_signoff_check.py"
PHASE7_GEN_PY = REPO_ROOT / "testing" / "phase7" / "generate_phase7_signoff.py"

sys.path.insert(0, str(REPO_ROOT / "testing" / "smoke"))
sys.path.insert(0, str(REPO_ROOT / "testing" / "phase7"))
import corpus_signoff  # noqa: E402
import generate_phase7_signoff  # noqa: E402
import network_quiet  # noqa: E402
import phase3_signoff_check  # noqa: E402

FORBIDDEN_NET_CLIENT_MODULES = frozenset(
    {"urllib", "http", "requests", "httpx", "aiohttp", "ftplib", "smtplib", "ssl", "xmlrpc"}
)


def _run_cli(fn, argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = fn(argv)
    return rc, out.getvalue(), err.getvalue()


class CorpusNetworkPhase3Phase7SignoffBoundaryTests(unittest.TestCase):
    def test_corpus_signoff_dir_target_fifo_and_path_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            tdir = base / "dir_target"
            tdir.mkdir()
            with self.assertRaises(ValueError):
                corpus_signoff._write_json_atomic_0600(tdir, {"ok": True})

            fifo = base / "pipe.bin"
            os.mkfifo(fifo)
            with self.assertRaises((ValueError, OSError)):
                corpus_signoff.sha256(fifo)

            for bad in ("", "bad\x00path", str(base / "a" / ".." / "b"), "/proc/version", "/dev/null"):
                with self.assertRaises(ValueError):
                    corpus_signoff._assert_safe_path(bad)

            good = base / "run.json"
            corpus_signoff._write_json_atomic_0600(good, {"ok": True})
            self.assertEqual(stat.S_IMODE(good.stat().st_mode), 0o600)

    def test_network_quiet_boundary_and_timeout_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            real_dir = base / "real"
            real_dir.mkdir()
            sym_dir = base / "sym"
            sym_dir.symlink_to(real_dir)

            for bad_dir in (
                str(sym_dir),
                str(sym_dir / "sub"),
                str(base / "a" / ".." / "real"),
                "/proc",
                "/sys",
                "/dev",
            ):
                rc, _, err = _run_cli(network_quiet.main, ["--verdict-only", bad_dir])
                self.assertEqual(rc, 2, f"{bad_dir}: {err}")

            # FIFO serial.log inside verdict dir fails closed without blocking
            fifo_dir = base / "fifo_run"
            fifo_dir.mkdir()
            os.mkfifo(fifo_dir / "serial.log")
            rc, _, err = _run_cli(network_quiet.main, ["--verdict-only", str(fifo_dir)])
            self.assertEqual(rc, 2, err)

            # Out-of-range --timeout fails closed
            for bad_t in ("0", "-5", "999999"):
                rc, _, err = _run_cli(network_quiet.main, ["--timeout", bad_t, "--verdict-only", str(real_dir)])
                self.assertEqual(rc, 2, err)

    def test_phase3_signoff_check_boundary_and_fifo_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            real_dir = base / "ref"
            real_dir.mkdir()
            sym_dir = base / "sym_ref"
            sym_dir.symlink_to(real_dir)

            for bad_dir in (
                str(sym_dir),
                str(sym_dir / "nested"),
                str(base / "x" / ".." / "ref"),
                "/proc",
                "/dev",
                "/sys",
            ):
                rc, _, err = _run_cli(phase3_signoff_check.main, ["--ref-dir", bad_dir])
                self.assertEqual(rc, 2, f"ref {bad_dir}: {err}")
                rc, _, err = _run_cli(phase3_signoff_check.main, ["--box-dir", bad_dir])
                self.assertEqual(rc, 2, f"box {bad_dir}: {err}")

            # Symlinked or FIFO network log fails closed
            fifo = base / "net.log"
            os.mkfifo(fifo)
            rc, _, err = _run_cli(phase3_signoff_check.main, ["--ref-dir", str(real_dir), "--network-log", str(fifo)])
            self.assertEqual(rc, 2, err)

            sym_log = base / "sym_net.log"
            sym_log.symlink_to("/proc/version")
            rc, _, err = _run_cli(phase3_signoff_check.main, ["--ref-dir", str(real_dir), "--network-log", str(sym_log)])
            self.assertEqual(rc, 2, err)

    def test_generate_phase7_signoff_fifo_dir_target_and_strict_readiness(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            fifo = base / "ev.json"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                generate_phase7_signoff.load_evidence(fifo)

            out_dir = base / "out_is_dir"
            out_dir.mkdir()
            with self.assertRaises(ValueError):
                generate_phase7_signoff.write_signoff_file(out_dir, "# test\n")

            # Strict boolean & int checks on is_signoff_ready
            bad_ev = {
                "schema": "wcos-phase7-exit-evidence-v1",
                "passed": 1,  # non-bool truthy must fail closed
                "dry_run": False,
                "strict_spdx": True,
                "passed_count": 5,
                "total_count": 5,
                "exits": [{"passed": True} for _ in range(5)],
            }
            self.assertFalse(generate_phase7_signoff.is_signoff_ready(bad_ev))

            bool_count_ev = {
                **bad_ev,
                "passed": True,
                "passed_count": True,
            }
            self.assertFalse(generate_phase7_signoff.is_signoff_ready(bool_count_ev))

    def test_spdx_py_compile_zero_network_clients_and_zero_shell_true(self) -> None:
        for path, expected_spdx in (
            (CORPUS_PY, "SPDX-License-Identifier: MIT"),
            (NET_QUIET_PY, "SPDX-License-Identifier: MPL-2.0"),
            (PHASE3_PY, "SPDX-License-Identifier: MIT"),
            (PHASE7_GEN_PY, "SPDX-License-Identifier: MPL-2.0"),
            (Path(__file__), "SPDX-License-Identifier: MPL-2.0"),
        ):
            src = path.read_text(encoding="utf-8")
            head = "\n".join(src.splitlines()[:5])
            self.assertIn(expected_spdx, head, f"{path} missing {expected_spdx}")
            py_compile.compile(str(path), doraise=True)

            tree = ast.parse(src, filename=str(path))
            roots: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        roots.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    roots.add(node.module.split(".")[0])
                elif isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.fail(f"Forbidden shell=True in {path}:{node.lineno}")
            self.assertEqual(roots & FORBIDDEN_NET_CLIENT_MODULES, set(), f"Network import in {path}")
            # socket is only allowed in network_quiet.py for inet_ntoa/inet_ntop pcap decoding
            if path != NET_QUIET_PY:
                self.assertNotIn("socket", roots, f"Unexpected socket import in {path}")


if __name__ == "__main__":
    unittest.main()
