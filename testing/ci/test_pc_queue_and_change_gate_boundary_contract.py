# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only fail-closed boundary contract tests for pc_queue.py and check_change_ships_test.py.

Verifies:
- pc_queue.py refuses symlinked queue/manifest/out-dir/repo targets, symlinked parent
  directories, '..' traversal, raw & resolved /dev|/proc|/sys paths, symlinked lock
  files, flag-injected --rev values, duplicate-key/NaN/oversized manifests, and writes
  queue/manifest/result files atomically with 0600 permissions and zero temp residue.
- check_change_ships_test.py refuses flag-injected/malformed --base and --head refs
  (leading '-', '..', whitespace), symlinked or /dev|/proc|/sys repo roots, and fails
  closed with exit 2 on invalid git revisions.
- Both modules and this test pass py_compile (-W error::SyntaxWarning), carry approved
  SPDX headers (strict MPL-2.0 on pc_queue.py and this test; pre-existing MIT on
  check_change_ships_test.py), and have AST zero-network / zero-shell=True invariants.
"""

from __future__ import annotations

import ast
import hashlib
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
PC_QUEUE_PY = REPO_ROOT / "testing" / "ci" / "pc_queue.py"
CHANGE_GATE_PY = REPO_ROOT / "testing" / "ci" / "check_change_ships_test.py"

sys.path.insert(0, str(REPO_ROOT / "testing" / "ci"))
import check_change_ships_test as change_gate  # noqa: E402
import pc_queue  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "requests", "httpx", "aiohttp", "socket", "ftplib", "smtplib", "ssl", "xmlrpc"}
)

EMPTY_QUEUE = """# Queue

| Team | Job | Est. minutes | Start (America/Toronto) |
|---|---|---|---|
"""


def _run_pc_queue(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = pc_queue.main(argv)
    return rc, out.getvalue(), err.getvalue()


def _run_change_gate(argv: list[str], root: str | None = None) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = change_gate.main(argv, root=root)
    return rc, out.getvalue(), err.getvalue()


class PcQueueAndChangeGateBoundaryContractTests(unittest.TestCase):
    def test_pc_queue_refuses_symlinks_traversal_and_system_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            real_q = base / "QUEUE.md"
            real_q.write_text(EMPTY_QUEUE, encoding="utf-8")

            sym_q = base / "link-queue.md"
            sym_q.symlink_to(real_q)

            real_dir = base / "real_dir"
            real_dir.mkdir()
            (real_dir / "QUEUE.md").write_text(EMPTY_QUEUE, encoding="utf-8")
            sym_dir = base / "sym_dir"
            sym_dir.symlink_to(real_dir)

            sys_sym = base / "proc-link"
            sys_sym.symlink_to("/proc/version")

            for bad_q in (
                str(sym_q),
                str(sym_dir / "QUEUE.md"),
                str(base / "sub" / ".." / "QUEUE.md"),
                "/dev/null",
                "/proc/version",
                "/sys/kernel/notes",
                str(sys_sym),
            ):
                with self.subTest(bad_queue=bad_q):
                    rc, _, err = _run_pc_queue(["status", "--queue", bad_q])
                    self.assertEqual(rc, 2, err)
                    rc_c, _, err_c = _run_pc_queue(
                        ["claim", "--team", "Testing", "--job", "x", "--est-min", "5", "--queue", bad_q]
                    )
                    self.assertEqual(rc_c, 2, err_c)

            # Symlinked lock file in tempdir must fail closed
            key = hashlib.sha256(str(real_q.resolve()).encode()).hexdigest()[:16]
            lock_path = Path(tempfile.gettempdir()) / f"wcos-pc-queue-{key}.lock"
            lock_path.unlink(missing_ok=True)
            lock_path.symlink_to(base / "decoy.lock")
            try:
                rc, _, err = _run_pc_queue(
                    ["claim", "--team", "Testing", "--job", "x", "--est-min", "5", "--queue", str(real_q)]
                )
                self.assertEqual(rc, 2, err)
                self.assertIn("symlink", err.lower())
            finally:
                lock_path.unlink(missing_ok=True)

            # Sentinel queue file untouched
            self.assertEqual(real_q.read_text(encoding="utf-8"), EMPTY_QUEUE)

    def test_pc_queue_atomic_writes_and_malformed_manifest_and_rev_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            qpath = base / "QUEUE.md"
            qpath.write_text(EMPTY_QUEUE, encoding="utf-8")

            # Claim + release leaves zero temp files
            rc, _, err = _run_pc_queue(
                ["claim", "--team", "Testing", "--job", "smoke", "--est-min", "10", "--queue", str(qpath)]
            )
            self.assertEqual(rc, 0, err)
            rc, _, err = _run_pc_queue(["release", "--team", "Testing", "--queue", str(qpath)])
            self.assertEqual(rc, 0, err)
            self.assertEqual([p.name for p in base.iterdir()], ["QUEUE.md"])

            # Flag-injected --rev must fail closed
            rc, _, err = _run_pc_queue(
                ["prepare", "--team", "Testing", "--job", "x", "--rev=--all", "--out-dir", str(base / "out")]
            )
            self.assertEqual(rc, 2, err)

            # Duplicate-key, NaN, missing-team, and oversized manifests must fail closed
            for name, payload in (
                ("dup.json", '{"commit":"abc","commit":"def","short_sha":"abc","team":"t","job":"j"}'),
                ("nan.json", '{"commit":"abc","short_sha":"abc","team":"t","job":"j","n":NaN}'),
                ("missing_team.json", '{"commit":"abc","short_sha":"abc"}'),
            ):
                mp = base / name
                mp.write_text(payload, encoding="utf-8")
                rc, _, err = _run_pc_queue(["record", "--manifest", str(mp), "--status", "pass"])
                self.assertEqual(rc, 2, f"{name}: {err}")

            big = base / "big.json"
            big.write_text(" " * (pc_queue.MAX_TEXT_BYTES + 16), encoding="utf-8")
            rc, _, err = _run_pc_queue(["record", "--manifest", str(big), "--status", "pass"])
            self.assertEqual(rc, 2, err)

            # Valid manifest writes result.json atomically with 0600 mode and no leftover temp files
            good_dir = base / "good"
            good_dir.mkdir()
            good_m = good_dir / "job-manifest.json"
            good_m.write_text(
                json.dumps({"commit": "a" * 40, "short_sha": "a" * 12, "team": "testing", "job": "smoke"}),
                encoding="utf-8",
            )
            rc, _, err = _run_pc_queue(["record", "--manifest", str(good_m), "--status", "pass"])
            self.assertEqual(rc, 0, err)
            rpath = good_dir / "result.json"
            self.assertTrue(rpath.is_file())
            self.assertEqual(stat.S_IMODE(rpath.stat().st_mode), 0o600)
            self.assertEqual(sorted(p.name for p in good_dir.iterdir()), ["job-manifest.json", "result.json"])

    def test_change_gate_refuses_flag_injected_refs_and_unsafe_roots(self) -> None:
        for bad_argv in (
            ["--head=--all"],
            ["--base=--output=/tmp/x", "--head", "HEAD"],
            ["--head", "HEAD..HEAD~1"],
            ["--base", "nonexistent-ref-deadbeef", "--head", "HEAD"],
            ["--head", "bad ref with spaces"],
        ):
            with self.subTest(argv=bad_argv):
                rc, _, err = _run_change_gate(bad_argv, root=str(REPO_ROOT))
                self.assertEqual(rc, 2, err)

        with tempfile.TemporaryDirectory() as td:
            sym_root = Path(td) / "repo-link"
            sym_root.symlink_to(REPO_ROOT)
            for bad_root in (str(sym_root), "/proc", "/sys", "/dev", str(REPO_ROOT / "testing" / "..")):
                with self.subTest(root=bad_root):
                    rc, _, err = _run_change_gate(["--head", "HEAD"], root=bad_root)
                    self.assertEqual(rc, 2, err)

    def test_pc_queue_fifo_dir_target_cell_prune_and_change_gate_ancestor_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            # FIFO must fail closed immediately without blocking (O_NONBLOCK + S_ISREG)
            fifo = base / "pipe.md"
            os.mkfifo(fifo)
            rc, _, err = _run_pc_queue(["status", "--queue", str(fifo)])
            self.assertEqual(rc, 2, err)
            rc, _, err = _run_pc_queue(["record", "--manifest", str(fifo), "--status", "pass"])
            self.assertEqual(rc, 2, err)
            with self.assertRaises(ValueError):
                pc_queue.sha256_file(fifo)

            # Directory target refusal on _write_atomic_text
            target_dir = base / "target_dir"
            target_dir.mkdir()
            with self.assertRaises(ValueError):
                pc_queue._write_atomic_text(target_dir, "x", "test")

            # Unsafe --results-dir (traversal / symlink / /proc) refused in record
            good_m = base / "job-manifest.json"
            good_m.write_text(
                json.dumps({"commit": "a" * 40, "short_sha": "a" * 12, "team": "testing", "job": "smoke"}),
                encoding="utf-8",
            )
            sym_res = base / "sym_res"
            sym_res.symlink_to(target_dir)
            for bad_rdir in (str(sym_res), str(base / "x" / ".." / "y"), "/proc/self"):
                rc, _, err = _run_pc_queue(
                    ["record", "--manifest", str(good_m), "--status", "pass", "--results-dir", bad_rdir]
                )
                self.assertEqual(rc, 2, err)

            # sanitize_cell rejects NUL, control chars, and overlong values
            for bad_cell in ("team\x00bad", "team\x07bell", "x" * (pc_queue.MAX_CELL_LEN + 1)):
                with self.assertRaises(ValueError):
                    pc_queue.sanitize_cell(bad_cell, "team")

            # build_prune_command rejects bool days, out-of-range days, traversal, and /proc
            with self.assertRaises(ValueError):
                pc_queue.build_prune_command("$HOME/wcos-jobs", days=True)
            with self.assertRaises(ValueError):
                pc_queue.build_prune_command("$HOME/wcos-jobs", days=pc_queue.MAX_PRUNE_DAYS + 1)
            for bad_jdir in ("", "/proc", "/dev/shm", "/tmp/../etc", "bad\x00dir"):
                with self.assertRaises(ValueError):
                    pc_queue.build_prune_command(bad_jdir, days=7)

            # check_change_ships_test refuses symlinked ancestor root, non-directory root, and overlong/NUL refs
            real_parent = base / "real_parent"
            real_parent.mkdir()
            (real_parent / "repo").mkdir()
            sym_parent = base / "sym_parent"
            sym_parent.symlink_to(real_parent)
            not_a_dir = base / "plain.txt"
            not_a_dir.write_text("hi", encoding="utf-8")
            for bad_root in (str(sym_parent / "repo"), str(not_a_dir)):
                rc, _, err = _run_change_gate(["--head", "HEAD"], root=bad_root)
                self.assertEqual(rc, 2, err)
            for bad_ref in ("a" * (change_gate.MAX_GIT_REF_LEN + 1), "HEAD\x00bad", "HEAD\x1b"):
                rc, _, err = _run_change_gate(["--head", bad_ref], root=str(REPO_ROOT))
                self.assertEqual(rc, 2, err)

    def test_spdx_py_compile_zero_network_and_zero_shell_true(self) -> None:
        for path, expected_spdx in (
            (PC_QUEUE_PY, "SPDX-License-Identifier: MPL-2.0"),
            (CHANGE_GATE_PY, "SPDX-License-Identifier: MIT"),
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
            self.assertEqual(roots & FORBIDDEN_NET_MODULES, set(), f"Network import in {path}")


if __name__ == "__main__":
    unittest.main()
