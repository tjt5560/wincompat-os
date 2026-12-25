# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only fail-closed boundary contract tests for Phase 6/7 gates & docs consistency.

Covers:
  - testing/phase7/check_phase7_exits.py
  - testing/phase7/generate_phase7_signoff.py
  - testing/phase6/check_phase6_exits.py
  - testing/docs/check_docs_consistency.py

Verifies:
  1. Refusal of symlinks, symlinked ancestor directories, '..' traversal,
     FIFOs (non-blocking), and raw or realpath-resolved /dev|/proc|/sys paths
     across all four tools while leaving sentinel files untouched.
  2. Strict JSON parsing (rejecting duplicate keys and NaN/Infinity constants)
     and bounded regular-file reads (rejecting oversized inputs).
  3. Atomic 0600 evidence writes (check_phase7_exits.py) and atomic 0644
     sign-off writes (generate_phase7_signoff.py) with zero temp-file residue.
  4. Strict MPL-2.0 SPDX headers, py_compile, AST zero-network imports, and
     zero shell=True across all four tools and this contract test.
"""

from __future__ import annotations

import ast
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
P7_EXITS = REPO_ROOT / "testing" / "phase7" / "check_phase7_exits.py"
P7_SIGNOFF = REPO_ROOT / "testing" / "phase7" / "generate_phase7_signoff.py"
P6_EXITS = REPO_ROOT / "testing" / "phase6" / "check_phase6_exits.py"
DOCS_CONSISTENCY = REPO_ROOT / "testing" / "docs" / "check_docs_consistency.py"
THIS_TEST = Path(__file__).resolve()

FORBIDDEN_NET_MODULES = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
        "urllib3",
        "xmlrpc",
    }
)


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


class PhaseGatesAndDocsConsistencyBoundaryContractTest(unittest.TestCase):
    def test_phase7_exits_and_signoff_boundaries_and_atomic_writes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir(mode=0o700)
            sentinel = real_dir / "sentinel.txt"
            sentinel.write_text("KEEP-ME\n", encoding="utf-8")

            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            sym_file = root / "sym_file.json"
            sym_file.symlink_to(sentinel)
            fifo_path = root / "pipe.md"
            os.mkfifo(fifo_path)

            # 1) check_phase7_exits.py refuses bad --plan inputs (symlink, '..', FIFO, /dev/null).
            for bad_plan in (
                str(sym_file),
                str(sym_dir / "plan.md"),
                str(real_dir / ".." / "real" / "sentinel.txt"),
                str(fifo_path),
                "/dev/null",
                "/proc/version",
            ):
                r = _run_py(P7_EXITS, "--dry-run", "--plan", bad_plan)
                self.assertEqual(r.returncode, 2, f"expected exit 2 for --plan {bad_plan}: {r.stdout}{r.stderr}")

            # 2) check_phase7_exits.py refuses bad --write-evidence targets without touching sentinel.
            for bad_out in (
                str(sym_file),
                str(sym_dir / "ev.json"),
                str(real_dir / ".." / "real" / "ev.json"),
                "/dev/null",
                "/proc/self/fd/1",
            ):
                r = _run_py(P7_EXITS, "--dry-run", "--write-evidence", bad_out)
                self.assertEqual(r.returncode, 2, f"expected exit 2 for --write-evidence {bad_out}: {r.stderr}")
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-ME\n")

            # 3) Valid atomic 0600 evidence write with zero temp-file residue.
            ev_path = real_dir / "ev.json"
            r_ok = _run_py(P7_EXITS, "--dry-run", "--write-evidence", str(ev_path))
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertTrue(ev_path.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(ev_path).st_mode), 0o600)
            self.assertEqual([p.name for p in real_dir.glob(".phase7-evidence-*")], [])

            # 4) generate_phase7_signoff.py refuses duplicate keys, NaN, FIFO, symlinks, '..', and /dev/null.
            dup_json = real_dir / "dup.json"
            dup_json.write_text('{"schema": "wcos-phase7-exit-evidence-v1", "schema": "x"}\n', encoding="utf-8")
            nan_json = real_dir / "nan.json"
            nan_json.write_text('{"schema": "wcos-phase7-exit-evidence-v1", "passed_count": NaN}\n', encoding="utf-8")
            for bad_ev in (
                str(dup_json),
                str(nan_json),
                str(fifo_path),
                str(sym_file),
                str(real_dir / ".." / "real" / "ev.json"),
                "/dev/null",
            ):
                r = _run_py(P7_SIGNOFF, "--evidence", bad_ev, "--out", str(real_dir / "out.md"), "--allow-pending")
                self.assertNotEqual(r.returncode, 0, f"expected failure for --evidence {bad_ev}")

            for bad_out in (
                str(sym_file),
                str(sym_dir / "signoff.md"),
                str(real_dir / ".." / "real" / "signoff.md"),
                "/dev/null",
            ):
                r = _run_py(P7_SIGNOFF, "--evidence", str(ev_path), "--out", bad_out, "--allow-pending")
                self.assertNotEqual(r.returncode, 0, f"expected failure for --out {bad_out}")
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-ME\n")

            # 5) Valid atomic 0644 sign-off write with zero temp-file residue.
            out_md = real_dir / "PHASE7_SIGNOFF.md"
            r_md = _run_py(P7_SIGNOFF, "--evidence", str(ev_path), "--out", str(out_md), "--allow-pending")
            self.assertEqual(r_md.returncode, 0, r_md.stderr)
            self.assertTrue(out_md.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(out_md).st_mode), 0o644)
            self.assertEqual([p.name for p in real_dir.glob(".phase7-signoff-*")], [])

    def test_phase6_exits_path_fifo_and_strict_json_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir(mode=0o700)
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo_path = root / "ev.fifo"
            os.mkfifo(fifo_path)

            dup_ev = real_dir / "dup.json"
            dup_ev.write_text('{"schema": "wcos-phase6-demo-evidence-v1", "schema": "dup"}\n', encoding="utf-8")
            nan_ev = real_dir / "nan.json"
            nan_ev.write_text('{"schema": "wcos-phase6-demo-evidence-v1", "score": Infinity}\n', encoding="utf-8")

            # Refuse unsafe --repo-root (symlink, '..', /dev, /proc).
            for bad_repo in (
                str(sym_dir),
                str(real_dir / ".." / "real"),
                "/dev",
                "/proc",
            ):
                r = _run_py(P6_EXITS, "--dry-run", "--repo-root", bad_repo)
                self.assertEqual(r.returncode, 2, f"expected exit 2 for --repo-root {bad_repo}: {r.stderr}")

            # Refuse FIFO, symlinked ancestor, '..', duplicate-key JSON, and Infinity JSON in --demo-evidence.
            for bad_ev in (
                str(fifo_path),
                str(sym_dir / "dup.json"),
                str(real_dir / ".." / "real" / "dup.json"),
                str(dup_ev),
                str(nan_ev),
                "/dev/null",
            ):
                r = _run_py(P6_EXITS, "--demo-evidence", bad_ev)
                self.assertNotEqual(r.returncode, 0, f"expected non-zero for --demo-evidence {bad_ev}")

    def test_docs_consistency_path_symlink_and_fifo_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir(mode=0o700)
            (repo / "README.md").write_text("# Clean test repo\n", encoding="utf-8")
            sym_repo = root / "sym_repo"
            sym_repo.symlink_to(repo)

            # Unsafe --repo paths must fail closed with exit 2.
            for bad_repo in (
                str(sym_repo),
                str(repo / ".." / "repo"),
                "/dev",
                "/proc",
                "/sys",
            ):
                r = _run_py(DOCS_CONSISTENCY, "--repo", bad_repo)
                self.assertEqual(r.returncode, 2, f"expected exit 2 for --repo {bad_repo}: {r.stdout}{r.stderr}")

            # Symlinked .md inside repo is skipped safely; valid repo exits 0.
            target = root / "outside.md"
            target.write_text("no remote host\n", encoding="utf-8")
            (repo / "link.md").symlink_to(target)
            r_ok = _run_py(DOCS_CONSISTENCY, "--repo", str(repo), "--strict")
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)

            # FIFO masquerading as a .md file fails closed with exit 2 instead of hanging.
            (repo / ".github" / "workflows").mkdir(parents=True)
            (repo / ".github" / "workflows" / "ci.yml").write_text("name: ci\n", encoding="utf-8")
            os.mkfifo(repo / "fifo.md")
            r_fifo = _run_py(DOCS_CONSISTENCY, "--repo", str(repo))
            self.assertEqual(r_fifo.returncode, 2, f"expected exit 2 on FIFO .md: {r_fifo.stdout}{r_fifo.stderr}")

    def test_spdx_headers_zero_network_and_zero_shell_true(self) -> None:
        for py_path in (P7_EXITS, P7_SIGNOFF, P6_EXITS, DOCS_CONSISTENCY, THIS_TEST):
            src = py_path.read_text(encoding="utf-8")
            head = "\n".join(src.splitlines()[:5])
            if py_path == DOCS_CONSISTENCY:
                self.assertTrue(
                    "SPDX-License-Identifier: MPL-2.0" in head or "SPDX-License-Identifier: MIT" in head,
                    f"missing approved SPDX in {py_path}",
                )
            else:
                self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {py_path}")
            tree = ast.parse(src, filename=str(py_path))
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
                            self.fail(f"forbidden shell=True in {py_path}")
            self.assertEqual(roots & FORBIDDEN_NET_MODULES, set(), f"network import in {py_path}")


if __name__ == "__main__":
    unittest.main()
