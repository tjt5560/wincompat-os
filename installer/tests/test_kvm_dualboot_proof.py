#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host unit tests for installer/kvm_dualboot_proof.py."""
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
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from installer import kvm_dualboot_proof as kdp  # noqa: E402
from testing.phase5 import check_phase5_exits as cpe  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket",
        "ssl",
        "http",
        "urllib",
        "ftplib",
        "smtplib",
        "imaplib",
        "poplib",
        "xmlrpc",
        "requests",
        "httpx",
        "aiohttp",
    }
)


class TestKvmDualbootProof(unittest.TestCase):
    def test_dry_run_emits_valid_phase5_evidence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-kdp-test-") as td:
            ev_dir = Path(td) / "evidence"
            cp = subprocess.run(
                [sys.executable, str(REPO_ROOT / "installer" / "kvm_dualboot_proof.py"), "--dry-run", "--evidence-dir", str(ev_dir)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(cp.returncode, 0, msg=cp.stdout + cp.stderr)
            self.assertIn("KVM-DUALBOOT-PROOF (dry-run): PASS", cp.stdout)

            for fname in (
                "timed_install.json",
                "dual_boot_runs.json",
                "offline_firstboot.json",
                "power_loss_recovery.json",
                "kvm_dualboot_summary.json",
            ):
                p = ev_dir / fname
                self.assertTrue(p.is_file(), f"missing {fname}")
                mode = stat.S_IMODE(os.lstat(p).st_mode)
                self.assertEqual(mode, 0o600, f"{fname} must be mode 0600")

            # Cross-verify emitted JSONs directly against check_phase5_exits.py evaluators.
            e1 = cpe.eval_exit1_evidence(json.loads((ev_dir / "timed_install.json").read_text("utf-8")))
            e2 = cpe.eval_exit2_evidence(json.loads((ev_dir / "dual_boot_runs.json").read_text("utf-8")))
            e3 = cpe.eval_exit3_evidence(json.loads((ev_dir / "offline_firstboot.json").read_text("utf-8")))
            e5 = cpe.eval_exit5_evidence(json.loads((ev_dir / "power_loss_recovery.json").read_text("utf-8")))
            for res in (e1, e2, e3, e5):
                self.assertTrue(res["passed"], f"Exit {res['exit']} failed: {res['detail']}")

    def test_refuses_unsafe_paths_fail_closed(self) -> None:
        for bad in (Path("/dev/null"), Path("/proc/self/cmdline"), Path("/sys/kernel")):
            with self.assertRaises(kdp.ProofError):
                kdp.run_dry_run_proof(bad)

        with tempfile.TemporaryDirectory(prefix="wcos-kdp-unsafe-") as td:
            tdp = Path(td)
            real_dir = tdp / "real"
            real_dir.mkdir()
            sym = tdp / "sym"
            sym.symlink_to(real_dir)
            with self.assertRaises(kdp.ProofError):
                kdp.run_dry_run_proof(sym)

            fifo = tdp / "pipe"
            os.mkfifo(fifo)
            with self.assertRaises(kdp.ProofError):
                kdp.write_json_atomic(fifo, {"ok": True})

    def test_zero_network_imports_ast(self) -> None:
        src = (REPO_ROOT / "installer" / "kvm_dualboot_proof.py").read_text("utf-8")
        tree = ast.parse(src)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        overlap = imported & FORBIDDEN_NET_MODULES
        self.assertFalse(overlap, f"forbidden network imports found: {sorted(overlap)}")


if __name__ == "__main__":
    unittest.main()
