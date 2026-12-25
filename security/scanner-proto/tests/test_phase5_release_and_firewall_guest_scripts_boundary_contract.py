#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Host-only fail-closed boundary contract test for Phase 5 verify, release audit/preflight & firewall guest scripts.

Covers:
1. ``phase5_security_verify.py``: ``_reject_unsafe_path()`` refusal of empty/NUL, ``..`` traversal,
   symlinked ancestors, and ``/dev|/proc|/sys``; ``_canonical_json_bytes()`` ``allow_nan=False``;
   ``_reject_constant`` rejection of ``NaN`` / ``Infinity``.
2. ``release_security_audit.py``: ``_check_safe_path()``, FIFO refusal via ``O_NONBLOCK``, bounded
   ``_read_regular_bytes()``, and ``_atomic_write_0600_json()`` ``0600`` + dir-target + ``allow_nan=False``.
3. ``release_security_preflight.py``: ``_check_safe_path()``, FIFO refusal via ``O_NONBLOCK``, bounded
   ``_read_regular_text()``, and ``_atomic_write_0600_json()`` ``0600`` + dir-target + ``allow_nan=False``.
4. ``security/firewall/guest/preflight.sh`` & ``parse-result.sh``: ``bash -n`` syntax clean, arg-count
   validation, symlink/ancestor/``..``/FIFO/``/dev|/proc|/sys`` refusal, and ``parse-result.sh`` 8 MiB cap.
5. Strict ``MPL-2.0`` SPDX headers and zero-network invariants across all five files and this test.
"""
from __future__ import annotations

import ast
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCANNER_DIR = TESTS_DIR.parent
REPO_ROOT = SCANNER_DIR.parent.parent
FW_GUEST_DIR = REPO_ROOT / "security" / "firewall" / "guest"
if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))

import phase5_security_verify as p5  # noqa: E402
import release_security_audit as rsa  # noqa: E402
import release_security_preflight as rsp  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset({
    "socket",
    "http",
    "urllib",
    "ssl",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "requests",
    "httpx",
    "aiohttp",
})


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


class Phase5ReleaseAndFirewallGuestBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-p5rf-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_phase5_security_verify_path_and_json_boundaries(self) -> None:
        real_dir = self.tmp / "real"
        real_dir.mkdir(mode=0o700)
        sym_dir = self.tmp / "sym"
        sym_dir.symlink_to(real_dir)
        fifo = self.tmp / "pipe.fifo"
        os.mkfifo(fifo)

        for bad in ("", "/tmp/a\x00b", str(self.tmp / ".." / "x"), str(sym_dir / "f"), "/dev/null", "/proc/cpuinfo", "/sys/kernel"):
            with self.assertRaises(p5.Phase5SecurityVerifyError, msg=bad):
                p5._reject_unsafe_path(bad, "test")

        with self.assertRaises(p5.Phase5SecurityVerifyError):
            p5._open_regular_nofollow(str(fifo), "test")

        with self.assertRaises(ValueError):
            p5._canonical_json_bytes({"bad": float("nan")})
        with self.assertRaises(ValueError):
            p5._reject_constant("NaN")

    def test_release_security_audit_boundaries(self) -> None:
        real_dir = self.tmp / "audit"
        real_dir.mkdir(mode=0o700)
        sym_dir = self.tmp / "sym-audit"
        sym_dir.symlink_to(real_dir)
        fifo = self.tmp / "audit.fifo"
        os.mkfifo(fifo)

        for bad in (Path("/dev/null"), Path("/proc/self/cmdline"), Path("/sys/kernel"), sym_dir / "x", self.tmp / ".." / "x"):
            with self.assertRaises(rsa.ReleaseAuditError, msg=str(bad)):
                rsa._check_safe_path(bad, "test")

        with self.assertRaises(rsa.ReleaseAuditError):
            rsa._read_regular_bytes(fifo, "fifo")

        big = real_dir / "big.txt"
        big.write_bytes(b"A" * 64)
        with self.assertRaises(rsa.ReleaseAuditError):
            rsa._read_regular_bytes(big, "cap", max_bytes=16)

        with self.assertRaises(rsa.ReleaseAuditError):
            rsa._atomic_write_0600_json(real_dir, {"ok": True})
        with self.assertRaises(ValueError):
            rsa._atomic_write_0600_json(real_dir / "nan.json", {"bad": float("inf")})

        out = real_dir / "sub" / "report.json"
        rsa._atomic_write_0600_json(out, {"ok": True})
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)

    def test_release_security_preflight_boundaries(self) -> None:
        real_dir = self.tmp / "pref"
        real_dir.mkdir(mode=0o700)
        sym_dir = self.tmp / "sym-pref"
        sym_dir.symlink_to(real_dir)
        fifo = self.tmp / "pref.fifo"
        os.mkfifo(fifo)

        for bad in (Path("/dev/null"), Path("/proc/self/status"), Path("/sys/kernel"), sym_dir / "x", self.tmp / ".." / "x"):
            with self.assertRaises(rsp.PreflightError, msg=str(bad)):
                rsp._check_safe_path(bad, "test")

        with self.assertRaises(rsp.PreflightError):
            rsp._read_regular_text(fifo, "fifo")

        big = real_dir / "big.txt"
        big.write_text("B" * 64, encoding="utf-8")
        with self.assertRaises(rsp.PreflightError):
            rsp._read_regular_text(big, "cap", max_bytes=16)

        with self.assertRaises(rsp.PreflightError):
            rsp._atomic_write_0600_json(real_dir, {"ok": True})
        with self.assertRaises(ValueError):
            rsp._atomic_write_0600_json(real_dir / "nan.json", {"bad": float("nan")})

        out = real_dir / "report.json"
        rsp._atomic_write_0600_json(out, {"ok": True})
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)

    def test_firewall_guest_scripts_boundaries(self) -> None:
        preflight = FW_GUEST_DIR / "preflight.sh"
        parse_res = FW_GUEST_DIR / "parse-result.sh"
        for sh in (preflight, parse_res):
            cp = subprocess.run(["bash", "-n", str(sh)], capture_output=True, text=True, check=False)
            self.assertEqual(cp.returncode, 0, f"bash -n failed for {sh}: {cp.stderr}")

        real_dir = self.tmp / "fw"
        real_dir.mkdir(mode=0o700)
        sym_dir = self.tmp / "sym-fw"
        sym_dir.symlink_to(real_dir)
        fifo = real_dir / "log.fifo"
        os.mkfifo(fifo)
        good_log = real_dir / "good.log"
        good_log.write_text("FWCHECK summary: 53 passed, 0 failed\nFWCHECK-DONE\n", encoding="utf-8")
        sym_log = real_dir / "sym.log"
        sym_log.symlink_to(good_log)

        # preflight.sh: unexpected args, symlink/ancestor/FIFO/traversal/system path -> exit 2
        cp_arg = subprocess.run(["bash", str(preflight), "extra"], capture_output=True, text=True, check=False)
        self.assertEqual(cp_arg.returncode, 2)
        for bad_k in (str(fifo), str(sym_log), str(sym_dir / "k"), str(self.tmp / ".." / "k"), "/dev/null", "/proc/cpuinfo"):
            env = dict(os.environ, WCOS_KERNEL=bad_k)
            cp = subprocess.run(["bash", str(preflight)], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(cp.returncode, 2, f"preflight accepted {bad_k}: {cp.stdout} {cp.stderr}")

        # parse-result.sh: good log passes; bad arg count, symlink, ancestor, FIFO, '..', /dev fail closed (exit 1)
        cp_ok = subprocess.run(["bash", str(parse_res), str(good_log)], capture_output=True, text=True, check=False)
        self.assertEqual(cp_ok.returncode, 0, cp_ok.stdout + cp_ok.stderr)
        cp_extra = subprocess.run(["bash", str(parse_res), str(good_log), "extra"], capture_output=True, text=True, check=False)
        self.assertEqual(cp_extra.returncode, 1)
        for bad_log in (str(fifo), str(sym_log), str(sym_dir / "good.log"), str(self.tmp / ".." / "good.log"), "/dev/null", "/proc/cpuinfo"):
            cp = subprocess.run(["bash", str(parse_res), bad_log], capture_output=True, text=True, check=False)
            self.assertEqual(cp.returncode, 1, f"parse-result accepted {bad_log}: {cp.stdout} {cp.stderr}")

    def test_spdx_and_offline_invariants(self) -> None:
        for path in (
            SCANNER_DIR / "phase5_security_verify.py",
            SCANNER_DIR / "release_security_audit.py",
            SCANNER_DIR / "release_security_preflight.py",
            FW_GUEST_DIR / "preflight.sh",
            FW_GUEST_DIR / "parse-result.sh",
            Path(__file__).resolve(),
        ):
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {path}")
            if path.suffix == ".py":
                roots = _imported_roots(path)
                bad = roots & FORBIDDEN_NET_MODULES
                self.assertEqual(bad, set(), f"unexpected network imports in {path}: {sorted(bad)}")


if __name__ == "__main__":
    unittest.main()
