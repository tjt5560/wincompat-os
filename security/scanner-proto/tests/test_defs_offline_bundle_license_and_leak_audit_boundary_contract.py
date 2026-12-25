#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Host-only fail-closed boundary contract test for definitions, offline_bundle, license_inventory & secret_leak_audit.

Covers ``definitions.py``, ``offline_bundle.py``, ``license_inventory.py``, and
``secret_leak_audit.py``:
1. Symlink, symlinked ancestor, ``..`` traversal, FIFO, and raw/resolved ``/dev|/proc|/sys`` refusal.
2. Bounded reads (``MAX_FILE_SIZE``, ``MAX_BUNDLE_BYTES``, ``MAX_FILE_BYTES``, ``MAX_SCAN_BYTES``).
3. Malformed, duplicate-key, float, and ``NaN``/``Infinity`` JSON rejection in manifest/state parsing.
4. ``0700`` parent directory and ``0600`` atomic JSON output permissions.
5. Strict ``MPL-2.0`` SPDX headers and AST zero-network/socket invariants.
"""
from __future__ import annotations

import ast
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCANNER_DIR = TESTS_DIR.parent
if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))

import definitions as defs  # noqa: E402
import license_inventory as lic  # noqa: E402
import offline_bundle as ob  # noqa: E402
import secret_leak_audit as sla  # noqa: E402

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


class DefsOfflineBundleLicenseAndLeakAuditBoundaryContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-defs-aud-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_definitions_path_boundaries_and_strict_json_rejection(self) -> None:
        real_dir = self.tmp / "keys"
        real_dir.mkdir(mode=0o700)
        sym_dir = self.tmp / "sym-keys"
        sym_dir.symlink_to(real_dir)

        # Symlink, symlinked ancestor, '..', NUL, and /dev|/proc|/sys refused.
        for bad in (
            str(sym_dir),
            str(sym_dir / "nested"),
            "/dev",
            "/proc",
            "/sys",
            str(self.tmp / ".." / "keys"),
            "/tmp/a\x00b",
        ):
            with self.assertRaises(defs.DefinitionsError, msg=bad):
                defs.load_keys(bad)

        # Duplicate keys, floats, NaN, Infinity, and oversized manifests fail closed.
        for bad_json in (
            b'{"format":1,"format":2}',
            b'{"format":1,"sequence":1.5}',
            b'{"format":1,"sequence":NaN}',
            b'{"format":1,"sequence":Infinity}',
            b"not-json",
            b"[" + b"1," * 5 + b"1]",
        ):
            with self.assertRaises(defs.DefinitionsError, msg=bad_json):
                defs.parse_manifest(bad_json)

        with self.assertRaises(defs.DefinitionsError):
            defs.parse_manifest(b" " * (defs.MAX_MANIFEST + 1))

    def test_offline_bundle_path_fifo_and_size_boundaries(self) -> None:
        real_bundle = self.tmp / "b.tar.gz"
        real_bundle.write_bytes(b"X" * 128)
        sym_bundle = self.tmp / "sym-b.tar.gz"
        sym_bundle.symlink_to(real_bundle)
        real_dir = self.tmp / "dir"
        real_dir.mkdir(mode=0o700)
        sym_dir = self.tmp / "sym-dir"
        sym_dir.symlink_to(real_dir)
        fifo = self.tmp / "b.fifo"
        os.mkfifo(fifo)

        for bad in (
            str(sym_bundle),
            str(sym_dir / "b.tar.gz"),
            str(fifo),
            "/dev/null",
            "/proc/version",
            "/sys/kernel/notes",
            str(self.tmp / ".." / "b.tar.gz"),
        ):
            with self.assertRaises(ob.BundleError, msg=bad):
                ob._open_bundle_nofollow(bad, 1024)

        # Size limit enforced fail-closed.
        with self.assertRaises(ob.BundleError):
            ob._open_bundle_nofollow(str(real_bundle), 64)

        # Traversal member paths refused.
        for bad_member in ("../evil", "/abs/path", "a\\b", "a/../../c"):
            with self.assertRaises(ob.BundleError, msg=bad_member):
                ob._validate_member_path(bad_member, is_dir=False)

    def test_license_inventory_path_fifo_bounds_and_0700_0600_output(self) -> None:
        sample = self.tmp / "notice.txt"
        sample.write_bytes(b"MPL-2.0\n")
        sym_file = self.tmp / "sym-notice.txt"
        sym_file.symlink_to(sample)
        real_dir = self.tmp / "sub"
        real_dir.mkdir(mode=0o700)
        sym_dir = self.tmp / "sym-sub"
        sym_dir.symlink_to(real_dir)
        fifo = self.tmp / "notice.fifo"
        os.mkfifo(fifo)

        # Oversized read refused.
        with self.assertRaises(ValueError):
            lic._read_regular_bytes(sample, "notice", max_bytes=2)

        # Symlink, symlinked ancestor, '..', FIFO, and /dev|/proc|/sys refused.
        for bad in (
            sym_file,
            sym_dir / "x.txt",
            fifo,
            Path("/dev/null"),
            Path("/proc/version"),
            Path("/sys/kernel/notes"),
            self.tmp / ".." / "notice.txt",
        ):
            with self.assertRaises((OSError, ValueError), msg=str(bad)):
                lic._read_regular_bytes(bad, "notice")

        # Atomic JSON output creates 0700 parent dir and 0600 file; refuses directory & symlinked parent.
        out_path = self.tmp / "lic-out" / "report.json"
        lic._atomic_write_json_0600(out_path, {"ok": True})
        self.assertEqual(stat.S_IMODE(out_path.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o600)
        with self.assertRaises(ValueError):
            lic._atomic_write_json_0600(out_path.parent, {"ok": True})
        with self.assertRaises(ValueError):
            lic._atomic_write_json_0600(sym_dir / "report.json", {"ok": True})

    def test_secret_leak_audit_path_fifo_0700_0600_and_no_secret_echo(self) -> None:
        sample = self.tmp / "clean.txt"
        sample.write_text("clean text\n", encoding="utf-8")
        sym_file = self.tmp / "sym-clean.txt"
        sym_file.symlink_to(sample)
        real_dir = self.tmp / "sla-sub"
        real_dir.mkdir(mode=0o700)
        sym_dir = self.tmp / "sym-sla-sub"
        sym_dir.symlink_to(real_dir)
        fifo = self.tmp / "sla.fifo"
        os.mkfifo(fifo)

        for bad in (
            sym_file,
            sym_dir / "clean.txt",
            fifo,
            Path("/dev/null"),
            Path("/proc/version"),
            Path("/sys/kernel/notes"),
            self.tmp / ".." / "clean.txt",
        ):
            with self.assertRaises((OSError, ValueError), msg=str(bad)):
                sla._read_regular_text(bad, "sample")

        # Synthetic token built at runtime (never committed raw) must be caught without echoing the secret.
        synth_tok = "ghp_" + ("A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8")
        hits = sla.scan_text_for_secrets("sample.txt", f"token={synth_tok}\n")
        self.assertTrue(hits)
        for h in hits:
            self.assertNotIn(synth_tok, h)

        # Atomic JSON output enforces 0700 parent dir and 0600 file.
        out_path = self.tmp / "sla-out" / "audit.json"
        sla._atomic_write_0600_json(out_path, {"status": "ok"})
        self.assertEqual(stat.S_IMODE(out_path.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o600)
        with self.assertRaises(ValueError):
            sla._atomic_write_0600_json(out_path.parent, {"status": "ok"})
        with self.assertRaises(ValueError):
            sla._atomic_write_0600_json(sym_dir / "audit.json", {"status": "ok"})

    def test_spdx_and_zero_network_invariants(self) -> None:
        targets = [
            SCANNER_DIR / "definitions.py",
            SCANNER_DIR / "offline_bundle.py",
            SCANNER_DIR / "license_inventory.py",
            SCANNER_DIR / "secret_leak_audit.py",
            Path(__file__).resolve(),
        ]
        for path in targets:
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {path}")
            bad = _imported_roots(path) & FORBIDDEN_NET_MODULES
            self.assertEqual(bad, set(), f"unexpected network/socket imports in {path}: {sorted(bad)}")


if __name__ == "__main__":
    unittest.main()
