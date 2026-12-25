#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Host-only fail-closed boundary contract test for app_permissions, archive_scan, security_system_check & security_env_preflight.

Covers:
1. Symlink, symlinked ancestor, ``..`` traversal, NUL, FIFO, and raw/resolved ``/dev|/proc|/sys`` refusal.
2. Duplicate-key / ``NaN`` / ``Infinity`` JSON rejection, bool-for-int rejection, and bounded reads.
3. ``archive_scan`` fail-closed ``Limits`` (NaN/Inf/negative) and type validation + NUL/control member-name sanitization.
4. ``security_system_check`` FIFO non-blocking refusal and ``MAX_BUNDLE_FILES`` traversal stop across nested dirs.
5. ``security_env_preflight`` path/ancestor/directory-target/FIFO refusal and ``allow_nan=False``.
6. Strict ``MPL-2.0`` SPDX headers and zero-network offline invariants across all four modules and this test.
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

import app_permissions as ap  # noqa: E402
import archive_scan as ascan  # noqa: E402
import security_env_preflight as sep  # noqa: E402
import security_system_check as ssc  # noqa: E402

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


class PermissionsArchiveSysCheckAndPreflightBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-pasp-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_app_permissions_path_fifo_json_and_atomic_boundaries(self) -> None:
        real_dir = self.tmp / "perms"
        real_dir.mkdir(mode=0o700)
        sym_dir = self.tmp / "sym-perms"
        sym_dir.symlink_to(real_dir)
        fifo = real_dir / "store.fifo"
        os.mkfifo(fifo)

        for bad in (
            sym_dir / "store.json",
            fifo,
            Path("/dev/null"),
            Path("/proc/version"),
            Path("/sys/kernel/notes"),
            Path(f"{self.tmp}/../store.json"),
            Path("/tmp/a\x00b"),
        ):
            with self.assertRaises(ValueError, msg=str(bad)):
                ap.load_store(bad)

        # Duplicate keys, NaN, and bool updated_unix rejected fail-closed.
        for raw in (
            b'{"schema":"wcos-app-permissions-v1","schema":"wcos-app-permissions-v1"}',
            b'{"schema":"wcos-app-permissions-v1","schema_version":1,"telemetry_enabled":false,"default_policy":"deny","updated_unix":NaN,"apps":{}}',
            b'{"schema":"wcos-app-permissions-v1","schema_version":1,"telemetry_enabled":false,"default_policy":"deny","updated_unix":true,"apps":{}}',
        ):
            bad_store = real_dir / "bad.json"
            bad_store.write_bytes(raw)
            with self.assertRaises(ValueError):
                ap.load_store(bad_store)

        # save_store_atomic enforces 0700 parent, refuses directory target, symlinked ancestor, '..', /dev.
        doc = ap.empty_store(timestamp_unix=1_700_000_000)
        out = self.tmp / "new-perms" / "store.json"
        ap.save_store_atomic(out, doc, mode=0o600)
        self.assertEqual(stat.S_IMODE(out.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
        for bad in (out.parent, sym_dir / "store.json", Path("/dev/null"), Path(f"{self.tmp}/../x.json")):
            with self.assertRaises(ValueError, msg=str(bad)):
                ap.save_store_atomic(bad, doc)

        # CLI fails closed with exit 2 on unsafe --store path.
        self.assertEqual(ap.main(["--store", str(sym_dir / "store.json"), "validate"]), 2)

    def test_archive_scan_limits_type_and_name_boundaries(self) -> None:
        with self.assertRaises(TypeError):
            ascan.scan_archive("not-bytes", lambda _b: [])  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            ascan.scan_archive(b"hello", "not-callable")  # type: ignore[arg-type]

        for bad_limits in (
            ascan.Limits(max_seconds=float("nan")),
            ascan.Limits(max_seconds=float("inf")),
            ascan.Limits(max_seconds=float("-inf")),
            ascan.Limits(max_depth=-1),
            ascan.Limits(max_members=0),
            ascan.Limits(max_ratio=0),
            ascan.Limits(max_name_len=0),
            ascan.Limits(max_header_bytes=0),
            ascan.Limits(max_dict_size=0),
            ascan.Limits(max_members=True),  # type: ignore[arg-type]
        ):
            with self.assertRaises(ValueError, msg=repr(bad_limits)):
                ascan.scan_archive(b"plain", lambda _b: [], limits=bad_limits)

        self.assertEqual(ascan.clean_name("a\x00b\nc", 16), "a?b?c")
        self.assertEqual(ascan.clean_name("abcdef", 3), "abc...")
        with self.assertRaises(TypeError):
            ascan.clean_name(b"bytes", 8)  # type: ignore[arg-type]

    def test_security_system_check_fifo_and_bundle_cap_boundaries(self) -> None:
        fifo = self.tmp / "rules.fifo"
        os.mkfifo(fifo)
        # Must not hang on FIFO and must fail closed.
        res = ssc.check_yara_rules(fifo)
        self.assertEqual(res["status"], "fail")

        # Symlinked ancestor and '..' traversal rejected.
        real_dir = self.tmp / "real"
        real_dir.mkdir(mode=0o700)
        sym_dir = self.tmp / "sym"
        sym_dir.symlink_to(real_dir)
        for bad in (sym_dir / "r.yar", Path(f"{self.tmp}/../r.yar"), Path("/dev/null")):
            self.assertEqual(ssc.check_yara_rules(bad)["status"], "fail")

        # Nested bundle directories exceeding MAX_BUNDLE_FILES must stop immediately.
        bdir = self.tmp / "big-bundle"
        bdir.mkdir(mode=0o700)
        for d in range(4):
            sub = bdir / f"sub{d}"
            sub.mkdir(mode=0o700)
            for i in range(40):
                (sub / f"f{i:02d}.txt").write_text("clean log line\n", encoding="utf-8")
        vres = ssc.verify_bundle_pii_scrubbed(bdir)
        self.assertEqual(vres["status"], "fail")
        self.assertEqual(vres["details"]["files_checked"], ssc.MAX_BUNDLE_FILES + 1)

    def test_security_env_preflight_path_fifo_and_atomic_boundaries(self) -> None:
        real_dir = self.tmp / "repo"
        real_dir.mkdir(mode=0o700)
        sym_dir = self.tmp / "sym-repo"
        sym_dir.symlink_to(real_dir)
        fifo = self.tmp / "bin.fifo"
        os.mkfifo(fifo)

        for bad in (sym_dir, Path("/dev"), Path("/proc"), Path("/sys"), Path(f"{self.tmp}/../repo"), Path("/tmp/a\x00b")):
            with self.assertRaises(sep.EnvPreflightError, msg=str(bad)):
                sep.run_security_env_preflight(bad)

        # _elf_is_static must not hang on a FIFO and must return False.
        self.assertFalse(sep._elf_is_static(str(fifo)))
        self.assertFalse(sep._elf_is_static("/tmp/a\x00b"))

        # _atomic_write_0600_json refuses dir target, symlinked ancestor, '..', /dev, and NaN.
        out = real_dir / "report.json"
        sep._atomic_write_0600_json(out, {"ok": True})
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
        for bad in (real_dir, sym_dir / "r.json", Path("/dev/null"), Path(f"{self.tmp}/../r.json")):
            with self.assertRaises(sep.EnvPreflightError, msg=str(bad)):
                sep._atomic_write_0600_json(bad, {"ok": True})
        with self.assertRaises(ValueError):
            sep._atomic_write_0600_json(out, {"bad": float("nan")})

    def test_spdx_and_zero_network_invariants(self) -> None:
        for path in (
            SCANNER_DIR / "app_permissions.py",
            SCANNER_DIR / "archive_scan.py",
            SCANNER_DIR / "security_system_check.py",
            SCANNER_DIR / "security_env_preflight.py",
            Path(__file__).resolve(),
        ):
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {path}")
            bad = _imported_roots(path) & FORBIDDEN_NET_MODULES
            self.assertEqual(bad, set(), f"unexpected network imports in {path}: {sorted(bad)}")


if __name__ == "__main__":
    unittest.main()
