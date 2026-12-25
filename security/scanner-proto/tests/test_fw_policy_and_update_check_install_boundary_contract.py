#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Host-only fail-closed boundary contract test for fw_policy, wcos_fw, wcos_update_check & wcos_update_install.

Covers:
1. Symlink, symlinked ancestor, ``..`` traversal, NUL, FIFO, and raw/resolved ``/dev|/proc|/sys`` refusal.
2. Bounded reads and duplicate-key / ``NaN`` / ``Infinity`` JSON rejection.
3. ``0700`` parent directory, ``0600`` atomic state writes, and directory-target refusal.
4. Strict ``MPL-2.0`` SPDX headers and offline invariants (zero network imports in ``fw_policy``, ``wcos_fw``,
   ``wcos_update_install``; empty ``OFFICIAL_SOURCE`` in ``wcos_update_check``).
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
FW_DIR = SCANNER_DIR.parent / "firewall"
for d in (str(SCANNER_DIR), str(FW_DIR)):
    if d not in sys.path:
        sys.path.insert(0, d)

import definitions as defs  # noqa: E402
import fw_policy as fp  # noqa: E402
import wcos_fw as fw  # noqa: E402
import wcos_update_check as ucheck  # noqa: E402
import wcos_update_install as uinst  # noqa: E402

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


class FwPolicyAndUpdateCheckInstallBoundaryContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-fw-upd-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_fw_policy_path_fifo_and_size_boundaries(self) -> None:
        real_dir = self.tmp / "pol"
        real_dir.mkdir(mode=0o700)
        pol_file = real_dir / "policy.toml"
        pol_file.write_text("schema_version = 1\n", encoding="utf-8")
        sym_file = self.tmp / "sym-policy.toml"
        sym_file.symlink_to(pol_file)
        sym_dir = self.tmp / "sym-pol"
        sym_dir.symlink_to(real_dir)
        fifo = self.tmp / "policy.fifo"
        os.mkfifo(fifo)

        for bad in (
            str(sym_file),
            str(sym_dir / "policy.toml"),
            str(fifo),
            "/dev/null",
            "/proc/version",
            "/sys/kernel/notes",
            str(self.tmp / ".." / "policy.toml"),
            "/tmp/a\x00b",
        ):
            with self.assertRaises(fp.PolicyError, msg=bad):
                fp.load_policy(bad)

        big = real_dir / "big.toml"
        big.write_bytes(b"#" * (fp.MAX_POLICY_BYTES + 16))
        with self.assertRaises(fp.PolicyError):
            fp.load_policy(str(big))

    def test_wcos_fw_atomic_write_rollback_and_json_boundaries(self) -> None:
        real_dir = self.tmp / "fw-state"
        real_dir.mkdir(mode=0o700)
        sym_dir = self.tmp / "sym-fw-state"
        sym_dir.symlink_to(real_dir)

        out = self.tmp / "new-fw" / "current.nft"
        fw._atomic_write(str(out), "# ok\n", mode=0o600)
        self.assertEqual(stat.S_IMODE(out.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)

        for bad in (
            str(out.parent),
            str(sym_dir / "current.nft"),
            "/dev/null",
            "/proc/version",
            "/sys/kernel/notes",
            str(self.tmp / ".." / "current.nft"),
            "/tmp/a\x00b",
        ):
            with self.assertRaises(fw.FirewallError, msg=bad):
                fw._atomic_write(bad, "# bad\n")

        # rollback refuses symlinked ancestor, FIFO previous.nft, '..', and /dev|/proc|/sys.
        fake_nft = fw.Nft(
            binary="nft",
            run=lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, stdout='{"nftables":[]}', stderr=""),
        )
        for bad_dir in (str(sym_dir), "/dev", "/proc", "/sys", str(self.tmp / ".." / "fw-state")):
            with self.assertRaises(fw.FirewallError, msg=bad_dir):
                fw.rollback(fake_nft, bad_dir)

        fifo_dir = self.tmp / "fifo-state"
        fifo_dir.mkdir(mode=0o700)
        os.mkfifo(fifo_dir / "previous.nft")
        with self.assertRaises(fw.FirewallError):
            fw.rollback(fake_nft, str(fifo_dir))

        # Nft.ruleset_json rejects NaN/Infinity.
        nan_nft = fw.Nft(
            binary="nft",
            run=lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, stdout='{"nftables":[NaN]}', stderr=""),
        )
        with self.assertRaises(fw.FirewallError):
            nan_nft.ruleset_json()

    def test_wcos_update_check_and_install_boundaries(self) -> None:
        real_dir = self.tmp / "upd"
        real_dir.mkdir(mode=0o700)
        sym_dir = self.tmp / "sym-upd"
        sym_dir.symlink_to(real_dir)

        # read_setting & take_request refuse symlinked ancestor, '..', and /dev|/proc|/sys.
        for bad in (str(sym_dir), "/dev", "/proc", "/sys", str(self.tmp / ".." / "upd")):
            with self.assertRaises(ucheck.CheckError, msg=bad):
                ucheck.read_setting(bad)
            with self.assertRaises(ucheck.CheckError, msg=bad):
                ucheck.take_request(bad)

        # Duplicate keys and NaN rejected in setting JSON.
        for payload in (
            b'{"mode":"off","mode":"automatic","mirror":null}',
            b'{"mode":"off","mirror":NaN}',
        ):
            (real_dir / ucheck.SETTING_NAME).write_bytes(payload)
            with self.assertRaises(ucheck.CheckError):
                ucheck.read_setting(str(real_dir))

        # _write_json enforces 0700 parent, 0600 mode, refuses dir, symlinked ancestor, '..', /dev|/proc|/sys, NaN.
        out = self.tmp / "upd-out" / "status.json"
        ucheck._write_json(str(out), {"state": "ok"}, mode=0o600)
        self.assertEqual(stat.S_IMODE(out.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
        for bad in (str(out.parent), str(sym_dir / "s.json"), "/dev/null", str(self.tmp / ".." / "s.json")):
            with self.assertRaises(OSError, msg=bad):
                ucheck._write_json(bad, {"state": "ok"})
        with self.assertRaises(ValueError):
            ucheck._write_json(str(out), {"x": float("nan")})

        # wcos_update_install.install refuses symlinked ancestor, '..', /dev|/proc|/sys on download/store/keys.
        store_dir = self.tmp / "store"
        keys_dir = self.tmp / "keys"
        store_dir.mkdir(mode=0o700)
        keys_dir.mkdir(mode=0o700)
        for bad in (str(sym_dir), "/dev", "/proc", "/sys", str(self.tmp / ".." / "upd")):
            with self.assertRaises(defs.DefinitionsError, msg=bad):
                uinst.install(bad, str(store_dir), str(keys_dir))
            with self.assertRaises(defs.DefinitionsError, msg=bad):
                uinst.install(str(real_dir), bad, str(keys_dir))
            with self.assertRaises(defs.DefinitionsError, msg=bad):
                uinst.install(str(real_dir), str(store_dir), bad)

    def test_spdx_and_offline_invariants(self) -> None:
        self.assertEqual(ucheck.OFFICIAL_SOURCE, "")
        for path in (
            FW_DIR / "fw_policy.py",
            FW_DIR / "wcos_fw.py",
            SCANNER_DIR / "wcos_update_check.py",
            SCANNER_DIR / "wcos_update_install.py",
            Path(__file__).resolve(),
        ):
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {path}")
            if path.name != "wcos_update_check.py":
                bad = _imported_roots(path) & FORBIDDEN_NET_MODULES
                self.assertEqual(bad, set(), f"unexpected network imports in {path}: {sorted(bad)}")


if __name__ == "__main__":
    unittest.main()
