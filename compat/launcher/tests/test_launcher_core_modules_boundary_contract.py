#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only core launcher modules fail-closed boundary contract test.

Covers:
  - `compat/launcher/wcos_d3d.py`
  - `compat/launcher/wcos_scan.py`
  - `compat/launcher/wcos_firstboot.py`
  - `compat/launcher/phase5_compat_preflight.py`

Verifies:
  1. Fail-closed refusal of symlinked targets/ancestors, `..` traversal, and
     raw/resolved `/dev|/proc|/sys` paths across config, state, prefix, and
     target-binary paths.
  2. Atomic state/marker writes with restrictive `0700`/`0600` permissions and
     zero temp-file residue, plus malformed/oversized JSON/env/override refusal.
  3. Default-safe invariants (`DN-0005` scan gate, `DN-0006` `WCOS_DATA=1` off
     by default, offline Wine guardrails, fail-closed scan verdict handling).
  4. Strict `MPL-2.0` SPDX headers, `py_compile` syntax cleanliness, and AST
     zero-network imports.
"""

from __future__ import annotations

import ast
import os
import py_compile
import stat
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "compat/launcher") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "compat/launcher"))

from compat.launcher import phase5_compat_preflight, wcos_d3d, wcos_firstboot, wcos_scan  # noqa: E402

COVERED_MODULES = (
    REPO_ROOT / "compat/launcher/wcos_d3d.py",
    REPO_ROOT / "compat/launcher/wcos_scan.py",
    REPO_ROOT / "compat/launcher/wcos_firstboot.py",
    REPO_ROOT / "compat/launcher/phase5_compat_preflight.py",
    Path(__file__).resolve(),
)

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "http",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "requests",
        "httpx",
        "aiohttp",
        "xmlrpc",
    }
)


class _DummyVariant:
    def __init__(self, signature: str, value: object) -> None:
        self.signature = signature
        self.value = value


class _DummyReply:
    def __init__(self, signature: str, body: list[object]) -> None:
        self.signature = signature
        self.body = body


class TestLauncherCoreModulesBoundaryContract(unittest.TestCase):
    def test_01_symlink_ancestor_and_system_path_traversal_refusal(self) -> None:
        """All 4 core launcher modules refuse symlinks, symlinked parents, and /dev|/proc|/sys traversal."""
        with tempfile.TemporaryDirectory(prefix="wcos-core-launcher-") as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "symdir"
            sym_dir.symlink_to(real_dir)
            sentinel = real_dir / "sentinel.txt"
            sentinel.write_text("KEEP_UNTOUCHED\n", encoding="utf-8")

            valid_hw = real_dir / "hw.json"
            valid_hw.write_text('{"tier": "Full"}\n', encoding="utf-8")
            sym_hw = root / "sym-hw.json"
            sym_hw.symlink_to(valid_hw)

            trav_proc = root / "a" / "b" / ".." / ".." / ".." / ".." / ".." / ".." / "proc" / "version"
            trav_dev = root / "a" / "b" / ".." / ".." / ".." / ".." / ".." / ".." / "dev" / "null"

            # 1) wcos_d3d: symlink file, symlink parent, /proc/version, /dev/null, .. traversal fail closed
            for bad_hw in (sym_hw, sym_dir / "hw.json", Path("/proc/version"), Path("/dev/null"), trav_proc, trav_dev):
                rep = wcos_d3d.read_hwcheck_report(bad_hw)
                self.assertEqual(rep["tier"], "Unsupported", f"wcos_d3d should fail closed for {bad_hw}")
                self.assertTrue(rep.get("error"), f"wcos_d3d should record error for {bad_hw}")

            # 2) wcos_scan.open_exe: symlink, FIFO, /dev/null, /proc/version, .. traversal raise Blocked
            fifo = root / "pipe.exe"
            os.mkfifo(fifo)
            for bad_exe in (sym_hw, fifo, Path("/dev/null"), Path("/proc/version"), trav_proc, trav_dev):
                with self.assertRaises(wcos_scan.Blocked, msg=f"wcos_scan.open_exe should block {bad_exe}"):
                    wcos_scan.open_exe(str(bad_exe))

            # 3) wcos_firstboot: validate_prefix_dir, _atomic_write_text, classify_windows_target
            for bad_pref in (str(sym_dir), "/dev/null", "/proc/self", str(trav_dev)):
                with self.assertRaises(wcos_firstboot.PrefixError):
                    wcos_firstboot.validate_prefix_dir(str(real_dir), bad_pref)

            for bad_dest in (sym_hw, sym_dir / "out.txt", Path("/dev/null"), trav_dev):
                with self.assertRaises(wcos_firstboot.PrefixError):
                    wcos_firstboot._atomic_write_text(bad_dest, "SHOULD_NOT_WRITE\n")

            for bad_tgt in (str(sym_hw), "/dev/null", "/proc/version", str(trav_proc)):
                cls = wcos_firstboot.classify_windows_target(bad_tgt)
                self.assertEqual(cls["kind"], "invalid")
                self.assertFalse(cls["supported"])

            # 4) phase5_compat_preflight.write_preflight_evidence: refuses symlink, symlink parent, /dev/null, ..
            for bad_out in (sym_hw, sym_dir / "ev.json", Path("/dev/null"), trav_dev):
                with self.assertRaises(ValueError):
                    phase5_compat_preflight.write_preflight_evidence({"ok": True}, bad_out)

            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP_UNTOUCHED\n")

    def test_02_atomic_0600_0700_writes_zero_residue_and_malformed_oversized_rejection(self) -> None:
        """Atomic writes enforce 0700/0600 with zero temp residue; malformed/oversized inputs fail closed."""
        with tempfile.TemporaryDirectory(prefix="wcos-core-atomic-") as td:
            root = Path(td)
            home = root / "home"
            home.mkdir(mode=0o700)
            prefix = home / ".wine"

            # wcos_firstboot offline prefix init + guardrails -> 0700 prefix, 0600 marker, zero .wcos-tmp-*
            wcos_firstboot.init_offline_prefix(str(home), str(prefix), wine_bin=None, template_dir=None)
            self.assertEqual(stat.S_IMODE(prefix.lstat().st_mode), 0o700)
            marker = prefix / ".wcos-offline"
            self.assertTrue(marker.is_file())
            self.assertEqual(stat.S_IMODE(marker.lstat().st_mode), 0o600)
            leftovers = [p.name for p in prefix.iterdir() if p.name.startswith(".wcos-tmp-")]
            self.assertEqual(leftovers, [])

            # phase5_compat_preflight evidence write -> 0600, zero temp residue
            ev_dir = root / "ev"
            ev_dir.mkdir(mode=0o700)
            ev_path = ev_dir / "preflight.json"
            phase5_compat_preflight.write_preflight_evidence({"schema": "test", "ok": True}, ev_path)
            self.assertEqual(stat.S_IMODE(ev_path.lstat().st_mode), 0o600)
            self.assertEqual([p.name for p in ev_dir.iterdir()], ["preflight.json"])

            # wcos_d3d rejects malformed JSON, unknown tier, and >1 MiB oversized report
            bad_json = root / "bad.json"
            bad_json.write_text("{corrupt", encoding="utf-8")
            self.assertEqual(wcos_d3d.read_hwcheck_report(bad_json)["tier"], "Unsupported")

            bad_tier = root / "bad_tier.json"
            bad_tier.write_text('{"tier": "BogusTier99"}\n', encoding="utf-8")
            self.assertEqual(wcos_d3d.read_hwcheck_report(bad_tier)["tier"], "Unsupported")

            huge = root / "huge.json"
            huge.write_bytes(b" " * (wcos_d3d.MAX_REPORT_BYTES + 32))
            self.assertEqual(wcos_d3d.read_hwcheck_report(huge)["tier"], "Unsupported")

            # wcos_scan refuses test env overrides unless test_switch is explicitly True
            with self.assertRaises(wcos_scan.NotAllowed):
                wcos_scan.bus_settings(
                    test_switch=False,
                    env={wcos_scan.ADDRESS_VAR: "unix:path=/tmp/evil.sock"},
                )
            with self.assertRaises(wcos_scan.NotAllowed):
                wcos_scan.bus_settings(
                    test_switch=False,
                    env={wcos_scan.TIMEOUT_VAR: "1"},
                )

    def test_03_default_safe_dn0005_dn0006_and_fail_closed_verdict_invariants(self) -> None:
        """Offline Wine guardrails, DN-0005/DN-0006 defaults, and fail-closed scan verdicts hold."""
        # Offline Wine env suppresses Gecko/Mono/menubuilder by default
        env = wcos_firstboot.offline_wine_env("/home/wcos-user", "/home/wcos-user/.wine")
        overrides = env.get("WINEDLLOVERRIDES", "")
        for dll in ("mscoree", "mshtml", "winemenubuilder.exe"):
            self.assertIn(dll, overrides)

        # wcos_scan.validate: valid shape returns dict; malformed or unknown verdicts return None (fail closed)
        def _sample_for(key: str, sig: str) -> object:
            if key == "verdict":
                return "clean"
            if sig == "s":
                return "ok"
            if sig == "as":
                return []
            if sig == "b":
                return False
            return 0

        clean_body = {k: _DummyVariant(sig, _sample_for(k, sig)) for k, sig in wcos_scan.REQUIRED.items()}
        parsed = wcos_scan.validate(_DummyReply("a{sv}", [clean_body]), _DummyVariant)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["verdict"], "clean")

        bad_verdict = dict(clean_body, verdict=_DummyVariant("s", "bogus"))
        bad_sig = dict(clean_body, verdict=_DummyVariant("u", 123))
        for bad_rep in (
            _DummyReply("s", ["wrong"]),
            _DummyReply("a{sv}", [{}]),
            _DummyReply("a{sv}", [bad_verdict]),
            _DummyReply("a{sv}", [bad_sig]),
        ):
            self.assertIsNone(wcos_scan.validate(bad_rep, _DummyVariant))

        # Default bus is system bus; DN-0006 WCOS_DATA stays off by default in env
        addr, timeout = wcos_scan.bus_settings(test_switch=False, env={})
        self.assertEqual(addr, wcos_scan.SYSTEM_BUS)
        self.assertGreater(timeout, 0)
        self.assertNotIn("WCOS_DATA", env)

    def test_04_hygiene_spdx_py_compile_and_zero_network_imports(self) -> None:
        """All 4 core launcher modules and this test carry strict MPL-2.0 SPDX, clean syntax, and zero network."""
        for path in COVERED_MODULES:
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:256], f"Missing SPDX in {path}")
            py_compile.compile(str(path), doraise=True)
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"Forbidden import {top} in {path}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"Forbidden import-from {top} in {path}")


if __name__ == "__main__":
    unittest.main()
