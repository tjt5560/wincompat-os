#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline unit tests for check_verity_sig.py and its use in build-kernel.sh (no kernel build)."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CHECK = ROOT / "kernel" / "config" / "check_verity_sig.py"
BUILD = ROOT / "kernel" / "boot" / "build-kernel.sh"
BASE = ROOT / "kernel" / "config" / "wcos.config"
V = "CONFIG_DM_VERITY=y\n"
S = "CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG=y\n"
F = "CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG_FORCE=y\n"
DM = "CONFIG_MD=y\nCONFIG_BLK_DEV_DM=y\n"
KEY = 'CONFIG_SYSTEM_TRUSTED_KEYS="certs/wcos.pem"\n'
K73 = "config DM_VERITY\nconfig DM_VERITY_VERIFY_ROOTHASH_SIG\n"
K74 = K73 + "config DM_VERITY_VERIFY_ROOTHASH_SIG_FORCE\n"


class TestVeritySig(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.dir = Path(self._td.name)

    def file(self, name: str, text: str) -> str:
        p = self.dir / name
        p.write_text(text, encoding="utf-8")
        return str(p)

    def run_check(self, *args: str, rc: int) -> str:
        r = subprocess.run([sys.executable, str(CHECK), *args], capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, rc, msg=r.stdout + r.stderr)
        return r.stdout + r.stderr

    def test_shipped_configs_do_not_request_it(self) -> None:
        gpu = BASE.with_name("gpu-hardware.config")
        self.assertIn("not requested", self.run_check(str(BASE), str(gpu), rc=0))

    def test_missing_dependencies_fail(self) -> None:
        out = self.run_check(self.file("a", F), rc=1)
        self.assertIn("CONFIG_DM_VERITY=y", out)
        self.assertIn("CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG=y", out)

    def test_last_fragment_wins(self) -> None:
        full = self.file("a", V + S + F)
        self.run_check(full, self.file("b", "# CONFIG_DM_VERITY is not set\n"), rc=1)
        off = self.file("c", "# CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG_FORCE is not set\n")
        self.assertIn("not requested", self.run_check(full, off, rc=0))

    def test_kernel_without_symbol_fails(self) -> None:
        frag = self.file("a", V + S + F + KEY)
        self.assertIn("7.4", self.run_check("--kconfig", self.file("k73", K73), frag, rc=1))
        self.run_check("--kconfig", self.file("k74", K74), frag, rc=0)

    def test_resolved_config_must_keep_it(self) -> None:
        frag = self.file("a", V + S + F)
        self.run_check("--resolved", self.file("good", DM + V + S + F + KEY), frag, rc=0)
        for name, text in {"dropped": DM + V + S, "nodm": V + S + F, "off": DM + V + S + F.replace("=y", "=n")}.items():
            with self.subTest(name):
                self.run_check("--resolved", self.file(name, text), frag, rc=1)

    def test_warns_without_trust_anchor(self) -> None:
        self.assertIn("WARN", self.run_check(self.file("a", V + S + F), rc=0))
        self.assertNotIn("WARN", self.run_check(self.file("b", V + S + F + KEY), rc=0))

    def test_unreadable_file_is_an_error(self) -> None:
        self.run_check(str(self.dir / "missing"), rc=2)

    def test_build_script_stops_on_bad_fragment(self) -> None:
        def build(frag: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(["bash", str(BUILD), "--dry-run", "--config-fragment", frag, "7.4"],
                                  capture_output=True, text=True, check=False)
        bad = build(self.file("bad", F))
        self.assertEqual(bad.returncode, 1, msg=bad.stdout + bad.stderr)
        self.assertNotIn("cmd_build", bad.stdout)
        good = build(self.file("good", V + S + F + KEY))
        self.assertEqual(good.returncode, 0, msg=good.stdout + good.stderr)
        self.assertIn("cmd_verity_check", good.stdout)


if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    failed = len(result.failures) + len(result.errors)
    print(f"test_check_verity_sig: {result.testsRun - failed} passed, {failed} failed")
    sys.exit(0 if result.wasSuccessful() else 1)
