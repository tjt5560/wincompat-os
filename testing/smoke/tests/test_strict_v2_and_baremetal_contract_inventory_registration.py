#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Fast inventory contract ensuring every tracked *_strict_v2_parity_contract.py
and *_baremetal_*_contract.py test across the repository stays registered in
testing/smoke/suite.toml with fast + -W error::ResourceWarning guards.
"""
from __future__ import annotations

import pathlib
import subprocess
import tomllib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SUITE_TOML = REPO / "testing" / "smoke" / "suite.toml"
PATTERNS = (
    "*_strict_v2_parity_contract.py",
    "*_baremetal_*_contract.py",
)


def _tracked_contract_tests() -> list[str]:
    r = subprocess.run(
        ["git", "-C", str(REPO), "ls-files", *PATTERNS],
        capture_output=True,
        text=True,
        check=True,
    )
    return sorted({ln.strip() for ln in r.stdout.splitlines() if ln.strip().endswith(".py")})


class StrictV2AndBaremetalContractInventoryRegistrationTest(unittest.TestCase):
    def test_01_all_strict_v2_and_baremetal_contract_tests_registered_in_suite_toml(self) -> None:
        tracked = _tracked_contract_tests()
        self.assertGreater(len(tracked), 0, "expected tracked strict_v2/baremetal contract tests")
        suite = tomllib.loads(SUITE_TOML.read_text(encoding="utf-8"))
        entries = suite.get("test", [])
        cmds = [e.get("cmd", "") for e in entries]
        missing = [rel for rel in tracked if not any(rel in c for c in cmds)]
        self.assertEqual(
            missing,
            [],
            f"unregistered strict_v2/baremetal contract test(s) missing from suite.toml: {missing}",
        )

    def test_02_registered_entries_have_fast_tag_and_resource_warning_guard(self) -> None:
        tracked = set(_tracked_contract_tests())
        suite = tomllib.loads(SUITE_TOML.read_text(encoding="utf-8"))
        for entry in suite.get("test", []):
            cmd = entry.get("cmd", "")
            if any(rel in cmd for rel in tracked):
                self.assertIn("fast", entry.get("tags", []), entry.get("name"))
                self.assertIn("-W error::ResourceWarning", cmd, entry.get("name"))
                self.assertIn("OK", entry.get("expect_stdout", []), entry.get("name"))
                for bad in ("FAILED", "ERROR", "Traceback"):
                    self.assertIn(bad, entry.get("forbid_stdout", []), entry.get("name"))


if __name__ == "__main__":
    unittest.main()
