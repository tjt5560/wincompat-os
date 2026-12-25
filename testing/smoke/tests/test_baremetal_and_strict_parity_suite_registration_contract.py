#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract verifying every tracked test_*baremetal*.py and test_*strict_parity*.py
suite across kernel/, compat/, security/, shell/, and testing/ is registered in
testing/smoke/suite.toml with strict ResourceWarning/output guards.
"""

from __future__ import annotations

import pathlib
import subprocess
import tomllib
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SUITE_TOML = REPO_ROOT / "testing" / "smoke" / "suite.toml"
TRACKED_PREFIXES = ("kernel/", "compat/", "security/", "shell/", "testing/")


def _tracked_baremetal_and_strict_parity_suites() -> list[str]:
    r = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "ls-files", "--", "*.py"],
        capture_output=True,
        text=True,
        timeout=20,
        check=True,
    )
    found: list[str] = []
    for line in r.stdout.splitlines():
        rel = line.strip()
        if not rel.startswith(TRACKED_PREFIXES):
            continue
        name = pathlib.Path(rel).name
        if not name.startswith("test_"):
            continue
        if "baremetal" in name or "strict_parity" in name:
            found.append(rel)
    return sorted(found)


class BaremetalAndStrictParitySuiteRegistrationContractTest(unittest.TestCase):
    def test_every_tracked_baremetal_and_strict_parity_suite_is_registered(self):
        suites = _tracked_baremetal_and_strict_parity_suites()
        self.assertGreaterEqual(len(suites), 170)

        data = tomllib.loads(SUITE_TOML.read_text(encoding="utf-8"))
        entries = data.get("test", [])
        self.assertIsInstance(entries, list)

        cmds = [entry.get("cmd", "") for entry in entries if isinstance(entry, dict)]
        combined = "\n".join(cmds)
        missing = [rel for rel in suites if rel not in combined]
        self.assertEqual(
            missing,
            [],
            f"Unregistered test_*baremetal* / test_*strict_parity* suites in suite.toml: {missing}",
        )

    def test_baremetal_and_strict_parity_entries_have_unique_names_and_strict_guards(self):
        data = tomllib.loads(SUITE_TOML.read_text(encoding="utf-8"))
        entries = data.get("test", [])
        seen_names: set[str] = set()
        dups: list[str] = []
        weak_guards: list[str] = []

        for entry in entries:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name", ""))
            if name in seen_names:
                dups.append(name)
            seen_names.add(name)

            cmd = str(entry.get("cmd", ""))
            if "baremetal" not in cmd and "strict_parity" not in cmd:
                continue
            forbid = set(entry.get("forbid_stdout", []))
            for token in ("FAILED", "ERROR", "Traceback"):
                if token not in forbid:
                    weak_guards.append(f"{name}: missing forbid_stdout {token!r}")

        self.assertEqual(dups, [], f"Duplicate suite.toml test names: {dups}")
        self.assertEqual(weak_guards, [], f"Weak output guards on baremetal/strict_parity entries: {weak_guards}")


if __name__ == "__main__":
    unittest.main()
