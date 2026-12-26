#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Fast host-only contract verifying testing/smoke/smoke.py and suite.toml
offline hygiene:

- smoke.py --list and --require-non-root --only run cleanly with HOME=/nonexistent.
- Zero HOME-dependent commands ($HOME, ${HOME}, ~/, /home/, /root/) in suite.toml.
- Zero network CLI hooks (http://, https://, curl, wget, pip install, git push, ssh, scp).
- Zero accidental non-unit installer/ runtime script invocations while installer/ is on hold.
- Strict PYTHONPATH= audit (only the single tracked temporary Compat batch-final-five
  workaround may exist until Compat drops it; zero new PYTHONPATH= workarounds).
"""
from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SUITE_TOML = REPO / "testing" / "smoke" / "suite.toml"
SMOKE_PY = REPO / "testing" / "smoke" / "smoke.py"

HOME_RE = re.compile(r"(\$HOME|\$\{HOME\}|~/|/home/|/root/)")
NET_RE = re.compile(r"(https?://|\bcurl\b|\bwget\b|\bpip\s+install\b|\bgit\s+push\b|\bssh\b|\bscp\b)")
INSTALLER_PATH_RE = re.compile(r"""\binstaller/([^\s'"]+)""")
ALLOWED_TEMP_PYTHONPATH = frozenset({
    "compat.apps-final-five-modules-strict-v2-parity-contract",
})


class SuiteTomlAndSmokeOfflineHygieneContractTest(unittest.TestCase):
    def test_01_suite_toml_has_zero_home_deps_zero_network_hooks_and_no_runtime_installer_hooks(self) -> None:
        suite = tomllib.loads(SUITE_TOML.read_text(encoding="utf-8"))
        entries = suite.get("test", [])
        self.assertGreater(len(entries), 0)

        home_hits = []
        net_hits = []
        bad_installer_hits = []
        unexpected_pythonpath = []

        for entry in entries:
            name = entry.get("name", "<unnamed>")
            cmd = entry.get("cmd", "")
            if HOME_RE.search(cmd):
                home_hits.append((name, cmd))
            if NET_RE.search(cmd):
                net_hits.append((name, cmd))
            for m in INSTALLER_PATH_RE.finditer(cmd):
                sub = m.group(1)
                if not (sub.startswith("tests/test_") and sub.endswith(".py")):
                    bad_installer_hits.append((name, sub))
            if "PYTHONPATH=" in cmd and name not in ALLOWED_TEMP_PYTHONPATH:
                unexpected_pythonpath.append((name, cmd))

        self.assertEqual(home_hits, [], f"HOME-dependent suite.toml commands: {home_hits}")
        self.assertEqual(net_hits, [], f"network CLI hooks in suite.toml: {net_hits}")
        self.assertEqual(bad_installer_hits, [], f"non-unit installer/ hooks in suite.toml: {bad_installer_hits}")
        self.assertEqual(
            unexpected_pythonpath,
            [],
            f"unexpected PYTHONPATH= workarounds in suite.toml: {unexpected_pythonpath}",
        )

    def test_02_smoke_py_list_and_fast_entry_run_cleanly_with_home_nonexistent(self) -> None:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": "/nonexistent",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        r_list = subprocess.run(
            [sys.executable, str(SMOKE_PY), "--list"],
            cwd=str(REPO),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(r_list.returncode, 0, r_list.stderr)
        self.assertIn("testing.strict-v2-and-baremetal-contract-inventory-registration", r_list.stdout)

        with tempfile.TemporaryDirectory(prefix="wcos-smoke-hygiene-") as td:
            r_run = subprocess.run(
                [
                    sys.executable,
                    str(SMOKE_PY),
                    "--require-non-root",
                    "--results-dir",
                    td,
                    "--only",
                    "testing.strict-v2-and-baremetal-contract-inventory-registration",
                ],
                cwd=str(REPO),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r_run.returncode, 0, r_run.stdout + r_run.stderr)
            self.assertIn("PASS  testing.strict-v2-and-baremetal-contract-inventory-registration", r_run.stdout)


if __name__ == "__main__":
    unittest.main()
