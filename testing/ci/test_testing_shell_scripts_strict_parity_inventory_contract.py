#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only regression guard asserting 100% of tracked testing/**/*.sh scripts
enforce strict shell parity (SPDX, set -euo pipefail / set -eu, IFS, umask 077),
pass syntax checks (bash -n / sh -n), and maintain zero-network hygiene.
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
FORBIDDEN_NET_CMD_RE = re.compile(
    r"(?:^|[;&|(\s])(?:curl|wget|nc|ncat|netcat|ssh|scp|sftp|rsync|ftp|telnet)(?:\s|$)"
)


def _tracked_testing_shell_scripts() -> list[str]:
    out = subprocess.check_output(
        ["git", "ls-files", "testing/"],
        cwd=str(REPO_ROOT),
        text=True,
    ).splitlines()
    return sorted(f for f in out if f.endswith(".sh"))


class TestingShellScriptsStrictParityInventoryTest(unittest.TestCase):
    def test_all_testing_shell_scripts_enforce_strict_parity_and_syntax(self) -> None:
        scripts = _tracked_testing_shell_scripts()
        self.assertGreaterEqual(len(scripts), 9)
        for rel in scripts:
            p = REPO_ROOT / rel
            lines = p.read_text(encoding="utf-8").splitlines()
            self.assertTrue(lines, f"{rel}: empty script")
            shebang = lines[0]
            head = "\n".join(lines[:5])
            src = "\n".join(lines)
            self.assertIn("SPDX-License-Identifier:", head, f"{rel}: missing SPDX header")
            is_bash = "bash" in shebang
            if is_bash:
                self.assertIn("set -euo pipefail", src, f"{rel}: missing set -euo pipefail")
            else:
                self.assertIn("set -eu", src, f"{rel}: missing set -eu")
            self.assertIn("IFS=", src, f"{rel}: missing IFS setting")
            self.assertIn("umask 077", src, f"{rel}: missing umask 077")

            checker = ["bash", "-n", str(p)] if is_bash else ["sh", "-n", str(p)]
            res = subprocess.run(checker, capture_output=True, text=True, timeout=15, check=False)
            self.assertEqual(res.returncode, 0, f"{rel}: syntax check failed: {res.stderr}")

    def test_all_testing_shell_scripts_maintain_zero_network_hygiene(self) -> None:
        for rel in _tracked_testing_shell_scripts():
            for lineno, line in enumerate((REPO_ROOT / rel).read_text(encoding="utf-8").splitlines(), 1):
                stripped = line.lstrip()
                if not stripped or stripped.startswith("#"):
                    continue
                self.assertIsNone(
                    FORBIDDEN_NET_CMD_RE.search(stripped),
                    f"{rel}:{lineno}: forbidden network command in line: {line!r}",
                )


if __name__ == "__main__":
    unittest.main()
