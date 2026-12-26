#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Static offline fail-closed, quoting, and error-PII audit contract over all
tracked kernel/**/*.sh scripts outside */work/* and */tests/*."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import unittest

REPO = Path(__file__).resolve().parents[2]

UNQUOTED_RMMVCP_RE = re.compile(r"""(?:^|[;&|]\s*)(?:sudo\s+)?(rm|mv|cp)\s+([^#;\n|&]+)""")
RAW_USER_PATH_IN_ERR_RE = re.compile(r"(?i)(?:/home/|/root/|/Users/)")
# Guest test runner intentionally uses `set -u` and checks `rc=$?` per test step.
SET_U_TEST_RUNNER_ALLOWLIST = frozenset({"kernel/boot/guest/wcos-wine-tests.sh"})


def _tracked_kernel_shell_scripts() -> list[Path]:
    out = subprocess.check_output(
        ["git", "-C", str(REPO), "ls-files", "kernel/*.sh", "kernel/**/*.sh"],
        text=True,
    )
    rels = [
        rel
        for rel in sorted(set(out.splitlines()))
        if rel and "/work/" not in rel and "/tests/" not in rel
    ]
    return [REPO / rel for rel in rels]


def _find_unquoted_vars_in_cmd(args: str) -> list[str]:
    hits: list[str] = []
    in_sq = False
    in_dq = False
    i = 0
    n = len(args)
    while i < n:
        ch = args[i]
        if ch == "\\" and not in_sq:
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            i += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            i += 1
            continue
        if ch == "$" and not in_sq and not in_dq:
            m = re.match(r"\$(?:\{[A-Za-z_][A-Za-z0-9_]*[^}]*\}|[A-Za-z_][A-Za-z0-9_]*)", args[i:])
            if m:
                hits.append(m.group(0))
                i += len(m.group(0))
                continue
        i += 1
    return hits


class TestKernelShellScriptsFailClosedAndQuotingAuditContract(unittest.TestCase):
    def test_all_kernel_shell_scripts_parse_cleanly_and_have_spdx_headers(self) -> None:
        scripts = _tracked_kernel_shell_scripts()
        self.assertGreaterEqual(len(scripts), 30)
        for path in scripts:
            rel = str(path.relative_to(REPO))
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertTrue(lines and lines[0].startswith("#!"), msg=f"{rel} missing shebang")
            self.assertIn("SPDX-License-Identifier:", text[:400], msg=f"{rel} missing SPDX header")
            checker = ["bash", "-n", str(path)] if "bash" in lines[0] else ["sh", "-n", str(path)]
            res = subprocess.run(checker, capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(res.returncode, 0, msg=f"{rel} syntax error: {res.stderr}")

    def test_all_kernel_shell_scripts_enable_fail_closed_mode(self) -> None:
        for path in _tracked_kernel_shell_scripts():
            rel = str(path.relative_to(REPO))
            lines = path.read_text(encoding="utf-8").splitlines()
            is_bash = "bash" in lines[0]
            head = "\n".join(lines[:50])
            if rel in SET_U_TEST_RUNNER_ALLOWLIST:
                self.assertRegex(head, r"(?m)^\s*set\s+-[A-Za-z]*u\b", msg=f"{rel} missing set -u")
                continue
            if is_bash:
                has_strict = bool(
                    re.search(r"^\s*set\s+-[A-Za-z]*e[A-Za-z]*u[A-Za-z]*o\s+pipefail\b", head, re.M)
                    or re.search(r"^\s*set\s+-[A-Za-z]*u[A-Za-z]*e[A-Za-z]*o\s+pipefail\b", head, re.M)
                )
                self.assertTrue(has_strict, msg=f"{rel} missing 'set -euo pipefail'")
            else:
                has_strict = bool(
                    re.search(r"^\s*set\s+-[A-Za-z]*e[A-Za-z]*u\b", head, re.M)
                    or re.search(r"^\s*set\s+-[A-Za-z]*u[A-Za-z]*e\b", head, re.M)
                )
                self.assertTrue(has_strict, msg=f"{rel} missing POSIX 'set -eu'")

    def test_zero_unquoted_var_expansions_in_rm_mv_cp(self) -> None:
        violations: list[str] = []
        for path in _tracked_kernel_shell_scripts():
            rel = str(path.relative_to(REPO))
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                for m in UNQUOTED_RMMVCP_RE.finditer(stripped):
                    unq = _find_unquoted_vars_in_cmd(m.group(2))
                    if unq:
                        violations.append(f"{rel}:{lineno}: {m.group(1)} unquoted {unq}: {stripped}")
        self.assertEqual(violations, [], msg="\n".join(violations))

    def test_zero_raw_user_home_paths_in_error_output_and_wine_tests_root_scrub(self) -> None:
        violations: list[str] = []
        for path in _tracked_kernel_shell_scripts():
            rel = str(path.relative_to(REPO))
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if any(tok in stripped for tok in (">&2", "die ", "err ", "ERROR", "error:")):
                    if RAW_USER_PATH_IN_ERR_RE.search(stripped):
                        violations.append(f"{rel}:{lineno}: {stripped}")
        self.assertEqual(violations, [], msg="\n".join(violations))

        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        env["HOME"] = "/nonexistent"
        env["WCOS_RESULTS"] = "/root/SecretRootAcct/../results"
        res = subprocess.run(
            ["sh", str(REPO / "kernel" / "boot" / "guest" / "wcos-wine-tests.sh")],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertNotIn("SecretRootAcct", res.stderr + res.stdout)


if __name__ == "__main__":
    unittest.main()
