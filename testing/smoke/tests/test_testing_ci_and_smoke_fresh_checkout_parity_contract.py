#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only fresh-checkout parity contract for testing/ci/ and testing/smoke/.

Verifies that:
- testing/ci/ci_local.sh cmd_fetch never triggers a SIGPIPE (exit 141) from
  `tar ... | head` under `set -uo pipefail` on multi-member traversal/symlink tarballs.
- testing/smoke/shell_session.py resolves `/bin/true` via `os.path.realpath` for
  `WCOS_APP_DISPLAY_CMD` so merged-`/usr` Linux systems never reject `/bin`.
- Key `testing/ci/` and `testing/docs/` suites pass on a clean `git archive HEAD`
  fresh checkout in `/tmp` with zero build artifacts.
"""

from __future__ import annotations

import ast
import io
import os
import pathlib
import re
import subprocess
import tarfile
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
CI_LOCAL_SH = REPO_ROOT / "testing" / "ci" / "ci_local.sh"
SHELL_SESSION_PY = REPO_ROOT / "testing" / "smoke" / "shell_session.py"
FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "requests", "httpx", "aiohttp", "socket", "ftplib", "smtplib", "ssl", "xmlrpc"}
)


class TestingCiAndSmokeFreshCheckoutParityContractTest(unittest.TestCase):
    def test_ci_local_has_no_tar_head_sigpipe_and_rejects_traversal_with_exit_2(self) -> None:
        src = CI_LOCAL_SH.read_text(encoding="utf-8")
        self.assertIsNone(
            re.search(r"tar\s+-[a-zA-Z]*t[a-zA-Z]*f[^\n]*\|\s*head\b", src),

            "testing/ci/ci_local.sh must not pipe `tar -t*f` into `head` (SIGPIPE 141 under pipefail)",
        )
        with tempfile.TemporaryDirectory() as td:
            t_trav = pathlib.Path(td) / "trav.tar.gz"
            sha12 = "deadbeef1234"
            with tarfile.open(t_trav, "w:gz") as tf:
                ti0 = tarfile.TarInfo(f"ci-local-{sha12}/summary.txt")
                data = b"ci-local: PASS deadbeef1234\n"
                ti0.size = len(data)
                tf.addfile(ti0, io.BytesIO(data))
                ti1 = tarfile.TarInfo(f"ci-local-{sha12}/../../escape.txt")
                ti1.size = 4
                tf.addfile(ti1, io.BytesIO(b"evil"))
            res = subprocess.run(
                ["bash", str(CI_LOCAL_SH), "fetch", str(t_trav)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
            self.assertIn("parent traversal", res.stderr)

    def test_shell_session_uses_realpath_for_wcos_app_display_cmd(self) -> None:
        src = SHELL_SESSION_PY.read_text(encoding="utf-8")
        self.assertIn('WCOS_APP_DISPLAY_CMD=os.path.realpath("/bin/true")', src)
        self.assertNotIn('WCOS_APP_DISPLAY_CMD="/bin/true"', src)

    def test_clean_git_archive_fresh_checkout_passes_ci_and_docs_gates(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fresh-parity-") as td:
            fresh = pathlib.Path(td)
            arch = subprocess.run(
                ["git", "-C", str(REPO_ROOT), "archive", "HEAD"],
                capture_output=True,
                check=True,
                timeout=30,
            )
            with tarfile.open(fileobj=io.BytesIO(arch.stdout), mode="r:") as tf:
                tf.extractall(fresh, filter="tar")
            # Confirm zero build artifacts exist in fresh checkout.
            for absent in (
                "compat/peloader/build",
                "kernel/boot/work",
                "kernel/systemd-image/work",
            ):
                self.assertFalse((fresh / absent).exists(), f"Unexpected artifact in fresh archive: {absent}")

            for rel_cmd in (
                [
                    "python3",
                    "-W",
                    "error::ResourceWarning",
                    "-m",
                    "unittest",
                    "testing/ci/test_docs_and_roadmap_consistency_strict_parity_contract.py",
                    "testing/ci/test_suite_lint.py",
                    "testing/ci/test_shell_themes.py",
                ],
                [
                    "python3",
                    "-W",
                    "error::ResourceWarning",
                    "-m",
                    "unittest",
                    "discover",
                    "-s",
                    "testing/docs",
                    "-p",
                    "test_*.py",
                ],
            ):
                # For test_shell_themes in fresh archive, run Judge only to stay fast & compositor-independent.
                cmd = list(rel_cmd)
                if cmd[-1] == "testing/ci/test_shell_themes.py":
                    cmd[-1] = "testing.ci.test_shell_themes.Judge"
                res = subprocess.run(
                    cmd,
                    cwd=fresh,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(res.returncode, 0, f"Fresh checkout failed for {cmd}:\n{res.stdout}\n{res.stderr}")

    def test_self_strict_mpl2_spdx_and_zero_network_imports(self) -> None:
        src = pathlib.Path(__file__).read_text(encoding="utf-8")
        head = "\n".join(src.splitlines()[:5])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", head)
        tree = ast.parse(src, filename=str(pathlib.Path(__file__)))
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".")[0])
        self.assertEqual(roots & FORBIDDEN_NET_MODULES, set())


if __name__ == "__main__":
    unittest.main()
