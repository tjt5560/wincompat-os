#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for testing/privacy/privacy_lint.py."""

import ast
import base64
import codecs
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PRIVACY_LINT = REPO_ROOT / "testing/privacy/privacy_lint.py"

FORBIDDEN_NET_MODULES = frozenset({
    "socket",
    "urllib",
    "http",
    "ftplib",
    "smtplib",
    "ssl",
    "requests",
    "httpx",
    "aiohttp",
    "xmlrpc",
})


def _init_temp_git_repo(repo: Path) -> None:
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "tjt5560"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "wcos-dev@localhost"], check=True)


class PrivacyLintTests(unittest.TestCase):
    def test_zero_network_imports_ast(self) -> None:
        for path in (PRIVACY_LINT, Path(__file__)):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            found: list[str] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.split(".")[0] in FORBIDDEN_NET_MODULES:
                            found.append(alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module.split(".")[0] in FORBIDDEN_NET_MODULES:
                        found.append(node.module)
            self.assertEqual(found, [], f"Forbidden network imports in {path.relative_to(REPO_ROOT)}: {found}")

    def test_live_repo_head_passes_no_gitleaks(self) -> None:
        res = subprocess.run(
            [sys.executable, str(PRIVACY_LINT), "--no-gitleaks", "--rev", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        if not (REPO_ROOT / ".git").exists():
            self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
            self.assertIn("not a git repository", (res.stdout + res.stderr).lower())
            return
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("privacy-lint: 0 hits", res.stdout)
        self.assertIn("privacy-lint: OK", res.stdout)

    def test_temp_repo_clean_and_fail_closed_redacted_hits(self) -> None:
        # Runtime-synthesized test tokens (never literal secrets)
        plain_tok = "SYNTH" + "_PRIV_" + "PLAIN_9182"
        b64_tok = "SYNTH" + "_PRIV_" + "B64_4471"
        rot_tok = "SYNTH" + "_PRIV_" + "ROT_6029"

        with tempfile.TemporaryDirectory(prefix="wcos-priv-unit-") as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            _init_temp_git_repo(repo)
            pats = Path(td) / "patterns.txt"
            pats.write_text(
                "\n".join([
                    "# Synthetic test patterns",
                    f"plain-lbl|plain|{plain_tok}",
                    f"b64-lbl|b64|{base64.b64encode(b64_tok.encode()).decode()}",
                    f"rot-lbl|rot13|{codecs.encode(rot_tok, 'rot13')}",
                ]) + "\n",
                encoding="utf-8",
            )

            # 1. Clean tracked file passes
            (repo / "clean.txt").write_text("WCOS clean release notes\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "clean.txt"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

            ok = subprocess.run(
                [sys.executable, str(PRIVACY_LINT), "--repo", str(repo), "--patterns", str(pats), "--no-gitleaks"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            self.assertIn("privacy-lint: 0 hits", ok.stdout)
            self.assertIn("privacy-lint: OK", ok.stdout)

            # 2. Tracked hits fail closed and redact every matched token
            (repo / "leak.txt").write_text(
                f"line1 {plain_tok}\nline2 {b64_tok}\nline3 {rot_tok}\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "add", "leak.txt"], check=True)
            bad = subprocess.run(
                [sys.executable, str(PRIVACY_LINT), "--repo", str(repo), "--patterns", str(pats), "--no-gitleaks"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad.returncode, 1, bad.stdout + bad.stderr)
            self.assertIn("privacy-lint: 3 hits", bad.stdout)
            self.assertIn("[redacted:plain-lbl]", bad.stdout)
            self.assertIn("[redacted:b64-lbl]", bad.stdout)
            self.assertIn("[redacted:rot-lbl]", bad.stdout)
            for secret in (plain_tok, b64_tok, rot_tok):
                self.assertNotIn(secret, bad.stdout + bad.stderr)

    def test_absent_gitleaks_without_no_gitleaks_flag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-priv-gl-") as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            _init_temp_git_repo(repo)
            (repo / "readme.txt").write_text("clean\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "readme.txt"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
            pats = Path(td) / "patterns.txt"
            pats.write_text("# empty\n", encoding="utf-8")

            missing_bin = str(Path(td) / "nonexistent-gitleaks-bin")
            env = {k: v for k, v in os.environ.items() if k != "PRIVACY_LINT_GITLEAKS"}
            res = subprocess.run(
                [sys.executable, str(PRIVACY_LINT), "--repo", str(repo), "--patterns", str(pats), "--gitleaks", missing_bin],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("gitleaks: skipped (binary not found)", res.stdout)
            self.assertIn("privacy-lint: OK", res.stdout)

            # When a gitleaks executable exists but .gitleaks.toml is missing, fail closed (exit 1)
            fake_bin = Path(td) / "fake-gitleaks"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_bin.chmod(0o755)
            res_missing_cfg = subprocess.run(
                [sys.executable, str(PRIVACY_LINT), "--repo", str(repo), "--patterns", str(pats), "--gitleaks", str(fake_bin)],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(res_missing_cfg.returncode, 1, res_missing_cfg.stdout + res_missing_cfg.stderr)
            self.assertIn("gitleaks: FAILED (.gitleaks.toml missing)", res_missing_cfg.stdout)


if __name__ == "__main__":
    unittest.main()
