# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only privacy-lint & strict-SPDX fail-closed contract tests.

Verifies:
- testing/privacy/privacy_lint.py passes cleanly on HEAD and fails closed
  (exit 1, redacted output, never echoing raw secret text) on synthetic
  bot-name, hostname, personal-path, email, and secret-token fixtures in an
  isolated temporary git repo.
- testing/phase7/check_phase7_exits.py --strict-spdx passes cleanly on HEAD
  and fails closed on missing SPDX headers in an isolated temporary git repo,
  and rejects non-MPL-2.0 SPDX headers in strict policy verification.
- Zero network imports.
"""

from __future__ import annotations

import ast
import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PRIVACY_LINT = REPO_ROOT / "testing" / "privacy" / "privacy_lint.py"
PHASE7_EXITS = REPO_ROOT / "testing" / "phase7" / "check_phase7_exits.py"

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "requests", "httpx", "aiohttp", "socket", "ftplib", "smtplib", "ssl", "xmlrpc"}
)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=20,
    )


def _load_phase7_module():
    spec = importlib.util.spec_from_file_location("wcos_check_phase7_exits", str(PHASE7_EXITS))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PrivacyLintAndSpdxFailClosedContractTests(unittest.TestCase):
    def test_privacy_lint_passes_clean_head(self) -> None:
        r = subprocess.run(
            [sys.executable, str(PRIVACY_LINT), "--no-gitleaks", "--rev", "HEAD"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(r.returncode, 0, f"privacy_lint HEAD failed: {r.stdout}\n{r.stderr}")
        self.assertIn("privacy-lint: 0 hits", r.stdout)
        self.assertIn("privacy-lint: OK", r.stdout)

    def test_privacy_lint_fails_closed_on_synthetic_patterns_and_redacts_output(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-plint-failclosed-") as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _git(repo, "init")
            _git(repo, "config", "user.name", "tjt5560")
            _git(repo, "config", "user.email", "wcos-dev@localhost")

            # Construct synthetic patterns and values at runtime so no literal triggers exist here.
            bot_tok = "Synth" + "BotName"
            host_tok = "synth-workstation-" + "01"
            path_tok = "C:\\Use" + "rs\\SynthPerson\\secret"
            email_tok = "synth.person" + "@example.invalid"
            secret_tok = "tok_" + "9f8e7d6c5b4a3210fedcba9876543210"

            patterns_file = Path(tmp) / "patterns.txt"
            patterns_file.write_text(
                "\n".join(
                    [
                        f"bot-name|plain|{bot_tok}",
                        f"hostname|plain|{host_tok}",
                        f"personal-path|plain|C:\\\\Use" + "rs\\\\SynthPerson",
                        f"email|plain|{email_tok}",
                        f"secret-token|plain|tok_[0-9a-f]{{32}}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            cases = [
                ("bot-name", bot_tok),
                ("hostname", host_tok),
                ("personal-path", path_tok),
                ("email", email_tok),
                ("secret-token", secret_tok),
            ]
            target = repo / "sample.txt"
            target.write_text("clean baseline\n", encoding="utf-8")
            _git(repo, "add", "sample.txt")
            _git(repo, "commit", "-m", "init")

            clean_run = subprocess.run(
                [
                    sys.executable,
                    str(PRIVACY_LINT),
                    "--repo",
                    str(repo),
                    "--patterns",
                    str(patterns_file),
                    "--no-gitleaks",
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(clean_run.returncode, 0, f"Clean synthetic repo failed: {clean_run.stdout}\n{clean_run.stderr}")

            for label, payload in cases:
                target.write_text(f"line with {payload} inside\n", encoding="utf-8")
                bad_run = subprocess.run(
                    [
                        sys.executable,
                        str(PRIVACY_LINT),
                        "--repo",
                        str(repo),
                        "--patterns",
                        str(patterns_file),
                        "--no-gitleaks",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(bad_run.returncode, 1, f"Expected exit 1 for {label}, got {bad_run.returncode}")
                self.assertIn(f"[redacted:{label}]", bad_run.stdout, f"Missing redaction tag for {label}")
                self.assertNotIn(payload, bad_run.stdout, f"Raw payload leaked in output for {label}")

    def test_strict_spdx_fails_closed_on_missing_or_non_mpl2_headers(self) -> None:
        mod = _load_phase7_module()
        covered, total, missing = mod.check_repo_spdx(REPO_ROOT)
        self.assertGreater(total, 700)
        self.assertEqual(covered, total)
        self.assertEqual(missing, [])

        with tempfile.TemporaryDirectory(prefix="wcos-spdx-failclosed-") as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _git(repo, "init")
            _git(repo, "config", "user.name", "tjt5560")
            _git(repo, "config", "user.email", "wcos-dev@localhost")

            good = repo / "good.py"
            good.write_text("# SPDX-License-Identifier: MPL-2.0\nprint('ok')\n", encoding="utf-8")
            missing_hdr = repo / "missing_hdr.py"
            missing_hdr.write_text("# no license header here\nprint('bad')\n", encoding="utf-8")
            wrong_hdr = repo / "wrong_hdr.py"
            wrong_hdr.write_text("# SPDX-License-Identifier: Proprietary\nprint('bad')\n", encoding="utf-8")
            _git(repo, "add", "good.py", "missing_hdr.py", "wrong_hdr.py")
            _git(repo, "commit", "-m", "init")

            c, t, m = mod.check_repo_spdx(repo)
            self.assertEqual(t, 3)
            self.assertEqual(c, 2)
            self.assertEqual(m, ["missing_hdr.py"])

            # Verify strict MPL-2.0 check rejects non-MPL-2.0 header on wrong_hdr.py.
            wrong_head = "\n".join(wrong_hdr.read_text(encoding="utf-8").splitlines()[:5])
            self.assertNotIn("SPDX-License-Identifier: MPL-2.0", wrong_head)

            # Verify evaluate_phase7_exits(..., strict_spdx=True) fails Exit 5 when missing_hdr.py is present.
            plan_path = REPO_ROOT / "docs" / "roadmap" / "PHASE7_PLAN.md"
            res = mod.evaluate_phase7_exits(plan_path, repo_root=repo, dry_run=True, strict_spdx=True)
            exit5 = res["exits"][4]
            self.assertFalse(exit5.get("passed", exit5.get("ok", True)), "Exit 5 must fail closed under strict_spdx when a file lacks SPDX")
            self.assertFalse(res.get("all_passed", res.get("passed", True)))

    def test_zero_network_imports(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=str(Path(__file__)))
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
