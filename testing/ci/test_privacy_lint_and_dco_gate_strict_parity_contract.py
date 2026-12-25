# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract for privacy_lint.py and check_change_ships_test.py.

Exercises both gates on isolated synthetic temporary git repositories:
  1. privacy_lint.py --no-gitleaks passes (exit 0) on a clean repo with the
     production patterns.txt, fails closed (exit != 0) on a real production
     plain-rule violation (scratch-path rule), and fails closed across plain,
     b64, and rot13 rules on synthetic bot-name, hostname, and personal-path
     fixtures without echoing raw matched values.
  2. check_change_ships_test.py --per-commit fails closed (exit != 0) on a
     source-only commit without a test or No-Test trailer, and passes (exit 0)
     on a clean DCO source+test commit and a clean DCO No-Test commit.
"""

from __future__ import annotations

import base64
import codecs
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PRIVACY_LINT = REPO_ROOT / "testing" / "privacy" / "privacy_lint.py"
PRIVACY_PATTERNS = REPO_ROOT / "testing" / "privacy" / "patterns.txt"
SHIPS_TEST_GATE = REPO_ROOT / "testing" / "ci" / "check_change_ships_test.py"


def _git(cwd: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "git",
            "-c",
            "user.name=tjt5560",
            "-c",
            "user.email=wcos-dev@localhost",
            *args,
        ],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def _init_temp_repo(root: pathlib.Path) -> str:
    res = _git(root, "init", "-b", "main")
    assert res.returncode == 0, res.stderr
    readme = root / "README.md"
    readme.write_text("# Synthetic WCOS gate fixture\n", encoding="utf-8")
    assert _git(root, "add", "README.md").returncode == 0
    c = _git(root, "commit", "-s", "-m", "init: seed synthetic fixture")
    assert c.returncode == 0, c.stderr
    return _git(root, "rev-parse", "HEAD").stdout.strip()


class PrivacyLintAndDcoGateStrictParityContractTest(unittest.TestCase):
    def test_privacy_lint_production_and_encoded_rules_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            repo = root / "repo"
            repo.mkdir()
            _init_temp_repo(repo)

            # 1. Clean repo passes production patterns.txt.
            clean_run = subprocess.run(
                [
                    sys.executable,
                    str(PRIVACY_LINT),
                    "--repo",
                    str(repo),
                    "--patterns",
                    str(PRIVACY_PATTERNS),
                    "--no-gitleaks",
                    "--rev",
                    "HEAD",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(
                clean_run.returncode,
                0,
                f"Expected clean repo to pass privacy_lint: stdout={clean_run.stdout} stderr={clean_run.stderr}",
            )

            # 2. Production plain rule (scratch-path rule) fails closed.
            scratch_payload = "".join(["/work", "space/scra", "tch/private.log"])
            leak_prod = repo / "note.txt"
            leak_prod.write_text(f"log={scratch_payload}\n", encoding="utf-8")
            self.assertEqual(_git(repo, "add", "note.txt").returncode, 0)
            self.assertEqual(_git(repo, "commit", "-s", "-m", "test: scratch path").returncode, 0)
            prod_fail = subprocess.run(
                [
                    sys.executable,
                    str(PRIVACY_LINT),
                    "--repo",
                    str(repo),
                    "--patterns",
                    str(PRIVACY_PATTERNS),
                    "--no-gitleaks",
                    "--rev",
                    "HEAD",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertNotEqual(prod_fail.returncode, 0, f"Expected scratch-path hit: {prod_fail.stdout}")
            self.assertNotIn(scratch_payload, prod_fail.stdout)
            self.assertEqual(_git(repo, "rm", "-f", "note.txt").returncode, 0)
            self.assertEqual(_git(repo, "commit", "-s", "-m", "test: remove note").returncode, 0)

            # 3. Synthetic patterns file exercising plain, b64, and rot13 encodings.
            syn_patterns = root / "synthetic_patterns.txt"
            bot_token = "SyntheticHelperBot"
            host_token = "sample-workstation-99"
            path_token = "C:/Users/sampleperson/secret"
            syn_patterns.write_text(
                "\n".join(
                    [
                        f"synth-bot|plain|{bot_token}",
                        f"synth-host|b64|{base64.b64encode(host_token.encode()).decode()}",
                        f"synth-path|rot13|{codecs.encode(path_token, 'rot_13')}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            for label, payload in (
                ("synth-bot", bot_token),
                ("synth-host", host_token),
                ("synth-path", path_token),
            ):
                f = repo / f"{label}.txt"
                f.write_text(f"value={payload}\n", encoding="utf-8")
                self.assertEqual(_git(repo, "add", f.name).returncode, 0)
                self.assertEqual(_git(repo, "commit", "-s", "-m", f"test: {label}").returncode, 0)
                bad = subprocess.run(
                    [
                        sys.executable,
                        str(PRIVACY_LINT),
                        "--repo",
                        str(repo),
                        "--patterns",
                        str(syn_patterns),
                        "--no-gitleaks",
                        "--rev",
                        "HEAD",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                self.assertNotEqual(bad.returncode, 0, f"Failed to catch {label}: {bad.stdout}")
                self.assertNotIn(payload, bad.stdout, f"Echoed raw secret for {label}")
                self.assertEqual(_git(repo, "rm", "-f", f.name).returncode, 0)
                self.assertEqual(_git(repo, "commit", "-s", "-m", f"test: rm {label}").returncode, 0)

    def test_change_ships_test_fails_closed_without_test_and_passes_with_test_or_trailer(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            base_sha = _init_temp_repo(repo)

            # 1. Source-only commit without test or No-Test trailer must FAIL closed.
            src_dir = repo / "compat" / "apps"
            src_dir.mkdir(parents=True, exist_ok=True)
            src_file = src_dir / "sample_mod.py"
            src_file.write_text("# SPDX-License-Identifier: MPL-2.0\nVALUE = 1\n", encoding="utf-8")
            self.assertEqual(_git(repo, "add", "compat/apps/sample_mod.py").returncode, 0)
            self.assertEqual(
                _git(repo, "commit", "-s", "-m", "compat: source-only change without test").returncode,
                0,
            )
            bad_head = _git(repo, "rev-parse", "HEAD").stdout.strip()
            fail_run = subprocess.run(
                [
                    sys.executable,
                    str(SHIPS_TEST_GATE),
                    "--per-commit",
                    "--base",
                    base_sha,
                    "--head",
                    bad_head,
                ],
                cwd=repo,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertNotEqual(
                fail_run.returncode,
                0,
                f"Expected source-only commit to fail closed: {fail_run.stdout} {fail_run.stderr}",
            )

            # 2. Source + test DCO commit must PASS.
            src_file.write_text("# SPDX-License-Identifier: MPL-2.0\nVALUE = 2\n", encoding="utf-8")
            test_dir = repo / "compat" / "apps" / "tests"
            test_dir.mkdir(parents=True, exist_ok=True)
            test_file = test_dir / "test_sample_mod.py"
            test_file.write_text("# SPDX-License-Identifier: MPL-2.0\nassert True\n", encoding="utf-8")
            self.assertEqual(
                _git(repo, "add", "compat/apps/sample_mod.py", "compat/apps/tests/test_sample_mod.py").returncode,
                0,
            )
            self.assertEqual(
                _git(repo, "commit", "-s", "-m", "compat: update sample_mod with test").returncode,
                0,
            )
            good_head = _git(repo, "rev-parse", "HEAD").stdout.strip()
            pass_run = subprocess.run(
                [
                    sys.executable,
                    str(SHIPS_TEST_GATE),
                    "--per-commit",
                    "--base",
                    bad_head,
                    "--head",
                    good_head,
                ],
                cwd=repo,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(
                pass_run.returncode,
                0,
                f"Expected source+test commit to pass: {pass_run.stdout} {pass_run.stderr}",
            )

            # 3. Docs-only DCO commit with No-Test trailer must PASS.
            doc_dir = repo / "docs"
            doc_dir.mkdir(exist_ok=True)
            (doc_dir / "NOTE.md").write_text("# Note\n", encoding="utf-8")
            self.assertEqual(_git(repo, "add", "docs/NOTE.md").returncode, 0)
            self.assertEqual(
                _git(
                    repo,
                    "commit",
                    "-s",
                    "-m",
                    "docs: add note",
                    "-m",
                    "No-Test: docs only",
                ).returncode,
                0,
            )
            doc_head = _git(repo, "rev-parse", "HEAD").stdout.strip()
            doc_run = subprocess.run(
                [
                    sys.executable,
                    str(SHIPS_TEST_GATE),
                    "--per-commit",
                    "--base",
                    good_head,
                    "--head",
                    doc_head,
                ],
                cwd=repo,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(
                doc_run.returncode,
                0,
                f"Expected No-Test docs commit to pass: {doc_run.stdout} {doc_run.stderr}",
            )


if __name__ == "__main__":
    unittest.main()
