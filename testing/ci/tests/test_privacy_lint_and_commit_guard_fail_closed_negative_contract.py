#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline fail-closed negative/edge-case contract test for privacy_lint.py and commit_guard.py."""
from __future__ import annotations

import ast
import base64
import codecs
import importlib.util
import json
import os
import pathlib
import py_compile
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
PRIVACY_LINT = ROOT / "testing" / "privacy" / "privacy_lint.py"
COMMIT_GUARD = ROOT / "testing" / "hooks" / "commit_guard.py"
PRE_COMMIT_HOOK = ROOT / "testing" / "hooks" / "pre-commit"
COMMIT_MSG_HOOK = ROOT / "testing" / "hooks" / "commit-msg"
RUST_JSON = ROOT / "security" / "rust-verifier" / "src" / "json.rs"
SHELL_JSON = ROOT / "shell" / "native" / "src" / "json.rs"

NETWORK_IMPORTS = {"urllib", "http", "socket", "ssl", "ftplib", "smtplib", "requests", "httpx", "aiohttp"}


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    if extra:
        env.update(extra)
    return env


def _run_py(
    script: pathlib.Path,
    args: list[str],
    *,
    cwd: pathlib.Path,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-W", "error::ResourceWarning", str(script), *args],
        cwd=str(cwd),
        env=_clean_env(extra_env),
        capture_output=True,
        text=True,
        timeout=30,
    )


def _git(repo: pathlib.Path, *args: str) -> str:
    env = _clean_env(
        {
            "GIT_AUTHOR_NAME": "tjt5560",
            "GIT_AUTHOR_EMAIL": "wcos-dev@localhost",
            "GIT_COMMITTER_NAME": "tjt5560",
            "GIT_COMMITTER_EMAIL": "wcos-dev@localhost",
        }
    )
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(repo: pathlib.Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    (repo / "README.md").write_text("clean baseline\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-q", "-m", "seed\n\nSigned-off-by: tjt5560 <wcos-dev@localhost>")


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PrivacyLintAndCommitGuardFailClosedNegativeContractTest(unittest.TestCase):
    def test_privacy_lint_detects_leaks_redacts_output_and_rejects_malformed_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            repo = base / "repo"
            _init_repo(repo)

            # Synthetic patterns (plain, b64, rot13) — never real personal data
            tok_pii = "SYNTHETIC_PII_MARKER_991"
            tok_tel = "telemetry.example.invalid/collect"
            tok_sec = "SYNTH_SECRET_TOKEN_7742"
            pats = base / "patterns.txt"
            pats.write_text(
                "\n".join(
                    [
                        "# synthetic test patterns",
                        f"pii|plain|{tok_pii}",
                        f"telemetry|b64|{base64.b64encode(tok_tel.encode()).decode()}",
                        f"secret|rot13|{codecs.encode(tok_sec, 'rot13')}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            # 1. Clean repo passes
            r_clean = _run_py(
                PRIVACY_LINT,
                ["--repo", str(repo), "--patterns", str(pats), "--no-gitleaks"],
                cwd=base,
            )
            self.assertEqual(r_clean.returncode, 0, r_clean.stdout + r_clean.stderr)
            self.assertIn("privacy-lint: 0 hits", r_clean.stdout)
            self.assertIn("privacy-lint: OK", r_clean.stdout)

            # 2. Staged + committed PII/telemetry/secret leaks fail closed (exit 1) and redact matches
            leak_file = repo / "leak.txt"
            leak_file.write_text(
                f"a={tok_pii}\nb=https://{tok_tel}\nc={tok_sec}\n",
                encoding="utf-8",
            )
            _git(repo, "add", "leak.txt")
            r_staged = _run_py(
                PRIVACY_LINT,
                ["--repo", str(repo), "--patterns", str(pats), "--no-gitleaks"],
                cwd=base,
            )
            self.assertEqual(r_staged.returncode, 1, r_staged.stdout + r_staged.stderr)
            self.assertIn("privacy-lint: 3 hits", r_staged.stdout)
            self.assertIn("[redacted:pii]", r_staged.stdout)
            self.assertIn("[redacted:telemetry]", r_staged.stdout)
            self.assertIn("[redacted:secret]", r_staged.stdout)
            for raw in (tok_pii, tok_tel, tok_sec):
                self.assertNotIn(raw, r_staged.stdout)

            # Commit the leak and verify --rev HEAD catches it
            _git(repo, "commit", "-q", "-m", "commit leak")
            r_rev = _run_py(
                PRIVACY_LINT,
                ["--repo", str(repo), "--patterns", str(pats), "--no-gitleaks", "--rev", "HEAD"],
                cwd=base,
            )
            self.assertEqual(r_rev.returncode, 1, r_rev.stdout + r_rev.stderr)
            self.assertIn("privacy-lint: 3 hits", r_rev.stdout)

            # Clean committed file and verify worktree-only vs index-only tagging
            leak_file.write_text("clean\n", encoding="utf-8")
            _git(repo, "add", "leak.txt")
            _git(repo, "commit", "-q", "-m", "clean leak")
            leak_file.write_text(f"wt={tok_pii}\n", encoding="utf-8")
            r_wt = _run_py(
                PRIVACY_LINT,
                ["--repo", str(repo), "--patterns", str(pats), "--no-gitleaks"],
                cwd=base,
            )
            self.assertEqual(r_wt.returncode, 1, r_wt.stdout + r_wt.stderr)
            self.assertIn("[worktree-only]", r_wt.stdout)
            leak_file.write_text("clean\n", encoding="utf-8")

            # 3. Gitleaks integration: missing .gitleaks.toml and non-zero gitleaks findings fail closed (exit 1)
            fake_gl = base / "fake-gitleaks.py"
            fake_gl.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "if '--help' in sys.argv:\n"
                "    print('  dir  scan directory')\n"
                "    sys.exit(0)\n"
                "rp = sys.argv[sys.argv.index('--report-path') + 1]\n"
                "with open(rp, 'w', encoding='utf-8') as f:\n"
                "    json.dump([{'File': 'leak.txt', 'StartLine': 1, 'RuleID': 'synth-rule'}], f)\n"
                "sys.exit(1)\n",
                encoding="utf-8",
            )
            fake_gl.chmod(0o755)
            r_no_cfg = _run_py(
                PRIVACY_LINT,
                ["--repo", str(repo), "--patterns", str(pats), "--gitleaks", str(fake_gl)],
                cwd=base,
            )
            self.assertEqual(r_no_cfg.returncode, 1, r_no_cfg.stdout + r_no_cfg.stderr)
            self.assertIn(".gitleaks.toml missing", r_no_cfg.stdout)

            (repo / ".gitleaks.toml").write_text("title = 'test'\n", encoding="utf-8")
            r_gl_fail = _run_py(
                PRIVACY_LINT,
                ["--repo", str(repo), "--patterns", str(pats), "--gitleaks", str(fake_gl)],
                cwd=base,
            )
            self.assertEqual(r_gl_fail.returncode, 1, r_gl_fail.stdout + r_gl_fail.stderr)
            self.assertIn("gitleaks: FAILED (1 finding(s)", r_gl_fail.stdout)
            self.assertIn("[redacted:secret]", r_gl_fail.stdout)

            # 4. Malformed pattern files, symlinks, traversal, /dev, and unsafe --rev fail closed
            bad_malformed = base / "bad_malformed.txt"
            bad_malformed.write_text("not-enough-pipes\n", encoding="utf-8")
            bad_enc = base / "bad_enc.txt"
            bad_enc.write_text("lbl|hex|4142\n", encoding="utf-8")
            bad_rx = base / "bad_rx.txt"
            bad_rx.write_text("lbl|plain|[unclosed\n", encoding="utf-8")
            sym_pats = base / "sym_pats.txt"
            sym_pats.symlink_to(pats)

            for bad_args in (
                ["--repo", str(repo), "--patterns", str(bad_malformed), "--no-gitleaks"],
                ["--repo", str(repo), "--patterns", str(bad_enc), "--no-gitleaks"],
                ["--repo", str(repo), "--patterns", str(bad_rx), "--no-gitleaks"],
                ["--repo", str(repo), "--patterns", str(sym_pats), "--no-gitleaks"],
                ["--repo", str(repo), "--patterns", str(base / ".." / "patterns.txt"), "--no-gitleaks"],
                ["--repo", str(repo), "--patterns", "/dev/null", "--no-gitleaks"],
                ["--repo", str(repo), "--patterns", str(pats), "--no-gitleaks", "--rev", "-evil"],
                ["--repo", str(repo), "--patterns", str(pats), "--no-gitleaks", "--rev", "bad ref"],
            ):
                r_bad = _run_py(PRIVACY_LINT, bad_args, cwd=base)
                self.assertNotEqual(r_bad.returncode, 0, f"{bad_args} unexpectedly succeeded")

    def test_commit_guard_negative_verdicts_and_unsafe_message_paths(self) -> None:
        cg = _load_module("commit_guard_neg_mod", COMMIT_GUARD)
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            repo = base / "repo"
            _init_repo(repo)

            # Stage a source file without a test
            (repo / "src").mkdir()
            (repo / "src" / "feature.py").write_text("VALUE = 1\n", encoding="utf-8")
            _git(repo, "add", "src/feature.py")

            # 1. Missing test & no No-Test trailer -> verdict fail, CLI warns on stderr (advisory exit 0)
            v_fail = cg.check(repo, "add feature without test\n")
            self.assertEqual(v_fail["status"], "fail")
            self.assertEqual(v_fail["source"], ["src/feature.py"])

            msg_no_test = base / "msg_no_test.txt"
            msg_no_test.write_text("add feature without test\n", encoding="utf-8")
            r_warn = _run_py(COMMIT_GUARD, [str(msg_no_test)], cwd=repo)
            self.assertEqual(r_warn.returncode, 0, r_warn.stderr)
            self.assertIn("commit-guard: WARNING:", r_warn.stderr)

            # 2. Invalid/short No-Test trailer -> still warns
            msg_short = base / "msg_short.txt"
            msg_short.write_text("add feature\n\nNo-Test: short\n", encoding="utf-8")
            self.assertEqual(cg.check(repo, msg_short.read_text(encoding="utf-8"))["status"], "fail")
            r_short = _run_py(COMMIT_GUARD, [str(msg_short)], cwd=repo)
            self.assertEqual(r_short.returncode, 0, r_short.stderr)
            self.assertIn("commit-guard: WARNING:", r_short.stderr)

            # 3. Valid No-Test trailer -> passes with no warning
            msg_valid = base / "msg_valid.txt"
            msg_valid.write_text("add feature\n\nNo-Test: pure wiring refactor\n", encoding="utf-8")
            self.assertEqual(cg.check(repo, msg_valid.read_text(encoding="utf-8"))["status"], "pass")
            r_ok = _run_py(COMMIT_GUARD, [str(msg_valid)], cwd=repo)
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertNotIn("WARNING:", r_ok.stderr)

            # 4. Unsafe COMMIT_MSG_FILE inputs rejected by _assert_safe_path/_read_regular_text
            sym_msg = base / "msg_sym.txt"
            sym_msg.symlink_to(msg_no_test)
            big_msg = base / "msg_big.txt"
            big_msg.write_text("A" * (cg.MAX_MSG_BYTES + 1024), encoding="utf-8")

            for bad_path in (base / ".." / "msg.txt", pathlib.Path("/dev/null"), sym_msg):
                with self.assertRaises(ValueError):
                    cg._assert_safe_path(bad_path)
            with self.assertRaises(ValueError):
                cg._read_regular_text(big_msg, cg.MAX_MSG_BYTES)

            # CLI skips safely (advisory rc=0) on unsafe message paths
            for bad_arg in (str(base / ".." / "msg.txt"), "/dev/null", str(sym_msg), str(big_msg)):
                r_skip = _run_py(COMMIT_GUARD, [bad_arg], cwd=repo)
                self.assertEqual(r_skip.returncode, 0, r_skip.stderr)
                self.assertIn("commit-guard: skipped", r_skip.stderr)

    def test_hooks_hygiene_zero_network_imports_and_json_rs_parity(self) -> None:
        for path in (PRIVACY_LINT, COMMIT_GUARD, PRE_COMMIT_HOOK, COMMIT_MSG_HOOK):
            self.assertTrue(path.is_file(), f"missing {path}")
            mode = stat.S_IMODE(path.stat().st_mode)
            self.assertTrue(mode & stat.S_IXUSR, f"{path} must be executable")
            head = path.read_text(encoding="utf-8").splitlines()[:5]
            self.assertTrue(any("SPDX-License-Identifier:" in line for line in head), f"missing SPDX in {path}")

        for py_path in (PRIVACY_LINT, COMMIT_GUARD):
            py_compile.compile(str(py_path), doraise=True)
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], NETWORK_IMPORTS, str(py_path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], NETWORK_IMPORTS, str(py_path))

        pre_text = PRE_COMMIT_HOOK.read_text(encoding="utf-8")
        self.assertIn("privacy_lint.py", pre_text)
        self.assertIn("exit 1", pre_text)
        self.assertIn("commit_guard.py", COMMIT_MSG_HOOK.read_text(encoding="utf-8"))
        self.assertEqual(RUST_JSON.read_bytes(), SHELL_JSON.read_bytes())


if __name__ == "__main__":
    unittest.main()
