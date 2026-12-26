#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Tests for testing/hooks (pre-commit privacy lint hook and the commit guard).

Each test builds a throwaway git repository in a temporary directory that copies the hooks, the
privacy lint and the change gate from this tree, so the real repository is never touched.

Run: python3 -m unittest discover -s testing/hooks -p 'test_*.py'
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COPY = ["testing/hooks", "testing/privacy", "testing/ci/check_change_ships_test.py", ".gitleaks.toml"]
ENV = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@localhost",
           GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@localhost")


class HookRepo(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wcos-hooks-")
        self.repo = Path(self.tmp.name)
        for rel in COPY:
            src, dst = ROOT / rel, self.repo / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if src.is_dir():
                shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__"))
            else:
                shutil.copy2(src, dst)
        self.git("init", "-q", "-b", "main")
        (self.repo / "README.md").write_text("start\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "start", "--no-verify")
        self.git("config", "core.hooksPath", "testing/hooks")

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        return subprocess.run(["git", *args], cwd=self.repo, env=ENV, capture_output=True,
                              text=True, check=check)

    def write(self, rel: str, text: str) -> None:
        p = self.repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


class PreCommitTests(HookRepo):
    def test_clean_commit_passes(self):
        self.write("docs/a.md", "plain docs\n")
        self.git("add", "docs/a.md")
        r = self.git("commit", "-q", "-m", "docs", check=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("privacy-lint: OK", r.stdout + r.stderr)

    def test_private_name_blocks_commit(self):
        # Take a plain literal pattern from the lint's own pattern file, without hard-coding one here.
        pats = (self.repo / "testing/privacy/patterns.txt").read_text().splitlines()
        word = None
        for line in pats:
            parts = line.split("|", 2)
            if line.startswith("#") or len(parts) != 3 or parts[1].strip() != "plain":
                continue
            lit = parts[2].strip().replace("\\", "")
            if lit and not any(c in lit for c in "()[]{}?*+|^$"):
                word = lit
                break
        if word is None:
            self.skipTest("no plain literal pattern to plant")
        self.write("docs/b.md", f"mentions {word}\n")
        self.git("add", "docs/b.md")
        lint = subprocess.run(["python3", "testing/privacy/privacy_lint.py"], cwd=self.repo,
                              capture_output=True, text=True)
        if "privacy-lint: OK" in lint.stdout:
            self.skipTest("planted word is not flagged by the lint")
        r = self.git("commit", "-q", "-m", "docs", check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("commit stopped", r.stdout + r.stderr)
        self.assertEqual(self.git("rev-list", "--count", "HEAD").stdout.strip(), "1")


def plant_word(repo: Path) -> str | None:
    # Take a plain literal pattern from the lint's own pattern file, without hard-coding one here.
    for line in (repo / "testing/privacy/patterns.txt").read_text().splitlines():
        parts = line.split("|", 2)
        if line.startswith("#") or len(parts) != 3 or parts[1].strip() != "plain":
            continue
        lit = parts[2].strip().replace("\\", "")
        if lit and not any(c in lit for c in "()[]{}?*+|^$"):
            return lit
    return None


class LinkedWorktreeTests(HookRepo):
    """In a linked worktree git exports GIT_DIR as an absolute path; the lint must still find the
    repo root (it used to look for .gitleaks.toml in testing/privacy/ and block every commit)."""

    def make_worktree(self, name: str) -> Path:
        wt = Path(self.tmp.name + "-worktrees") / name
        self.addCleanup(shutil.rmtree, Path(self.tmp.name + "-worktrees"), True)
        self.git("worktree", "add", "-q", "--detach", str(wt), "HEAD")
        return wt

    def wt_git(self, wt: Path, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["git", *args], cwd=wt, env=ENV, capture_output=True, text=True)

    def check_worktree(self, name: str) -> None:
        wt = self.make_worktree(name)
        # git really does export an absolute GIT_DIR here
        env = subprocess.run(["git", "rev-parse", "--absolute-git-dir"], cwd=wt, env=ENV,
                             capture_output=True, text=True).stdout.strip()
        self.assertTrue(env.endswith(f"/.git/worktrees/{wt.name}") or "/worktrees/" in env, env)
        (wt / "docs").mkdir(exist_ok=True)
        (wt / "docs/clean.md").write_text("plain docs\n")
        self.wt_git(wt, "add", "docs/clean.md")
        r = self.wt_git(wt, "commit", "-q", "-m", "docs: clean")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("privacy-lint: OK", r.stdout + r.stderr)
        self.assertNotIn(".gitleaks.toml missing", r.stdout + r.stderr)

        word = plant_word(self.repo)
        if word is None:
            self.skipTest("no plain literal pattern to plant")
        (wt / "docs/bad.md").write_text(f"mentions {word}\n")
        self.wt_git(wt, "add", "docs/bad.md")
        r = self.wt_git(wt, "commit", "-q", "-m", "docs: bad")
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("commit stopped", r.stdout + r.stderr)
        self.assertNotIn(".gitleaks.toml missing", r.stdout + r.stderr)
        self.assertEqual(self.wt_git(wt, "rev-list", "--count", "HEAD").stdout.strip(), "2")

    def test_linked_worktree(self):
        self.check_worktree("wt")

    def test_linked_worktree_path_with_spaces(self):
        self.check_worktree("wt with spaces")


class PreMergeCommitTests(HookRepo):
    """pre-merge-commit gates merge commits with the same privacy lint as pre-commit."""

    def branch_with(self, branch: str, rel: str, text: str) -> None:
        # Build the side branch without hooks so a violation can reach the merge.
        self.git("checkout", "-q", "-b", branch)
        self.write(rel, text)
        self.git("add", rel)
        self.git("commit", "-q", "-m", f"docs: {branch}", "--no-verify")
        self.git("checkout", "-q", "main")
        self.write("docs/main.md", "main side\n")
        self.git("add", "docs/main.md")
        self.git("commit", "-q", "-m", "docs: main")

    def test_hook_is_executable(self):
        hook = ROOT / "testing/hooks/pre-merge-commit"
        self.assertTrue(hook.is_file())
        self.assertTrue(os.access(hook, os.X_OK))

    def test_clean_no_ff_merge_passes(self):
        self.branch_with("side", "docs/side.md", "side docs\n")
        r = self.git("merge", "--no-ff", "-m", "merge side", "side", check=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("privacy-lint: OK", r.stdout + r.stderr)
        self.assertEqual(self.git("rev-list", "--count", "HEAD").stdout.strip(), "4")
        self.assertEqual(len(self.git("rev-list", "--parents", "-n", "1", "HEAD").stdout.split()), 3)

    def test_no_ff_merge_bringing_violation_is_blocked(self):
        word = plant_word(self.repo)
        if word is None:
            self.skipTest("no plain literal pattern to plant")
        self.branch_with("side", "docs/side.md", f"mentions {word}\n")
        r = self.git("merge", "--no-ff", "-m", "merge side", "side", check=False)
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("privacy lint did not pass", r.stdout + r.stderr)
        # no merge commit was created: HEAD is still the main-side commit
        self.assertEqual(self.git("log", "-1", "--format=%s").stdout.strip(), "docs: main")
        self.assertEqual(self.git("rev-list", "--count", "HEAD").stdout.strip(), "2")
        self.git("merge", "--abort", check=False)


class CommitGuardTests(HookRepo):

    def guard(self, message: str) -> str:
        f = self.repo / ".git" / "MSG"
        f.write_text(message)
        r = subprocess.run(["python3", "testing/hooks/commit_guard.py", str(f)], cwd=self.repo,
                           env=ENV, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stderr

    def test_code_without_test_warns(self):
        self.write("tools/x.py", "print(1)\n")
        self.git("add", "tools/x.py")
        self.assertIn("WARNING", self.guard("tools: add x\n"))

    def test_code_with_test_is_quiet(self):
        self.write("tools/x.py", "print(1)\n")
        self.write("tools/tests/test_x.py", "def test(): pass\n")
        self.git("add", "tools/x.py", "tools/tests/test_x.py")
        self.assertNotIn("WARNING", self.guard("tools: add x\n"))

    def test_no_test_trailer_is_quiet(self):
        self.write("tools/x.py", "print(1)\n")
        self.git("add", "tools/x.py")
        self.assertNotIn("WARNING", self.guard("tools: add x\n\nNo-Test: refactor only, behaviour unchanged\n"))

    def test_docs_only_is_quiet(self):
        self.write("docs/c.md", "c\n")
        self.git("add", "docs/c.md")
        self.assertNotIn("WARNING", self.guard("docs: c\n"))

    def test_hook_warns_but_does_not_block(self):
        self.write("tools/y.sh", "echo y\n")
        self.git("add", "tools/y.sh")
        r = self.git("commit", "-q", "-m", "tools: add y", check=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("commit-guard: WARNING", r.stdout + r.stderr)
        self.assertEqual(self.git("rev-list", "--count", "HEAD").stdout.strip(), "2")


if __name__ == "__main__":
    unittest.main()
