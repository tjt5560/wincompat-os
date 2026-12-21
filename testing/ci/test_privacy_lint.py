#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for testing/privacy/privacy_lint.py.

Uses throw-away git repos and injectable test patterns (made-up words, never real names).
Covers the working tree, the index (staged-only hits) and --rev.
gitleaks is disabled with --no-gitleaks except in the missing-binary case.
"""
import base64
import codecs
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

LINT = pathlib.Path(__file__).resolve().parents[1] / "privacy" / "privacy_lint.py"
FAKE = "Zorblax"          # stands in for a private name
FAKE2 = "Quuxville"       # stands in for a private host
SCRATCH = "/workspace/" + "scratch/"   # built at runtime so this file is not itself a lint hit


class LintCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = pathlib.Path(self.tmp.name)
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        self.patterns = self.repo / "patterns.txt"
        self.patterns.write_text(
            "# test patterns\n"
            f"owner-name|b64|{base64.b64encode(FAKE.lower().encode()).decode()}\n"
            f"old-hostname|rot13|{codecs.encode(FAKE2.lower(), 'rot13')}\n"
            f"scratch-path|plain|{SCRATCH}\n")

    def tearDown(self):
        self.tmp.cleanup()

    def add(self, rel, text):
        p = self.repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        subprocess.run(["git", "-C", str(self.repo), "add", rel], check=True)

    def run_lint(self, *extra):
        return subprocess.run([sys.executable, str(LINT), "--repo", str(self.repo), "--patterns",
                               str(self.patterns), "--no-gitleaks", *extra],
                              capture_output=True, text=True, timeout=60)

    def test_clean_repo_ok(self):
        self.add("docs/a.md", "hello world\n")
        p = self.run_lint()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("privacy-lint: 0 hits", p.stdout)
        self.assertIn("privacy-lint: OK", p.stdout)

    def test_planted_hit_fails_and_is_masked(self):
        self.add("docs/a.md", "clean line\nowned by " + FAKE.upper() + " today\n")
        self.add("src/b.txt", "host " + FAKE2 + " and " + SCRATCH + "bot/x\n")
        p = self.run_lint()
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("docs/a.md:2: owned by [redacted:owner-name] today", p.stdout)
        self.assertIn("src/b.txt:1: host [redacted:old-hostname] and [redacted:scratch-path]bot/x", p.stdout)
        self.assertIn("privacy-lint: 2 hits", p.stdout)
        self.assertNotIn("privacy-lint: OK", p.stdout)
        self.assertNotIn(FAKE.lower(), p.stdout.lower())
        self.assertNotIn(FAKE2.lower(), p.stdout.lower())

    def test_untracked_files_ignored(self):
        self.add("docs/a.md", "clean\n")
        (self.repo / "loose.txt").write_text(FAKE + "\n")
        p = self.run_lint()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_pattern_file_itself_not_flagged_when_tracked_plain(self):
        self.add("docs/a.md", "clean\n")
        plain = self.repo / "testing" / "privacy" / "patterns.txt"
        plain.parent.mkdir(parents=True)
        plain.write_text("scratch-path|plain|" + SCRATCH + "\nowner|plain|" + FAKE + "\n")
        subprocess.run(["git", "-C", str(self.repo), "add", "testing/privacy/patterns.txt"], check=True)
        p = subprocess.run([sys.executable, str(LINT), "--repo", str(self.repo), "--patterns", str(plain),
                            "--no-gitleaks"], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True)

    def test_staged_only_hit_is_found(self):
        self.add("docs/a.md", "owned by " + FAKE + "\n")
        self.git("-c", "user.name=t", "-c", "user.email=t@localhost", "commit", "-q", "-m", "base")
        (self.repo / "docs" / "a.md").write_text("clean now\n")   # working tree fixed, index still has the hit
        p = self.run_lint()
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("docs/a.md:1: [index-only] owned by [redacted:owner-name]", p.stdout)
        self.assertIn("privacy-lint: 1 hits", p.stdout)
        self.assertNotIn(FAKE.lower(), p.stdout.lower())

    def test_hit_in_both_is_reported_once(self):
        self.add("docs/a.md", "owned by " + FAKE + "\n")
        p = self.run_lint()
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertEqual(p.stdout.count("docs/a.md:1:"), 1)
        self.assertNotIn("-only]", p.stdout)
        self.assertIn("privacy-lint: 1 hits", p.stdout)

    def test_worktree_only_hit_is_tagged(self):
        self.add("docs/a.md", "clean\n")
        self.git("-c", "user.name=t", "-c", "user.email=t@localhost", "commit", "-q", "-m", "base")
        (self.repo / "docs" / "a.md").write_text("host " + FAKE2 + "\n")
        p = self.run_lint()
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("docs/a.md:1: [worktree-only] host [redacted:old-hostname]", p.stdout)

    def test_rev_lints_committed_content(self):
        self.add("docs/a.md", "owned by " + FAKE + "\n")
        self.git("-c", "user.name=t", "-c", "user.email=t@localhost", "commit", "-q", "-m", "bad")
        (self.repo / "docs" / "a.md").write_text("clean\n")
        self.git("add", "docs/a.md")
        p = self.run_lint("--rev", "HEAD")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("docs/a.md:1: owned by [redacted:owner-name]", p.stdout)
        p = self.run_lint()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_missing_gitleaks_is_skipped(self):
        self.add("docs/a.md", "clean\n")
        p = subprocess.run([sys.executable, str(LINT), "--repo", str(self.repo), "--patterns",
                            str(self.patterns), "--gitleaks", str(self.repo / "no-such-gitleaks")],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("gitleaks: skipped (binary not found)", p.stdout)


    def _make_gitleaks_stub(self, supports_dir):
        bindir = self.repo / "fakebin"
        bindir.mkdir(exist_ok=True)
        log = self.repo / "gitleaks.argv"
        stub = bindir / "gitleaks"
        help_cmds = "  dir         scan a directory\n  detect      detect secrets\n" if supports_dir else "  detect      detect secrets\n"
        stub.write_text(
            "#!/usr/bin/env python3\n"
            "import pathlib, sys\n"
            f"if len(sys.argv) == 2 and sys.argv[1] == '--help':\n"
            f"    print({help_cmds!r})\n"
            "    sys.exit(0)\n"
            f"pathlib.Path({str(log)!r}).write_text('\\n'.join(sys.argv[1:]))\n"
            "if '--report-path' in sys.argv:\n"
            "    pathlib.Path(sys.argv[sys.argv.index('--report-path') + 1]).write_text('[]')\n"
            "sys.exit(0)\n"
        )
        stub.chmod(0o755)
        self.add(".gitleaks.toml", "[extend]\nuseDefault = true\n")
        return bindir, stub, log

    def test_gitleaks_uses_path_and_detect_no_git_when_dir_absent(self):
        self.add("docs/a.md", "clean\n")
        bindir, _stub, log = self._make_gitleaks_stub(supports_dir=False)
        env = dict(os.environ)
        env.pop("PRIVACY_LINT_GITLEAKS", None)
        env["PATH"] = f"{bindir}:{env.get('PATH', '')}"
        p = subprocess.run([sys.executable, str(LINT), "--repo", str(self.repo), "--patterns",
                            str(self.patterns)], capture_output=True, text=True, timeout=60, env=env)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("gitleaks: OK (0 leaks in staged tracked content)", p.stdout)
        argv = log.read_text().splitlines()
        self.assertEqual(argv[:3], ["detect", "--no-git", "--source"])

    def test_gitleaks_uses_dir_subcommand_when_supported(self):
        self.add("docs/a.md", "clean\n")
        _bindir, stub, log = self._make_gitleaks_stub(supports_dir=True)
        p = subprocess.run([sys.executable, str(LINT), "--repo", str(self.repo), "--patterns",
                            str(self.patterns), "--gitleaks", str(stub)],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("gitleaks: OK (0 leaks in staged tracked content)", p.stdout)
        argv = log.read_text().splitlines()
        self.assertEqual(argv[0], "dir")


if __name__ == "__main__":
    unittest.main()
