#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract: offline full git-history secret scan and its pinned allowlist.

Builds throwaway git repos with synthetic secret-shaped values (assembled at runtime, never
committed literally) and checks that secret_leak_history_audit.py finds history-only leaks,
attributes them to the introducing commit, never prints the value, and honours only exact
blob+rule allowlist entries. Also validates the shipped allowlist against local history.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
PROTO = Path(__file__).resolve().parents[1]
REPO = PROTO.parents[1]
sys.path.insert(0, str(PROTO))

import secret_leak_history_audit as sh  # noqa: E402

FAKE_TOKEN = "gh" + "p_" + "Q7" * 18          # github-token shape, synthetic
FAKE_AWS = "AK" + "IA" + "Z9Y8X7W6V5U4T3S2"   # aws-access-key-id shape, synthetic
ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
ENV.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "HOME": os.devnull})


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@localhost",
                           "-c", "commit.gpgsign=false", *args], capture_output=True, text=True,
                          env=ENV, timeout=120, check=True).stdout.strip()


class HistoryAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-hist-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.repo = self.tmp / "r"
        self.repo.mkdir()
        git(self.repo, "init", "-q", "-b", "main")
        (self.repo / "clean.txt").write_text("nothing here\n")
        git(self.repo, "add", "clean.txt")
        git(self.repo, "commit", "-q", "-m", "clean")
        (self.repo / "leak.py").write_text(f'x = 1\ntoken = "{FAKE_TOKEN}"\n')
        (self.repo / "blob.bin").write_bytes(b"\0\0" + FAKE_AWS.encode())
        git(self.repo, "add", "leak.py", "blob.bin")
        git(self.repo, "commit", "-q", "-m", "leak")
        self.leak_commit = git(self.repo, "rev-parse", "HEAD")
        self.leak_blob = git(self.repo, "rev-parse", "HEAD:leak.py")
        git(self.repo, "rm", "-q", "leak.py")
        git(self.repo, "commit", "-q", "-m", "remove")  # history-only from here on

    def allowlist(self, entries: list) -> Path:
        p = self.tmp / f"allow{len(list(self.tmp.iterdir()))}.json"
        p.write_text(json.dumps({"schema": sh.ALLOWLIST_SCHEMA, "entries": entries}))
        return p

    def entry(self, rules: list[str], blob: str | None = None) -> dict:
        return {"blob": blob or self.leak_blob, "path": "leak.py", "rules": rules,
                "reason": "synthetic token in a throwaway contract repo"}

    def test_history_only_leak_found_and_attributed_without_value(self) -> None:
        out = self.tmp / "out" / "audit.json"
        out.parent.mkdir()
        doc = sh.run_history_audit(self.repo, allowlist_path=self.allowlist([]), out_path=out)
        self.assertFalse(doc["passed"])
        self.assertEqual(doc["findings"], [f"{self.leak_commit[:12]}:leak.py:2:github-token"])
        self.assertEqual(doc["commits"], 3)
        self.assertEqual(doc["skipped_binary_blobs"], 1)
        self.assertEqual(doc["raw_findings"], 1)
        text = out.read_text()
        self.assertEqual(oct(out.stat().st_mode & 0o777), "0o600")
        for value in (FAKE_TOKEN, FAKE_AWS):
            self.assertNotIn(value, text)
            self.assertNotIn(value, json.dumps(doc))

    def test_exact_blob_and_rule_allowlist_passes(self) -> None:
        doc = sh.run_history_audit(self.repo, allowlist_path=self.allowlist([self.entry(["github-token"])]))
        self.assertTrue(doc["passed"], doc["findings"])
        self.assertEqual(doc["allowlisted_findings"], 1)
        self.assertEqual(doc["stale_allowlist_entries"], [])

    def test_wrong_rule_or_blob_does_not_allowlist(self) -> None:
        doc = sh.run_history_audit(self.repo, allowlist_path=self.allowlist([
            self.entry(["slack-token"]), self.entry(["github-token"], blob="0" * 40)]))
        self.assertFalse(doc["passed"])
        self.assertEqual(len(doc["findings"]), 1)
        self.assertEqual(len(doc["stale_allowlist_entries"]), 2)

    def test_new_hit_in_allowlisted_file_still_fails(self) -> None:
        allow = self.allowlist([self.entry(["github-token"])])
        (self.repo / "leak.py").write_text(f'x = 2\ntoken = "{FAKE_TOKEN}"\n')
        git(self.repo, "add", "leak.py")
        git(self.repo, "commit", "-q", "-m", "reintroduce with different blob")
        doc = sh.run_history_audit(self.repo, allowlist_path=allow)
        self.assertFalse(doc["passed"])
        self.assertEqual(len(doc["findings"]), 1)

    def test_malformed_allowlists_fail_closed(self) -> None:
        bad = [
            [{"blob": "abc", "path": "leak.py", "rules": ["github-token"], "reason": "x" * 30}],
            [self.entry(["no-such-rule"])],
            [dict(self.entry(["github-token"]), path="/abs/leak.py")],
            [dict(self.entry(["github-token"]), reason="short")],
            [self.entry([])],
            [dict(self.entry(["github-token"]), extra=1)],
            [self.entry(["github-token"]), self.entry(["github-token"])],
        ]
        for entries in bad:
            with self.assertRaises(ValueError):
                sh.load_allowlist(self.allowlist(entries))
        p = self.tmp / "wrong-schema.json"
        p.write_text(json.dumps({"schema": "other", "entries": []}))
        with self.assertRaises(ValueError):
            sh.load_allowlist(p)

    def test_cli_exit_codes_and_no_values(self) -> None:
        for allow, rc in ((self.allowlist([]), 1), (self.allowlist([self.entry(["github-token"])]), 0)):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                got = sh.main(["--repo-root", str(self.repo), "--allowlist", str(allow)])
            self.assertEqual(got, rc)
            self.assertNotIn(FAKE_TOKEN, buf.getvalue())
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(sh.main(["--repo-root", str(self.tmp / "missing"),
                                      "--allowlist", str(self.allowlist([]))]), 2)
        self.assertFalse(json.loads(buf.getvalue())["passed"])


class ShippedAllowlistTests(unittest.TestCase):
    def test_shipped_allowlist_is_valid_and_pinned_to_local_history(self) -> None:
        allow = sh.load_allowlist(sh.DEFAULT_ALLOWLIST)
        self.assertGreater(len(allow), 0)
        doc = json.loads(sh.DEFAULT_ALLOWLIST.read_text())
        paths = {e["path"] for e in doc["entries"]}
        # Only tests, upstream vendor docs, or the one refactored audit module may be allowlisted.
        for p in paths:
            self.assertTrue("/tests/" in p or "/vendor/" in p
                            or p == "security/scanner-proto/release_security_audit.py", p)
        res = subprocess.run(["git", "-C", str(REPO), "rev-parse", "--is-shallow-repository"],
                             capture_output=True, text=True, timeout=60, check=False)
        if res.returncode != 0 or res.stdout.strip() != "false":
            self.skipTest("not a full local git checkout")
        oids = "\n".join(e["blob"] for e in doc["entries"]) + "\n"
        chk = subprocess.run(["git", "-C", str(REPO), "cat-file", "--batch-check"], input=oids,
                             capture_output=True, text=True, timeout=60, check=True).stdout
        missing = [ln for ln in chk.splitlines() if ln.endswith("missing")]
        self.assertEqual(missing, [])

    def test_tool_never_prints_match_groups(self) -> None:
        src = (PROTO / "secret_leak_history_audit.py").read_text()
        self.assertNotIn(".group(", src)
        self.assertIn("scan_text_for_secrets", src)


if __name__ == "__main__":
    unittest.main()
