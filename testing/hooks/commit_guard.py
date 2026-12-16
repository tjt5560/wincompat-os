#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Commit guard: warn when a commit touches code without a test or a "No-Test:" trailer.

Reuses the classification and verdict of the existing change gate,
testing/ci/check_change_ships_test.py (make change-gate), applied to the staged change
(git diff --cached HEAD) and the commit message being written.

    commit_guard.py [COMMIT_MSG_FILE]

Advisory only: always exits 0. Without COMMIT_MSG_FILE the message is taken as empty, so a
staged code change with no test is reported as a warning.
"""
from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "testing" / "ci" / "check_change_ships_test.py"


def load_gate():
    spec = importlib.util.spec_from_file_location("check_change_ships_test", GATE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def staged_files(root: Path) -> list[tuple[str, str]]:
    base = "HEAD"
    if subprocess.run(["git", "rev-parse", "--verify", "-q", "HEAD"], cwd=root,
                      capture_output=True).returncode != 0:
        base = subprocess.run(["git", "hash-object", "-t", "tree", "/dev/null"], cwd=root,
                              capture_output=True, text=True).stdout.strip()
    out = subprocess.run(["git", "diff", "--cached", base, "-z", "--name-status", "-M"], cwd=root,
                         capture_output=True, check=True).stdout.split(b"\0")
    res, i = [], 0
    while i < len(out) and out[i]:
        st = out[i].decode()
        if st[0] in "RC":
            res.append((st[0], out[i + 2].decode())); i += 3
        else:
            res.append((st[0], out[i + 1].decode())); i += 2
    return res


def check(root: Path, message: str) -> dict:
    gate = load_gate()
    return gate.judge(staged_files(root), message)


def main(argv: list[str]) -> int:
    try:
        root = Path(subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True,
                                   text=True, check=True).stdout.strip())
        message = Path(argv[1]).read_text(encoding="utf-8", errors="replace") if len(argv) > 1 else ""
        v = check(root, message)
    except Exception as e:  # advisory: never break a commit
        print(f"commit-guard: skipped ({e})", file=sys.stderr)
        return 0
    if v["status"] == "fail":
        print("commit-guard: WARNING: " + v["why"], file=sys.stderr)
        for p in v["source"][:10]:
            print(f"commit-guard:   code without test: {p}", file=sys.stderr)
        print("commit-guard: add a test, or a 'No-Test: <reason>' line to the commit message "
              "(advisory, commit not blocked).", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
