#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Fail when a committed contract test is missing from testing/smoke/suite.toml.

Offline and host-only. Only files committed in the selected git revision are
considered; uncommitted work by other teams is ignored. By default the working
tree's suite is checked, so a registration can be verified before committing.
Use --committed to check the suite stored in the same revision.
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import posixpath
import shlex
import subprocess
import sys
import tomllib
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]
SCOPE = ("kernel", "compat", "security", "shell", "testing")
SUITE_PATH = "testing/smoke/suite.toml"

# Exact paths only. Every exception needs a reason.
ALLOWLIST: dict[str, str] = {
    "security/scanner-proto/tests/test_broker.py": (
        "Intentional standalone entry; executed by security/scanner-proto/tests/smoke.sh "
        "through the registered security.scanner-proto suite."
    ),
    "testing/contracts/test_security_broker_contract.py": (
        "Intentional standalone contract; executed by testing.contracts.security-broker "
        "through unittest discovery."
    ),
    "testing/contracts/test_verifier_cli_contract.py": (
        "Intentional standalone contract; executed by make test-contracts in the CI rust job."
    ),
}


class CheckError(RuntimeError):
    """The check could not read or parse its inputs."""


def _git(root: Path, *args: str) -> bytes:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CheckError(f"cannot run git: {exc}") from exc
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise CheckError(f"git {args[0]} failed: {detail}")
    return proc.stdout


def is_contract(path: str) -> bool:
    p = PurePosixPath(path)
    return (
        len(p.parts) > 1
        and p.parts[0] in SCOPE
        and fnmatch.fnmatchcase(p.name, "*contract*.py")
    )


def _tokens(cmd: str) -> list[str]:
    lexer = shlex.shlex(cmd, posix=True, punctuation_chars=";&|()")
    lexer.whitespace_split = True
    lexer.commenters = "#"
    try:
        return list(lexer)
    except ValueError as exc:
        raise CheckError(f"cannot parse suite command: {exc}") from exc


def _normalize(token: str) -> str:
    if token.startswith("--") and "=" in token:
        token = token.split("=", 1)[1]
    while token.startswith("./"):
        token = token[2:]
    return token


def collect_references(suite: dict) -> tuple[set[str], list[tuple[str, str]]]:
    tests = suite.get("test")
    if not isinstance(tests, list):
        raise CheckError("suite has no [[test]] list")
    refs: set[str] = set()
    discoveries: list[tuple[str, str]] = []

    def visit(cmd: str, depth: int = 0) -> None:
        tokens = _tokens(cmd)
        for i, tok in enumerate(tokens):
            norm = _normalize(tok)
            refs.add(norm)
            if depth < 2 and tok in {"-c", "-lc"} and i + 1 < len(tokens):
                nested = tokens[i + 1]
                if any(ch.isspace() for ch in nested):
                    visit(nested, depth + 1)
            if tok == "discover" and i >= 1 and tokens[i - 1] == "unittest":
                start = "."
                pattern = "test*.py"
                j = i + 1
                while j < len(tokens) and tokens[j] not in {";", "&&", "||", "|", "&"}:
                    arg = tokens[j]
                    if arg in {"-s", "--start-directory", "-p", "--pattern"} and j + 1 < len(tokens):
                        if arg in {"-s", "--start-directory"}:
                            start = tokens[j + 1]
                        else:
                            pattern = tokens[j + 1]
                        j += 2
                        continue
                    if arg.startswith("--start-directory="):
                        start = arg.split("=", 1)[1]
                    elif arg.startswith("--pattern="):
                        pattern = arg.split("=", 1)[1]
                    j += 1
                discoveries.append((posixpath.normpath(start), pattern))

    for entry in tests:
        if not isinstance(entry, dict) or not isinstance(entry.get("cmd"), str):
            raise CheckError("suite entry is missing a string cmd")
        visit(entry["cmd"])
    return refs, discoveries


def is_registered(path: str, refs: set[str], discoveries: list[tuple[str, str]]) -> bool:
    if path in refs:
        return True
    dotted = path[:-3].replace("/", ".")
    if dotted in refs:
        return True
    p = PurePosixPath(path)
    for start, pattern in discoveries:
        # Discovery recurses only into Python packages; require the same directory.
        if str(p.parent) == start and fnmatch.fnmatchcase(p.name, pattern):
            return True
    return False


def evaluate(
    files: list[str],
    suite: dict,
    allowlist: dict[str, str] | None = None,
) -> dict:
    allowed = ALLOWLIST if allowlist is None else allowlist
    refs, discoveries = collect_references(suite)
    contracts = sorted({f for f in files if is_contract(f)})
    missing: list[str] = []
    exempt: list[str] = []
    registered = 0
    for path in contracts:
        if is_registered(path, refs, discoveries):
            registered += 1
        elif path in allowed:
            exempt.append(path)
        else:
            missing.append(path)
    return {
        "contracts": len(contracts),
        "registered": registered,
        "exempt": exempt,
        "missing": missing,
    }


def run_check(root: Path, rev: str = "HEAD", committed: bool = False) -> dict:
    # Resolve first so an option-like revision cannot be passed to git as an option.
    commit = _git(root, "rev-parse", "--verify", "--end-of-options", f"{rev}^{{commit}}").decode().strip()
    raw = _git(root, "ls-tree", "-r", "-z", "--name-only", commit, "--", *SCOPE)
    files = [f.decode("utf-8", errors="surrogateescape") for f in raw.split(b"\0") if f]
    try:
        if committed:
            data = _git(root, "show", f"{commit}:{SUITE_PATH}")
        else:
            data = (root / SUITE_PATH).read_bytes()
        suite = tomllib.loads(data.decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise CheckError(f"cannot read {SUITE_PATH}: {exc}") from exc
    return evaluate(files, suite)


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root")
    parser.add_argument("--rev", default="HEAD", help="git revision whose committed files are checked")
    parser.add_argument("--committed", action="store_true", help="also read suite.toml from the selected revision")
    args = parser.parse_args(argv)
    try:
        result = run_check(args.root, args.rev, args.committed)
    except CheckError as exc:
        print(f"contract-registration: ERROR: {exc}", file=sys.stderr)
        return 2
    if result["missing"]:
        for path in result["missing"]:
            print(f"contract-registration: missing from {SUITE_PATH}: {path}")
        print("contract-registration: FAIL")
        return 1
    print(
        "contract-registration: PASS "
        f"(contracts={result['contracts']}, registered={result['registered']}, "
        f"allowlisted={len(result['exempt'])})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
