#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Run the same build and tests as make smoke or make smoke-all, with or without make.

Usage:
  python3 testing/smoke/run_smoke.py [smoke|smoke-all] [--only NAME ...]
"""

from __future__ import annotations

import argparse
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGETS = {"smoke": "fast", "smoke-all": "fast,slow"}
PELOADER = "compat/peloader"
SRC = ("src/pe.c", "src/loader.c", "src/win32.c")
HDR = ("src/pe.h", "src/win32.h")
BUILDS = (
    ("build/wcos-peload", "src/main.c", ()),
    ("build/test_pe", "tests/test_pe.c", ("-Isrc",)),
)


def run(cmd: list[str], cwd: Path) -> int:
    print("run_smoke: " + shlex.join(cmd), flush=True)
    try:
        code = subprocess.run(cmd, cwd=cwd, check=False).returncode
    except OSError as exc:
        print(f"run_smoke: cannot run {cmd[0]}: {exc}", file=sys.stderr, flush=True)
        return 127
    return 128 - code if code < 0 else code


def build_without_make(root: Path) -> int:
    base = root / PELOADER
    try:
        cc = shlex.split(os.environ.get("CC", "gcc"))
        cflags = shlex.split(os.environ.get("CFLAGS", "-O2 -g -std=c11 -Wall -Wextra -Wno-unused-parameter"))
        if not cc:
            raise ValueError("CC is empty")
        (base / "build").mkdir(parents=True, exist_ok=True)
        for output, extra, flags in BUILDS:
            target = base / output
            deps = [base / p for p in (*SRC, extra, *HDR)]
            missing = [str(p.relative_to(root)) for p in deps if not p.is_file()]
            if missing:
                raise ValueError("missing build inputs: " + ", ".join(missing))
            if target.is_file() and all(p.stat().st_mtime_ns <= target.stat().st_mtime_ns for p in deps):
                continue
            cmd = [*cc, *cflags, *flags, "-o", output, *SRC, extra]
            code = run(cmd, base)
            if code:
                return code
            if not target.is_file():
                raise ValueError(f"compiler did not produce {PELOADER}/{output}")
    except (OSError, ValueError) as exc:
        print(f"run_smoke: build failed: {exc}", file=sys.stderr, flush=True)
        return 1
    return 0


def subset_suite(root: Path, patterns: list[str]) -> str:
    text = (root / "testing/smoke/suite.toml").read_text(encoding="utf-8")
    original = tomllib.loads(text)
    blocks = re.split(r"(?m)^(?=\[\[test\]\][ \t]*$)", text)
    selected = []
    names = []
    for block in blocks[1:]:
        entry = tomllib.loads(block)["test"][0]
        if any(p in entry["name"] for p in patterns):
            selected.append(block)
            names.append(entry["name"])
    for pattern in patterns:
        if not any(pattern in name for name in names):
            raise ValueError(f"--only {pattern!r} matched 0 tests")
    result = "# SPDX-License-Identifier: MPL-2.0\n" + "".join(selected)
    expected = [t for t in original["test"] if any(p in t["name"] for p in patterns)]
    if tomllib.loads(result).get("test", []) != expected:
        raise ValueError("could not create a subset of the smoke suite")
    return result


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?", choices=tuple(TARGETS), default="smoke")
    ap.add_argument("--only", action="append", default=[], metavar="NAME",
                    help="run only tests whose names contain NAME; repeat to select several")
    ap.add_argument("--exclude-tags", default="", metavar="TAG,...")
    ap.add_argument("--results-dir")
    ap.add_argument("--require-non-root", action="store_true")
    ap.add_argument("--strict-xpass", action="store_true")
    ap.add_argument("--list", action="store_true", help="list selected tests without building or running them")
    args = ap.parse_args(argv)
    if any(not p for p in args.only):
        ap.error("--only must not be empty")

    filtered = bool(args.only or args.exclude_tags or args.results_dir or args.require_non_root
                    or args.strict_xpass or args.list)
    make = shutil.which("make")
    if make and not filtered:
        return run([make, args.target], root)

    with tempfile.TemporaryDirectory(prefix="wcos-smoke-") as tmp:
        options: list[str] = []
        if len(args.only) == 1:
            options += ["--only", args.only[0]]
        elif len(args.only) > 1:
            try:
                subset = subset_suite(root, args.only)
            except (OSError, ValueError, KeyError) as exc:
                print(f"run_smoke: {exc}", file=sys.stderr)
                return 2
            path = Path(tmp).resolve() / "suite.toml"
            path.write_text(subset, encoding="utf-8")
            options += ["--suite", str(path)]
        if args.exclude_tags:
            options += ["--exclude-tags", args.exclude_tags]
        if args.results_dir:
            options += ["--results-dir", str(Path(args.results_dir).absolute())]
        if args.require_non_root:
            options.append("--require-non-root")
        if args.strict_xpass:
            options.append("--strict-xpass")
        if args.list:
            options.append("--list")
        else:
            code = run([make, "all"], root) if make else build_without_make(root)
            if code:
                print(f"run_smoke: build failed (exit {code}); tests were not run", file=sys.stderr, flush=True)
                return code
        return run(["python3", "testing/smoke/smoke.py", "--tags", TARGETS[args.target], *options], root)


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main())
