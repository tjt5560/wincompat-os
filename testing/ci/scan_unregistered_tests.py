#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Find hidden red tests: tracked test_*.py files that no testing/smoke/suite.toml entry runs.

A test that nothing runs can stay red for weeks without anyone noticing. This scan lists every
tracked test_*.py, decides which ones suite.toml runs (a path or dotted module in an entry's cmd,
or a `unittest discover -s DIR -p PATTERN` that matches it), and runs each unregistered file once
with `python3 -W error::ResourceWarning -m unittest FILE` under `nice -n 19` with a timeout.

It only reports. It does not register, fix or delete anything; the owning team decides.
Owners come from the top-level folder (the WORKBOARD's default ownership). A file that a Makefile,
shell script or workflow mentions is flagged as `referenced_elsewhere`, because it may run there.

Script-style tests: when the unittest run fails, errors on import or runs no tests, and a
Makefile/script/workflow runs the file as `python3 PATH`, the scan reruns it once as `python3 PATH`
from the directory where PATH resolves to that file (the referencing file's folder or one of its
parents), the way it is referenced. An unreferenced file that unittest cannot load is rerun once as
`python3 FILE` from the repo root. Its result then counts, and `ran_as` says how it ran
("unittest", "script:<cwd>" or "script-unreferenced:."), with the unittest status kept in
`unittest_status`.

Host-only and offline: no QEMU, no network. Run it on a clean clone.
Output: summary.json (schema wcos.testing.unregistered_tests.v1, integers and strings only) and
report.md grouped by owner, in --out (default: a git-ignored folder under testing/results/).
Exit 0 when no unregistered file fails, 1 when any fails or times out, 2 on usage errors.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
import time
import tomllib
from datetime import datetime
from pathlib import Path, PurePosixPath

SCHEMA = "wcos.testing.unregistered_tests.v1"
OWNERS = {"kernel": "Kernel", "compat": "Compat", "security": "Security", "shell": "Shell",
          "testing": "Testing", "installer": "Installer (on hold)"}
DOC_OWNERS = {"docs/compat": "Compat", "docs/security": "Security"}
TEST_NAME = re.compile(r"(^|/)test_[^/]*\.py$")
LOAD_PROBLEM = re.compile(r"NO TESTS RAN|^Ran 0 tests|ImportError|ModuleNotFoundError|"
                          r"Failed to import test module", re.M)
DISCOVER = re.compile(r"discover\s+(?:.*?\s)?-s\s+(\S+)(?:\s+.*?-p\s+(\S+))?")
REF_FILES = re.compile(r"(^|/)(Makefile|[^/]*\.mk|[^/]*\.sh|[^/]*\.ya?ml)$")


def owner_of(path: str) -> str:
    for prefix, owner in DOC_OWNERS.items():
        if path.startswith(prefix + "/"):
            return owner
    top = path.split("/", 1)[0]
    return OWNERS.get(top, f"Unowned ({top})")


def tracked_files(repo: Path) -> list[str]:
    res = subprocess.run(["git", "-C", str(repo), "ls-files", "-z"], capture_output=True, check=True)
    return [p for p in res.stdout.decode("utf-8", "replace").split("\0") if p]


def registered(tests: list[str], suite_cmds: list[str]) -> set[str]:
    blob = "\n".join(suite_cmds)
    found = set()
    discovers = []
    for cmd in suite_cmds:
        for m in DISCOVER.finditer(cmd):
            discovers.append((m.group(1).rstrip("/"), m.group(2) or "test*.py"))
    for t in tests:
        module = t[:-3].replace("/", ".")
        if re.search(rf"(^|[\s'\"=/]){re.escape(t)}($|[\s'\":])", blob) or \
           re.search(rf"(^|[\s'\"]){re.escape(module)}($|[\s'\".])", blob):
            found.add(t)
            continue
        p = PurePosixPath(t)
        for d, pat in discovers:
            if str(p.parent) == d and fnmatch.fnmatch(p.name, pat.strip("'\"")):
                found.add(t)
                break
    return found


def referenced_elsewhere(repo: Path, files: list[str], tests: list[str]) -> set[str]:
    texts = []
    for f in files:
        if REF_FILES.search(f) and f != "testing/smoke/suite.toml":
            try:
                texts.append((repo / f).read_text(encoding="utf-8", errors="replace"))
            except OSError:
                pass
    blob = "\n".join(texts)
    return {t for t in tests if t in blob or PurePosixPath(t).name in blob}


def script_invocations(repo: Path, files: list[str], test: str) -> list[tuple[str, str]]:
    """(cwd relative to repo, path argument) for each `python3 PATH` that runs this test file."""
    name = PurePosixPath(test).name
    target = (repo / test).resolve()
    found: list[tuple[str, str]] = []
    for f in files:
        if not REF_FILES.search(f) or f == "testing/smoke/suite.toml":
            continue
        try:
            text = (repo / f).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if name not in text:
            continue
        dirs = [PurePosixPath(f).parent]
        while dirs[-1] != PurePosixPath("."):
            dirs.append(dirs[-1].parent)
        for line in text.splitlines():
            m = re.search(r"\bpython3?\s+(?:-\S+\s+)*([\"']?)(\S*" + re.escape(name) + r")\1(?=\s|$|;|&|\|)", line)
            if not m:
                continue
            arg = m.group(2)
            for d in dirs:
                cwd = repo / d
                if (cwd / arg).resolve() == target:
                    if (str(d), arg) not in found:
                        found.append((str(d), arg))
                    break
    return found


def run_cmd(cwd: Path, argv: list[str], timeout: int) -> tuple[str, int, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    env["PYTHONDONTWRITEBYTECODE"] = "1"  # leave the clone exactly as it was
    try:
        res = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout, check=False)
        return ("pass" if res.returncode == 0 else "fail"), res.returncode, res.stdout + res.stderr
    except subprocess.TimeoutExpired as e:
        raw = e.stdout or b""
        return "timeout", 124, raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw


def run_one(repo: Path, test: str, timeout: int, runner: list[str], script_runner: list[str] | None = None,
            invocations: list[tuple[str, str]] | None = None) -> dict:
    t0 = time.monotonic()
    status, rc, out = run_cmd(repo, runner + [test], timeout)
    ran_as, unittest_status = "unittest", status
    if script_runner is not None and status != "timeout" and (status == "fail" or LOAD_PROBLEM.search(out)):
        tries = [(d, a, f"script:{d}") for d, a in (invocations or [])]
        if not tries and LOAD_PROBLEM.search(out):
            tries = [(".", test, "script-unreferenced:.")]
        if tries:
            d, arg, ran_as = tries[0]
            status, rc, out = run_cmd(repo / d, script_runner + [arg], timeout)
    r = _classify(test, status, rc, out, t0)
    r["ran_as"], r["unittest_status"] = ran_as, unittest_status
    return r


def _classify(test: str, status: str, rc: int, out: str, t0: float) -> dict:
    lines = [l for l in out.splitlines() if l.strip()]
    tail = lines[-1].strip()[:200] if lines else ""
    head = next((i for i, l in enumerate(lines) if l.startswith(("FAIL:", "ERROR:"))), None)
    start = head if head is not None else 0
    why = next((l.strip() for l in lines[start:] if re.match(r"\s*\w*(Error|Exception)\b.*:", l)), "")
    failure = " | ".join(x for x in (lines[head].strip() if head is not None else "", why) if x)[:300]
    if status == "pass" and re.search(r"^OK \(skipped=\d+\)", out, re.M):
        status = "pass-with-skips"
    return {"path": test, "status": status, "exit": rc, "duration_ms": int((time.monotonic() - t0) * 1000),
            "last_line": tail, "first_failure": failure}


def report_md(summary: dict) -> str:
    out = [f"# Unregistered test scan ({summary['rev']})", "",
           f"Tracked test files: {summary['tracked_tests']}. Registered in suite.toml: {summary['registered']}. "
           f"Unregistered: {summary['unregistered']} ({summary['failed']} failed, {summary['timed_out']} timed out, "
           f"{summary['passed']} passed).", ""]
    for owner in sorted({r["owner"] for r in summary["results"]}):
        bad = [r for r in summary["results"] if r["owner"] == owner and r["status"] in ("fail", "timeout")]
        if not bad:
            continue
        out += [f"## {owner}", ""]
        for r in bad:
            ref = " (mentioned in a Makefile/script/workflow)" if r["referenced_elsewhere"] else ""
            if r.get("ran_as", "unittest") != "unittest":
                ref += f" (run as python3 PATH, {r['ran_as']}; unittest: {r['unittest_status']})"
            out.append(f"- `{r['path']}`: {r['status']} exit {r['exit']}{ref}: {r['first_failure'] or r['last_line']}")
        out.append("")
    return "\n".join(out) + "\n"


def scan(repo: Path, out: Path, timeout: int, runner: list[str], list_only: bool,
         script_runner: list[str] | None = None) -> int:
    files = tracked_files(repo)
    tests = sorted(f for f in files if TEST_NAME.search(f))
    suite = tomllib.loads((repo / "testing/smoke/suite.toml").read_text(encoding="utf-8"))
    cmds = [e.get("cmd", "") for e in suite.get("test", [])]
    reg = registered(tests, cmds)
    unreg = [t for t in tests if t not in reg]
    refs = referenced_elsewhere(repo, files, unreg)
    rev = subprocess.run(["git", "-C", str(repo), "rev-parse", "--short", "HEAD"], capture_output=True,
                         text=True, check=False).stdout.strip() or "unknown"
    results = []
    for t in unreg:
        r = {"path": t, "status": "not-run", "exit": -1, "duration_ms": 0, "last_line": "", "first_failure": "",
             "ran_as": "not-run", "unittest_status": "not-run"}
        if not list_only:
            r = run_one(repo, t, timeout, runner, script_runner, script_invocations(repo, files, t) if t in refs else [])
            print(f"{r['status'].upper():15} {t}", flush=True)
        r["owner"] = owner_of(t)
        r["referenced_elsewhere"] = int(t in refs)
        results.append(r)
    summary = {"schema": SCHEMA, "rev": rev, "tracked_tests": len(tests), "registered": len(reg),
               "unregistered": len(unreg), "timeout_s": timeout, "network_io": 0,
               "passed": sum(r["status"] in ("pass", "pass-with-skips") for r in results),
               "failed": sum(r["status"] == "fail" for r in results),
               "timed_out": sum(r["status"] == "timeout" for r in results),
               "rerun_as_script": sum(r["ran_as"].startswith("script") for r in results),
               "by_owner": {}, "results": results}
    for r in results:
        b = summary["by_owner"].setdefault(r["owner"], {"unregistered": 0, "failed": 0, "timed_out": 0})
        b["unregistered"] += 1
        b["failed"] += r["status"] == "fail"
        b["timed_out"] += r["status"] == "timeout"
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False) + "\n",
                                      encoding="utf-8")
    (out / "report.md").write_text(report_md(summary), encoding="utf-8")
    print(f"unregistered-scan: tracked={summary['tracked_tests']} registered={summary['registered']} "
          f"unregistered={summary['unregistered']} failed={summary['failed']} timed_out={summary['timed_out']}")
    return 1 if summary["failed"] or summary["timed_out"] else 0


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parents[2]), help="clean clone to scan")
    ap.add_argument("--out", help="output dir (default <repo>/testing/results/unregistered-scan-<time>)")
    ap.add_argument("--timeout", type=int, default=300, help="seconds per test file")
    ap.add_argument("--list-only", action="store_true", help="list unregistered files without running them")
    ap.add_argument("--runner", help="JSON argv prefix to run one file (tests use a fake)")
    ap.add_argument("--script-runner", help="JSON argv prefix to run a script-style file as python3 PATH")
    a = ap.parse_args(argv)
    repo = Path(a.repo).resolve()
    if not (repo / "testing/smoke/suite.toml").is_file():
        print("unregistered-scan: usage: --repo has no testing/smoke/suite.toml")
        return 2
    runner = json.loads(a.runner) if a.runner else \
        ["nice", "-n", "19", sys.executable, "-W", "error::ResourceWarning", "-m", "unittest"]
    script_runner = json.loads(a.script_runner) if a.script_runner else \
        ["nice", "-n", "19", sys.executable, "-W", "error::ResourceWarning"]
    out = Path(a.out) if a.out else repo / "testing/results" / f"unregistered-scan-{datetime.now():%Y%m%d-%H%M%S}"
    return scan(repo, out, a.timeout, runner, a.list_only, script_runner)


if __name__ == "__main__":
    sys.exit(main())
