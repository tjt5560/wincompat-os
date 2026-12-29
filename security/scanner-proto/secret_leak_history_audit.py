#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline full git-history secret scan (stand-in until gitleaks runs in CI).

Applies the same rules as ``secret_leak_audit.py`` to every unique blob reachable from any
local ref (``git rev-list --all --objects``). Known synthetic fixtures are allowlisted by exact
blob id + rule in ``secret_leak_history_allowlist.json``, so a new hit in the same file still
fails. Output reports only ``<commit>:<path>:<line>:<rule_id>``; matched values are never
printed or written. Zero network; read-only on the repository.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import secret_leak_audit as sla  # noqa: E402

SCHEMA = "wcos-phase6-secret-leak-history-audit-v1"
ALLOWLIST_SCHEMA = "wcos-secret-leak-history-allowlist-v1"
DEFAULT_ALLOWLIST = Path(__file__).resolve().with_name("secret_leak_history_allowlist.json")
_SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
_GIT_TIMEOUT = 1800
RULE_IDS = frozenset(rid for rid, _ in sla.SECRET_RULES)


def _git(repo: Path, *args: str, stdin: bytes | None = None) -> bytes:
    res = subprocess.run(["git", "-C", os.fspath(repo), *args], input=stdin,
                         capture_output=True, timeout=_GIT_TIMEOUT, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed (exit {res.returncode})")
    return res.stdout


def load_allowlist(path: Path) -> dict[tuple[str, str], str]:
    """{(blob, rule_id): reason}. Fails closed on any malformed entry."""
    doc = json.loads(sla._read_regular_text(path, "allowlist"))
    if not isinstance(doc, dict) or doc.get("schema") != ALLOWLIST_SCHEMA:
        raise ValueError("allowlist: bad schema")
    entries = doc.get("entries")
    if not isinstance(entries, list):
        raise ValueError("allowlist: entries must be a list")
    out: dict[tuple[str, str], str] = {}
    for i, e in enumerate(entries):
        if not isinstance(e, dict) or set(e) != {"blob", "path", "rules", "reason"}:
            raise ValueError(f"allowlist[{i}]: needs exactly blob, path, rules, reason")
        if not isinstance(e["blob"], str) or not _SHA1_RE.match(e["blob"]):
            raise ValueError(f"allowlist[{i}]: blob must be a full 40-hex object id")
        if not isinstance(e["path"], str) or not e["path"] or e["path"].startswith("/"):
            raise ValueError(f"allowlist[{i}]: path must be repo-relative")
        if not isinstance(e["reason"], str) or len(e["reason"].strip()) < 20:
            raise ValueError(f"allowlist[{i}]: reason too short")
        rules = e["rules"]
        if not isinstance(rules, list) or not rules or any(r not in RULE_IDS for r in rules):
            raise ValueError(f"allowlist[{i}]: unknown or empty rules")
        for r in rules:
            if (e["blob"], r) in out:
                raise ValueError(f"allowlist[{i}]: duplicate blob/rule")
            out[(e["blob"], r)] = e["reason"]
    return out


def run_history_audit(repo_root: Path, *, allowlist_path: Path = DEFAULT_ALLOWLIST,
                      out_path: Path | None = None) -> dict[str, Any]:
    sla._check_safe_path(repo_root, "repo_root")
    if out_path is not None:
        sla._check_safe_path(out_path, "out_path")
    repo = repo_root.resolve()
    allow = load_allowlist(allowlist_path)

    commits = int(_git(repo, "rev-list", "--all", "--count").decode().strip() or 0)
    paths: dict[str, str] = {}
    for line in _git(repo, "rev-list", "--all", "--objects").decode("utf-8", "replace").splitlines():
        oid, _, p = line.partition(" ")
        if p:
            paths.setdefault(oid, p)
    check = _git(repo, "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)",
                 stdin=("\n".join(paths) + "\n").encode()).decode().splitlines()
    blobs = [ln.split()[0] for ln in check if len(ln.split()) == 3 and ln.split()[1] == "blob"
             and int(ln.split()[2]) <= sla.MAX_SCAN_BYTES]
    oversize = sum(1 for ln in check if len(ln.split()) == 3 and ln.split()[1] == "blob"
                   and int(ln.split()[2]) > sla.MAX_SCAN_BYTES)

    scanned = binary = 0
    hits: list[tuple[str, str]] = []  # (blob, "<path>:<line>:<rule>")
    if blobs:
        # Stream one blob at a time so memory stays bounded on large histories.
        proc = subprocess.Popen(["git", "-C", os.fspath(repo), "cat-file", "--batch"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL)
        assert proc.stdin is not None and proc.stdout is not None
        try:
            for oid in blobs:
                proc.stdin.write(oid.encode() + b"\n")
                proc.stdin.flush()
                header = proc.stdout.readline().split()
                if len(header) != 3:
                    raise RuntimeError("git cat-file: unexpected header")
                data = proc.stdout.read(int(header[2]))
                proc.stdout.read(1)
                if b"\0" in data[:8192]:
                    binary += 1
                    continue
                scanned += 1
                for h in sla.scan_text_for_secrets(paths[oid], data.decode("utf-8", "replace")):
                    hits.append((oid, h))
        finally:
            proc.stdin.close()
            proc.stdout.close()
            proc.wait(timeout=_GIT_TIMEOUT)

    used: set[tuple[str, str]] = set()
    findings: list[str] = []
    for oid, h in hits:
        rule = h.rsplit(":", 1)[1]
        if (oid, rule) in allow:
            used.add((oid, rule))
            continue
        intro = _git(repo, "log", "--all", "--reverse", "--format=%H", f"--find-object={oid}")
        commit = (intro.decode().split() or ["unknown"])[0][:12]
        findings.append(f"{commit}:{h}")
    stale = sorted(f"{b[:12]}:{r}" for (b, r) in allow if (b, r) not in used)

    doc: dict[str, Any] = {
        "schema": SCHEMA,
        "passed": not findings,
        "rules_count": len(sla.SECRET_RULES),
        "commits": commits,
        "unique_blobs": len(blobs) + oversize,
        "scanned_text_blobs": scanned,
        "skipped_binary_blobs": binary,
        "skipped_oversize_blobs": oversize,
        "raw_findings": len(hits),
        "allowlisted_findings": len(hits) - len(findings),
        "allowlist_entries": len(allow),
        "stale_allowlist_entries": stale,
        "findings": sorted(findings),
    }
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    doc["audit_sha256"] = hashlib.sha256(canonical).hexdigest()
    if out_path is not None:
        sla._atomic_write_0600_json(out_path, doc)
    return doc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Offline full git-history secret scan (no values printed)")
    ap.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[2]))
    ap.add_argument("--allowlist", default=str(DEFAULT_ALLOWLIST))
    ap.add_argument("--out", default=None, help="Optional atomic 0600 JSON output path")
    os.umask(0o077)
    args = ap.parse_args(argv)
    try:
        doc = run_history_audit(sla._parse_cli_path(args.repo_root, "repo_root"),
                                allowlist_path=sla._parse_cli_path(args.allowlist, "allowlist"),
                                out_path=sla._parse_cli_path(args.out, "out") if args.out else None)
    except Exception as exc:  # fail closed, scrubbed
        print(json.dumps({"schema": SCHEMA, "passed": False,
                          "error": sla._scrub_user_path(exc)}, sort_keys=True))
        return 2
    print(json.dumps(doc, indent=2, sort_keys=True))
    return 0 if doc["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
