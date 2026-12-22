#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Licence check of the gtk-rs dependency graph against docs/LICENSE_ALLOWLIST.md.

    python3 shell/spike/gtk-rs/licence_check.py

Uses cargo metadata (resolved, Linux x86-64, offline). SPDX expressions are parsed and
evaluated by the allow-list rules: in OR one acceptable branch is enough, in AND every part
must be acceptable, WITH keeps the licence it modifies. Exit 0 if every crate is Allowed,
1 if any crate is outside Allowed (listed, not approved), 2 on error.
"""
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ALLOWED = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Zlib", "Unicode-3.0",
           "MPL-2.0", "NCSA"}
TOKEN = re.compile(r"\s*(\(|\)|[^\s()]+)")


def parse(expr):
    toks = [t for t in TOKEN.findall(expr or "") if t]
    pos = 0

    def peek():
        return toks[pos] if pos < len(toks) else None

    def take():
        nonlocal pos
        pos += 1
        return toks[pos - 1]

    def atom():
        t = take()
        if t == "(":
            node = disj()
            if take() != ")":
                raise ValueError("expected )")
            return node
        # licence id, optional WITH exception
        if peek() and peek().upper() == "WITH":
            take()
            exc = take()
            return ("with", t, exc)
        return ("id", t)

    def conj():
        node = atom()
        while peek() and peek().upper() == "AND":
            take()
            node = ("and", node, atom())
        return node

    def disj():
        node = conj()
        while peek() and peek().upper() == "OR":
            take()
            node = ("or", node, conj())
        return node

    if not toks:
        return None
    node = disj()
    if pos != len(toks):
        raise ValueError("trailing tokens")
    return node


def acceptable(node):
    if node is None:
        return False
    kind = node[0]
    if kind == "id":
        return node[1] in ALLOWED
    if kind == "with":
        # An exception is not on the Allowed list by itself; report it.
        return False
    if kind == "or":
        return acceptable(node[1]) or acceptable(node[2])
    if kind == "and":
        return acceptable(node[1]) and acceptable(node[2])
    return False


def main():
    r = subprocess.run(["cargo", "metadata", "--locked", "--offline", "--format-version", "1",
                        "--filter-platform", "x86_64-unknown-linux-gnu"],
                       cwd=HERE, capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stderr)
        return 2
    m = json.loads(r.stdout)
    ids = {n["id"] for n in m["resolve"]["nodes"]}
    outside = []
    rows = []
    for p in sorted((p for p in m["packages"] if p["id"] in ids), key=lambda p: p["name"]):
        lic = p.get("license")
        try:
            ok = acceptable(parse(lic))
        except ValueError as e:
            ok = False
            lic = f"{lic} (parse error: {e})"
        rows.append((p["name"], p["version"], lic or "(none)", "Allowed" if ok else "OUTSIDE"))
        if not ok:
            outside.append(rows[-1])
    for row in rows:
        print(" | ".join(row))
    print(f"packages on Linux: {len(rows)}; outside Allowed: {len(outside)}")
    return 1 if outside else 0


if __name__ == "__main__":
    sys.exit(main())
