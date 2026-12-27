#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Contradicting-docs check (advisory only, never blocks).

Flags obvious conflicts between project documents. It is a heuristic: every finding is a hint for
a person to look at, not a verdict.

Checks
  remote-but-ci     A doc says there is no git remote or no CI host (for example "no remote yet",
                    "no CI host"), is not marked resolved, and a CI workflow exists under
                    .github/workflows/. Saying the private repo "stays local with no remote" is
                    fine and is not flagged.
  decision-fields   A note in docs/decisions/ lacks id, date, owner or status, its id differs from
                    its file name, or its status is not "accepted" or "superseded...".
  decision-index    The index in docs/decisions/README.md and the note files disagree (missing
                    entry, entry for a missing file, or a different status).
  decision-supersede  A superseded note does not name the note that replaces it, names one that
                    does not exist, or is named as a replacement by a note that is itself superseded.
  decision-duplicate  Two accepted notes share the same title.
  broken-link       A relative Markdown link in docs/decisions/, docs/design-notes/,
                    docs/contracts/, docs/reviews/ or docs/TRIED_AND_DROPPED.md points at a file
                    that does not exist.

Usage: check_docs_consistency.py [--repo DIR] [--strict]
Always exits 0, unless --strict is given and there are findings (then 1).
"""
from __future__ import annotations

import argparse
import os
import re
import stat
import sys
from pathlib import Path

Finding = tuple[str, str, str]  # (check, location, message)

SKIP_DIRS = {".git", "vendor", "node_modules", ".venv-fuzz", "scratch"}
NO_REMOTE = re.compile(
    r"\bno git remote\b|\bno remote yet\b|\bno ci host\b|\bthere is no remote\b|\bno remote or ci\b",
    re.IGNORECASE)
RESOLVED = re.compile(r"\bresolved\b|\bno longer\b|\boutdated\b|\bfixed\b|\bused to\b", re.IGNORECASE)
FIELD = re.compile(r"^-\s*(id|date|owner|status):\s*(.+?)\s*$", re.MULTILINE)
LINK = re.compile(r"\[[^\]]*\]\(([^)\s#]+)(?:#[^)]*)?\)")
SUPERSEDED_BY = re.compile(r"superseded by\s+(D-\d{4})", re.IGNORECASE)


MAX_DOC_BYTES = 4 * 1024 * 1024
FORBIDDEN_PREFIXES = ("/dev/", "/proc/", "/sys/")


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


_PII_PATH_RE = re.compile(
    r"""(?:[/\\]root(?:[/\\][^/\\\s'"\):]+)?(?![A-Za-z0-9_-])|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'"\):]+|[A-Za-z]:[/\\]+Users[/\\]+[^/\\\s'"\):]+)""",
    re.IGNORECASE,
)


def _scrub_pii(text: str) -> str:
    s = str(text)
    if "%" not in s and "&" not in s:
        return _PII_PATH_RE.sub("/<user-dir>", s)
    chars = list(s)
    starts = list(range(len(s)))
    ends = [i + 1 for i in range(len(s))]
    for _ in range(4):
        dec: list[str] = []
        nstarts: list[int] = []
        nends: list[int] = []
        i = 0
        n = len(chars)
        changed = False
        while i < n:
            if chars[i] == "%":
                if i + 5 < n and chars[i + 1] in ("u", "U"):
                    h4 = "".join(chars[i + 2 : i + 6])
                    if all(c in "0123456789abcdefABCDEF" for c in h4):
                        val = int(h4, 16)
                        if 0x20 <= val <= 0x7E:
                            dec.append(chr(val))
                            nstarts.append(starts[i])
                            nends.append(ends[i + 5])
                            i += 6
                            changed = True
                            continue
                if i + 2 < n:
                    h = chars[i + 1] + chars[i + 2]
                    if h[0] in "0123456789abcdefABCDEF" and h[1] in "0123456789abcdefABCDEF":
                        val = int(h, 16)
                        if 0x20 <= val <= 0x7E:
                            dec.append(chr(val))
                            nstarts.append(starts[i])
                            nends.append(ends[i + 2])
                            i += 3
                            changed = True
                            continue
            elif chars[i] == "&":
                semi = -1
                limit = min(n, i + 10)
                for j in range(i + 1, limit):
                    if chars[j] == ";":
                        semi = j
                        break
                    if chars[j] in ("&", " ", "\t", "\n", "\r"):
                        break
                if semi > i + 1:
                    ent = "".join(chars[i + 1 : semi])
                    ent_l = ent.lower()
                    rep = ""
                    if ent_l == "bsol":
                        rep = "\\"
                    elif ent_l == "sol":
                        rep = "/"
                    elif ent_l.startswith("#x") and len(ent_l) > 2 and all(c in "0123456789abcdef" for c in ent_l[2:]):
                        val = int(ent_l[2:], 16)
                        if 0x20 <= val <= 0x7E:
                            rep = chr(val)
                    elif ent_l.startswith("#") and len(ent_l) > 1 and ent_l[1:].isdigit():
                        val = int(ent_l[1:], 10)
                        if 0x20 <= val <= 0x7E:
                            rep = chr(val)
                    if rep:
                        dec.append(rep)
                        nstarts.append(starts[i])
                        nends.append(ends[semi])
                        i = semi + 1
                        changed = True
                        continue
            dec.append(chars[i])
            nstarts.append(starts[i])
            nends.append(ends[i])
            i += 1
        chars, starts, ends = dec, nstarts, nends
        if not changed:
            break
    decoded = "".join(chars)
    out: list[str] = []
    last = 0
    for m in _PII_PATH_RE.finditer(decoded):
        if m.start() == m.end():
            continue
        os_ = starts[m.start()]
        oe = ends[m.end() - 1]
        out.append(s[last:os_])
        out.append("/<user-dir>")
        last = oe
    out.append(s[last:])
    return "".join(out)


def _assert_safe_path(path: Path, label: str = "path") -> None:
    raw = os.fspath(path)
    if not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise ValueError(f"refusing invalid {label}: {path!r}")
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"refusing parent traversal in {label}: {_scrub_pii(str(path))}")
    collapsed = "/" + raw.lstrip("/") if raw.startswith("/") else raw
    abs_norm = os.path.normpath(os.path.abspath(collapsed))
    real_norm = os.path.normpath(os.path.realpath(abs_norm))
    for cand in (collapsed, abs_norm, real_norm):
        if any(cand == p.rstrip("/") or cand.startswith(p) for p in FORBIDDEN_PREFIXES):
            raise ValueError(f"refusing special system path in {label}: {path}")
    cur = Path(abs_norm)
    for node in (cur, *cur.parents):
        try:
            st = os.lstat(node)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_pii(str(node))}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink in {label}: {_scrub_pii(str(node))}")
        if node != cur and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_pii(str(node))}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"refusing special file in {label}: {_scrub_pii(str(node))}")


def _read_regular_text(path: Path, max_bytes: int = MAX_DOC_BYTES) -> str:
    _assert_safe_path(path, "document")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing non-regular file: {_scrub_pii(str(path))}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"file has no read permission bits: {_scrub_pii(str(path))}")
        if st.st_size > max_bytes:
            raise ValueError(f"document exceeds {max_bytes} byte cap: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ValueError(f"document exceeds {max_bytes} byte cap: {path}")
            chunks.append(buf)
        return b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        os.close(fd)


def md_files(root: Path):
    for p in root.rglob("*.md"):
        if p.is_symlink():
            continue
        if not any(part in SKIP_DIRS for part in p.relative_to(root).parts):
            yield p


def check_remote(root: Path) -> list[Finding]:
    wf = root / ".github" / "workflows"
    if not (wf.is_dir() and any(wf.glob("*.y*ml"))):
        return []
    out = []
    for p in md_files(root):
        if "decisions" in p.parts and p.name != "README.md":
            continue
        for n, line in enumerate(_read_regular_text(p).splitlines(), 1):
            if NO_REMOTE.search(line) and not RESOLVED.search(line):
                out.append(("remote-but-ci", f"{p.relative_to(root)}:{n}",
                            "says there is no remote or CI host, but a CI workflow exists"))
    return out


def parse_note(p: Path) -> dict:
    text = _read_regular_text(p)
    fields = {k: v for k, v in FIELD.findall(text)}
    m = re.match(r"#\s*(D-\d{4}):\s*(.+)", text)
    fields["_title"] = m.group(2).strip() if m else ""
    fields["_text"] = text
    return fields


def notes(root: Path) -> dict[str, tuple[Path, dict]]:
    d = root / "docs" / "decisions"
    res = {}
    if d.is_dir():
        for p in sorted(d.glob("D-*.md")):
            res[p.name] = (p, parse_note(p))
    return res


def check_decisions(root: Path) -> list[Finding]:
    out: list[Finding] = []
    ns = notes(root)
    ids: dict[str, str] = {}
    titles: dict[str, list[str]] = {}
    for name, (p, f) in ns.items():
        loc = f"docs/decisions/{name}"
        for k in ("id", "date", "owner", "status"):
            if k not in f:
                out.append(("decision-fields", loc, f"missing field '{k}'"))
        fid = f.get("id", "")
        if fid and not name.startswith(fid + "-"):
            out.append(("decision-fields", loc, f"id {fid} does not match the file name"))
        st = f.get("status", "").lower()
        if st and not (st.startswith("accepted") or st.startswith("superseded")):
            out.append(("decision-fields", loc, f"status '{f['status']}' is not accepted or superseded"))
        if fid:
            ids[fid] = st
        if st.startswith("accepted") and f["_title"]:
            titles.setdefault(f["_title"].lower(), []).append(name)
    for t, names in titles.items():
        if len(names) > 1:
            out.append(("decision-duplicate", "docs/decisions/",
                        "accepted notes share a title: " + ", ".join(names)))
    for name, (p, f) in ns.items():
        st = f.get("status", "")
        if st.lower().startswith("superseded"):
            m = SUPERSEDED_BY.search(st) or SUPERSEDED_BY.search(f["_text"])
            if not m:
                out.append(("decision-supersede", f"docs/decisions/{name}",
                            "superseded but does not say 'superseded by D-NNNN'"))
            elif m.group(1) not in ids:
                out.append(("decision-supersede", f"docs/decisions/{name}",
                            f"superseded by {m.group(1)}, which does not exist"))
            elif ids[m.group(1)].startswith("superseded"):
                out.append(("decision-supersede", f"docs/decisions/{name}",
                            f"superseded by {m.group(1)}, which is itself superseded"))
    readme = root / "docs" / "decisions" / "README.md"
    if ns and readme.exists():
        idx = {}
        for line in _read_regular_text(readme).splitlines():
            m = re.match(r"\|\s*\[(D-\d{4})\]\(([^)]+)\)\s*\|.*\|\s*([^|]+?)\s*\|\s*$", line)
            if m:
                idx[m.group(2)] = m.group(3).lower()
        for name, (p, f) in ns.items():
            if name not in idx:
                out.append(("decision-index", "docs/decisions/README.md", f"{name} is not in the index"))
            elif idx[name] != f.get("status", "").lower():
                out.append(("decision-index", "docs/decisions/README.md",
                            f"{name}: index status '{idx[name]}' differs from note status '{f.get('status', '')}'"))
        for name in idx:
            if name not in ns:
                out.append(("decision-index", "docs/decisions/README.md", f"index lists {name}, which does not exist"))
    return out


LINK_PATHS = ["docs/decisions", "docs/design-notes", "docs/contracts", "docs/reviews"]


def check_links(root: Path) -> list[Finding]:
    out = []
    files = []
    for rel in LINK_PATHS:
        d = root / rel
        if d.is_dir():
            files += sorted(d.glob("*.md"))
    t = root / "docs" / "TRIED_AND_DROPPED.md"
    if t.exists():
        files.append(t)
    for p in files:
        for n, line in enumerate(_read_regular_text(p).splitlines(), 1):
            for target in LINK.findall(line):
                if re.match(r"[a-z]+:", target) or target.startswith("/"):
                    continue
                if not (p.parent / target).exists():
                    out.append(("broken-link", f"{p.relative_to(root)}:{n}", f"link target {target} does not exist"))
    return out


def run(root: Path) -> list[Finding]:
    _assert_safe_path(root, "repo")
    return check_remote(root) + check_decisions(root) + check_links(root)


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="advisory contradicting-docs check")
    ap.add_argument("--repo", default=None)
    ap.add_argument("--strict", action="store_true", help="exit 1 if there are findings")
    a = ap.parse_args(argv)
    if a.repo is not None:
        if not a.repo or not a.repo.strip() or "\x00" in a.repo or _has_control_chars(a.repo):
            print(f"docs-consistency: error (refusing invalid repo: {_scrub_pii(repr(a.repo))})", file=sys.stderr)
            return 2
        root = Path(a.repo)
    else:
        root = Path(__file__).resolve().parents[2]
    try:
        _assert_safe_path(root, "repo")
        if not root.exists() or not root.is_dir():
            raise ValueError(f"repo is not an existing directory: {root}")
        rst = os.lstat(root)
        if (stat.S_IMODE(rst.st_mode) & 0o444) == 0 or not os.access(root, os.R_OK | os.X_OK):
            raise PermissionError(f"repo directory is not readable/searchable: {_scrub_pii(str(root))}")
    except (ValueError, OSError) as e:
        print(f"docs-consistency: error ({_scrub_pii(str(e))})", file=sys.stderr)
        return 2
    try:
        found = run(root)
    except ValueError as e:
        print(f"docs-consistency: error ({_scrub_pii(str(e))})", file=sys.stderr)
        return 2
    except Exception as e:
        if a.strict:
            print(f"docs-consistency: error ({_scrub_pii(str(e))})", file=sys.stderr)
            return 2
        print(f"docs-consistency: skipped ({_scrub_pii(str(e))})")
        return 0
    for check, loc, msg in found:
        print(f"docs-consistency: {loc}: [{check}] {msg}")
    print(f"docs-consistency: {len(found)} finding(s) (advisory)")
    return 1 if (a.strict and found) else 0


if __name__ == "__main__":
    sys.exit(main())
