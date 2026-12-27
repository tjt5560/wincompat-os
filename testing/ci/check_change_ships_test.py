#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Gate: "every change ships a test" (CONTRIBUTING.md section 5, rule 3).

Inspects the diff from a base ref to a head ref and FAILS when a source path changed but no test
path (and no testing/smoke/suite.toml entry file) changed with it.

    check_change_ships_test.py [--base REF] [--head REF] [--per-commit] [--json] [--quiet]

Modes
  default       one verdict for the whole range BASE..HEAD (what a pull request or a push is).
  --per-commit  one verdict per non-merge commit in the range (CONTRIBUTING: small, bisectable
                commits with their tests); exit status is 1 if any commit fails.

Path classes (first match wins; patterns are documented in classify()):
  test    anything under tests/ test/ testing/ fixtures/ kernel/boot/guest/ or any */baseline/
          directory, test_*.py, *_test.*, kernel/boot/{verify-config,boot-test}.sh,
          kernel/systemd-image/*-test.sh, suite.toml,
          and the mockup test runner shell/mockup/screenshot.py.   Needs: added/modified/renamed.
  exempt  docs and prose (docs/, legal/, *.md/.txt/.rst, LICENSE...), .gitignore-style dotfiles,
          images and fonts, CI workflow files, docs-only commits are therefore exempt.
  source  code and build logic: .c .h .cc .cpp .hpp .rs .py .sh .bash .js .ts .go .yar .mk,
          Makefile, kernel/config/*, shell/ scripts.
  other   everything else (data, mockup assets...): neither requires nor provides a test.
Deleting a source file needs no test (removing code adds no behaviour); deleting a test does not
count as shipping one.

Escape hatch (written reason, as CONTRIBUTING requires): a line  "No-Test: <reason>"  in the
message of a commit in the range (per-commit: that commit), or in the PR description passed in the
environment variable PR_BODY. The reason must be at least 8 characters with 2+ words.

Exit: 0 pass | 1 a change ships no test | 2 usage / git error.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import stat
import subprocess
import sys

ZERO_SHA = re.compile(r"^0+$")
TRAILER = re.compile(r"^\s*no-test:[ \t]*(\S.*?)\s*$", re.IGNORECASE | re.MULTILINE)

SOURCE_EXT = {".c", ".h", ".cc", ".cpp", ".hpp", ".rs", ".py", ".sh", ".bash", ".js", ".ts", ".go",
              ".yar", ".yara", ".mk"}
EXEMPT_EXT = {".md", ".txt", ".rst", ".adoc", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
              ".ttf", ".otf", ".woff", ".woff2", ".pdf"}
EXEMPT_PREFIX = ("docs/", "legal/", ".github/")          # .github: workflows, templates, CODEOWNERS
EXEMPT_NAMES = {"LICENSE", "COPYING", "NOTICE", "AUTHORS", "CODEOWNERS", ".gitignore",
                ".gitattributes", ".editorconfig"}
TEST_DIRS = ("tests", "test", "testing", "fixtures")
TEST_PREFIX = ("kernel/boot/guest/",)
# Committed reference images a test compares against: any */baseline/ directory (e.g. shell/mockup/baseline/).
TEST_DIRS_ANY = ("baseline",)
# Test runners that live next to the thing they test (the mockup's renderer/baseline comparison).
TEST_RUNNER_FILES = {"shell/mockup/screenshot.py"}
TEST_FILES = {"kernel/boot/verify-config.sh", "kernel/boot/boot-test.sh", "suite.toml"}
# Kernel test scripts outside kernel/boot/: kernel/systemd-image/systemd-boot-test.sh, pstore-test.sh, ...
# (only directly in that directory; build-image.sh and run-uefi-qemu.sh stay source).
TEST_GLOBS = ("kernel/systemd-image/*-test.sh",)
SOURCE_PREFIX = ("kernel/config/",)


def classify(path: str) -> str:
    """Return 'test', 'exempt', 'source' or 'other' for a repo-relative POSIX path."""
    p = path[2:] if path.startswith("./") else path
    parts = p.split("/")
    base = parts[-1]
    ext = os.path.splitext(base)[1].lower()
    if any(d in TEST_DIRS for d in parts[:-1]) or p.startswith(TEST_PREFIX) or p in TEST_FILES \
            or base == "suite.toml" or fnmatch.fnmatch(base, "test_*") or fnmatch.fnmatch(base, "*_test.*") \
            or fnmatch.fnmatch(base, "*.test.*") \
            or any("/" not in p[len(os.path.dirname(g)) + 1:] and fnmatch.fnmatchcase(p, g) for g in TEST_GLOBS) \
            or any(d in TEST_DIRS_ANY for d in parts[:-1]) or p in TEST_RUNNER_FILES:
        return "test"
    if p.startswith(EXEMPT_PREFIX) or base in EXEMPT_NAMES or ext in EXEMPT_EXT:
        return "exempt"
    if p.startswith(SOURCE_PREFIX) or ext in SOURCE_EXT or base == "Makefile":
        return "source"
    return "other"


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


def git(*args: str, root: str | None = None) -> bytes:
    try:
        r = subprocess.run(["git", *args], cwd=root, capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"git {' '.join(args)}: {exc}") from exc
    if r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout


def changed(spec: list[str], root: str | None) -> list[tuple[str, str]]:
    """[(status letter, path)] for 'git diff'/'git show' arguments; renames report the new path."""
    out = git(*spec, "-z", "--name-status", "-M", root=root).split(b"\0")
    res, i = [], 0
    while i < len(out) and out[i]:
        st = out[i].decode()
        if st[0] in "RC":
            res.append((st[0], out[i + 2].decode())); i += 3
        else:
            res.append((st[0], out[i + 1].decode())); i += 2
    return res


def escape_reason(text: str) -> str | None:
    for m in TRAILER.finditer(text or ""):
        reason = m.group(1)
        if len(reason) >= 8 and len(reason.split()) >= 2:
            return reason
    return None


def judge(files: list[tuple[str, str]], messages: str) -> dict:
    src = sorted({p for s, p in files if s != "D" and classify(p) == "source"})
    tests = sorted({p for s, p in files if s != "D" and classify(p) == "test"})
    n_exempt = sum(1 for s, p in files if classify(p) == "exempt")
    v = {"source": src, "tests": tests, "exempt_files": n_exempt, "files": len(files)}
    if not src:
        kind = ("tests only" if tests and not n_exempt and len(tests) == len([1 for s, p in files if s != "D"])
                else "docs/exempt/other only" if not tests else "tests + docs only")
        v.update(status="pass", why=f"no source change ({kind})")
    elif tests:
        v.update(status="pass", why=f"{len(tests)} test path(s) changed with {len(src)} source path(s)")
    elif (r := escape_reason(messages)):
        v.update(status="pass", why=f"escape hatch No-Test: {r}")
    else:
        v.update(status="fail", why=f"{len(src)} source path(s) changed with no test path and no "
                                    "'No-Test: <reason>' trailer")
    return v


FORBIDDEN_SYSTEM_ROOTS = ("/dev", "/proc", "/sys")


MAX_GIT_REF_LEN = 256
MAX_PR_BODY_BYTES = 64 * 1024


def _validate_git_ref(ref: str, label: str) -> str:
    if (
        not ref
        or len(ref) > MAX_GIT_REF_LEN
        or ref.startswith("-")
        or ".." in ref
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in ref)
    ):
        raise RuntimeError(f"invalid {label} ref: {ref!r}")
    return ref


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)


def _validate_root(root: str | None) -> str | None:
    if root is None:
        return None
    if not isinstance(root, str) or not root or not root.strip() or "\x00" in root or _has_control_chars(root):
        raise RuntimeError(f"invalid repo root: {root!r}")
    parts = root.replace("\\", "/").split("/")
    if ".." in parts:
        raise RuntimeError(f"invalid repo root ('..' refused): {root!r}")
    abs_norm = os.path.normpath(os.path.abspath(root))
    try:
        real = os.path.realpath(root)
    except OSError as exc:
        raise RuntimeError(f"invalid repo root: {exc}") from exc
    collapsed = "/" + root.lstrip("/") if root.startswith("/") else root
    for cand in (os.path.normpath(collapsed), os.path.normpath(root), abs_norm, real):
        if any(cand == r or cand.startswith(r + "/") for r in FORBIDDEN_SYSTEM_ROOTS):
            raise RuntimeError(f"invalid repo root (/dev|/proc|/sys refused): {_scrub_pii(repr(root))}")
    cur = abs_norm
    while True:
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            st = None
        except OSError as exc:
            raise RuntimeError(f"invalid repo root (cannot stat {cur!r}): {exc}") from exc
        if st is not None:
            if stat.S_ISLNK(st.st_mode):
                raise RuntimeError(f"invalid repo root (symlink refused): {cur!r}")
            if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
                raise RuntimeError(f"invalid repo root (special file refused): {cur!r}")
            if cur != abs_norm and not stat.S_ISDIR(st.st_mode):
                raise RuntimeError(f"invalid repo root (non-directory ancestor refused): {cur!r}")
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    if not os.path.isdir(root):
        raise RuntimeError(f"invalid repo root (not a directory): {root!r}")
    root_st = os.lstat(root)
    if (stat.S_IMODE(root_st.st_mode) & 0o444) == 0 or not os.access(root, os.R_OK | os.X_OK):
        raise RuntimeError(f"invalid repo root (not readable/searchable): {_scrub_pii(root)!r}")
    return root


def resolve_base(base: str | None, head: str, root: str | None) -> str:
    if base and not ZERO_SHA.match(base):
        git("rev-parse", "--verify", base + "^{commit}", root=root)
        return base
    for cand in ("origin/main", "origin/master"):
        try:
            return git("merge-base", cand, head, root=root).decode().strip()
        except RuntimeError:
            pass
    return git("rev-parse", head + "~1", root=root).decode().strip()   # root commit -> error (exit 2)


def main(argv: list[str] | None = None, root: str | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1], formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--base", help="base ref/sha (default: merge-base with origin/main, else HEAD~1; "
                                   "an all-zero sha, as GitHub gives for a new branch, means the same)")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--per-commit", action="store_true", help="judge every non-merge commit separately")
    ap.add_argument("--json", action="store_true", help="print machine-readable JSON")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args(argv)
    try:
        root = _validate_root(root)
        _validate_git_ref(a.head, "--head")
        if a.base is not None:
            _validate_git_ref(a.base, "--base")
        head = git("rev-parse", "--verify", a.head + "^{commit}", root=root).decode().strip()
        base = resolve_base(a.base, head, root)
        results = []
        if a.per_commit:
            shas = git("rev-list", "--reverse", "--no-merges", f"{base}..{head}", root=root).decode().split()
            for sha in shas:
                msg = git("show", "-s", "--format=%B", sha, root=root).decode(errors="replace")
                subj = msg.strip().split("\n", 1)[0][:72]
                v = judge(changed(["show", "--format=", sha], root), msg)
                v.update(commit=sha[:7], subject=subj)
                results.append(v)
        else:
            msgs = git("log", "--no-merges", "--format=%B", f"{base}..{head}", root=root).decode(errors="replace")
            pr_body = os.environ.get("PR_BODY", "")
            if len(pr_body.encode("utf-8", errors="replace")) > MAX_PR_BODY_BYTES:
                raise RuntimeError(f"PR_BODY exceeds {MAX_PR_BODY_BYTES} bytes")
            msgs += "\n" + pr_body
            v = judge(changed(["diff", base, head], root), msgs)
            v.update(commit=f"{base[:7]}..{head[:7]}", subject="whole range")
            results.append(v)
    except (RuntimeError, ValueError, OSError) as e:
        print(f"check_change_ships_test: {_scrub_pii(str(e))}", file=sys.stderr)
        return 2
    failed = [r for r in results if r["status"] == "fail"]
    if a.json:
        print(json.dumps({"base": base, "head": head, "results": results,
                          "overall": "fail" if failed else "pass"}, indent=2, allow_nan=False))
    elif not a.quiet or failed:
        for r in results:
            print(f"{r['status'].upper():<4} {r['commit']:<16} {r['subject']}  -- {r['why']}")
            if r["status"] == "fail":
                for p in r["source"][:10]:
                    print(f"       source without test: {p}")
        print(f"check_change_ships_test: {'FAIL' if failed else 'OK'} ({len(results)} verdict(s), {len(failed)} failing)")
        if failed:
            print("Add a test (see CONTRIBUTING.md section 5.3) or a 'No-Test: <reason>' line to a commit message "
                  "(or PR_BODY).", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
