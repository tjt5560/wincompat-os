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
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

MAX_MSG_BYTES = 256 * 1024
_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")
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


def _is_forbidden_sys_path(raw: str) -> bool:
    collapsed = "/" + raw.lstrip("/") if raw.startswith("/") else raw
    norm = os.path.normpath(collapsed)
    return any(norm == p or norm.startswith(p + "/") for p in _FORBIDDEN_SYS_PREFIXES)


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)


def _assert_safe_path(path: Path | str, label: str = "commit message") -> Path:
    raw = os.fspath(path) if not isinstance(path, str) else path
    if not isinstance(raw, str) or not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise ValueError(f"{label}: empty, NUL, or control-character path")
    path = Path(raw) if "Path" in globals() else pathlib.Path(raw)
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: refusing parent traversal in {_scrub_pii(str(path))}")
    if _is_forbidden_sys_path(raw):
        raise ValueError(f"{label}: refusing system path {path}")
    cur = path if path.is_absolute() else (Path.cwd() / path)
    for anc in cur.parents:
        try:
            ast = os.lstat(anc)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: non-directory ancestor in {_scrub_pii(str(anc))}") from exc
        except OSError as exc:
            raise ValueError(f"{label}: cannot stat {_scrub_pii(str(anc))}: {_scrub_pii(str(exc))}") from exc
        if stat.S_ISLNK(ast.st_mode) or not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"{label}: refusing non-directory or symlinked ancestor {_scrub_pii(str(anc))}")
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: non-directory ancestor in {_scrub_pii(str(cur))}") from exc
    except OSError as exc:
        raise ValueError(f"{label}: cannot stat {_scrub_pii(str(cur))}: {_scrub_pii(str(exc))}") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: refusing symlink {_scrub_pii(str(cur))}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"{label}: refusing special file {_scrub_pii(str(cur))}")
    try:
        resolved = os.path.realpath(str(cur))
    except OSError as exc:
        raise ValueError(f"{label}: cannot resolve {_scrub_pii(str(cur))}: {_scrub_pii(str(exc))}") from exc
    if _is_forbidden_sys_path(resolved):
        raise ValueError(f"{label}: refusing resolved system path {_scrub_pii(resolved)}")
    return path


def _read_regular_text(path: Path, max_bytes: int = MAX_MSG_BYTES, label: str = "commit message") -> str:
    _assert_safe_path(path, label=label)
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
            raise ValueError(f"{label}: refusing non-regular file {_scrub_pii(str(path))}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"{label}: file has no read permission bits {_scrub_pii(str(path))}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: {_scrub_pii(str(path))} exceeds {max_bytes} bytes")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label}: {_scrub_pii(str(path))} exceeds {max_bytes} bytes")
            chunks.append(chunk)
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "testing" / "ci" / "check_change_ships_test.py"


def load_gate():
    spec = importlib.util.spec_from_file_location("check_change_ships_test", GATE)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load change gate from {GATE}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def staged_files(root: Path) -> list[tuple[str, str]]:
    root = _assert_safe_path(root, label="repo")
    base = "HEAD"
    if subprocess.run(["git", "rev-parse", "--verify", "-q", "HEAD"], cwd=root,
                      capture_output=True, timeout=30).returncode != 0:
        base = subprocess.run(["git", "hash-object", "-t", "tree", "/dev/null"], cwd=root,
                              capture_output=True, text=True, timeout=30).stdout.strip()
    out = subprocess.run(["git", "diff", "--cached", base, "-z", "--name-status", "-M"], cwd=root,
                         capture_output=True, check=True, timeout=30).stdout.split(b"\0")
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
    os.umask(0o077)
    try:
        root = Path(subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True,
                                   text=True, check=True, timeout=30).stdout.strip())
        message = _read_regular_text(_assert_safe_path(argv[1]), MAX_MSG_BYTES) if len(argv) > 1 else ""
        v = check(root, message)
    except Exception as e:  # advisory: never break a commit
        print(f"commit-guard: skipped ({_scrub_pii(str(e))})", file=sys.stderr)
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
