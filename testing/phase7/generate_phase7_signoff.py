#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Generate docs/roadmap/PHASE7_SIGNOFF.md from a Phase 7 exit evidence bundle.

Fail-closed by default: refuses to generate a signed-off document unless the
evidence bundle has schema ``wcos-phase7-exit-evidence-v1``, ``passed: true``,
``dry_run: false``, ``strict_spdx: true``, and ``5/5`` exits passing. Pass
``--allow-pending`` only to preview a clearly marked PENDING draft.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import re
import stat
import sys
import secrets
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT = REPO_ROOT / "docs" / "roadmap" / "PHASE7_SIGNOFF.md"
MAX_EVIDENCE_BYTES = 2 * 1024 * 1024
FORBIDDEN_PREFIXES = ("/dev/", "/proc/", "/sys/")
_USER_PATH_PII_RE = re.compile(
    r"""(?:[/\\]root(?:[/\\][^/\\\s'"\):]+)?(?![A-Za-z0-9_-])|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'"\):]+|[A-Za-z]:[/\\]+Users[/\\]+[^/\\\s'"\):]+)""",
    re.IGNORECASE,
)


def _scrub_user_path(text: object) -> str:
    s = str(text)
    if "%" not in s and "&" not in s:
        return _USER_PATH_PII_RE.sub("/<user-dir>", s)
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
    for m in _USER_PATH_PII_RE.finditer(decoded):
        if m.start() == m.end():
            continue
        os_ = starts[m.start()]
        oe = ends[m.end() - 1]
        out.append(s[last:os_])
        out.append("/<user-dir>")
        last = oe
    out.append(s[last:])
    return "".join(out)


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)


def _reject_symlink(path: Path | str, label: str) -> Path:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise ValueError(f"Refusing invalid path for {label}: {_scrub_user_path(repr(path))}")
    p = Path(raw)
    if ".." in p.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"Refusing parent traversal for {label}: {_scrub_user_path(path)}")
    collapsed = "/" + raw.lstrip("/") if raw.startswith("/") else raw
    abs_norm = os.path.normpath(os.path.abspath(collapsed))
    real_norm = os.path.normpath(os.path.realpath(abs_norm))
    for cand in (raw, abs_norm, real_norm):
        if any(cand == pref.rstrip("/") or cand.startswith(pref) for pref in FORBIDDEN_PREFIXES):
            raise ValueError(f"Refusing special system path for {label}: {_scrub_user_path(path)}")
    cur = Path(abs_norm)
    for anc in cur.parents:
        try:
            ast = os.lstat(anc)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"Refusing non-directory ancestor for {label}: {_scrub_user_path(anc)}") from exc
        if stat.S_ISLNK(ast.st_mode) or not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"Refusing symlink or non-directory ancestor for {label}: {_scrub_user_path(anc)}")
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError(f"Refusing non-directory ancestor for {label}: {_scrub_user_path(cur)}") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Refusing symlink for {label}: {_scrub_user_path(cur)}")
        if (
            stat.S_ISFIFO(st.st_mode)
            or stat.S_ISSOCK(st.st_mode)
            or stat.S_ISBLK(st.st_mode)
            or stat.S_ISCHR(st.st_mode)
        ):
            raise ValueError(f"Refusing special file for {label}: {_scrub_user_path(cur)}")
    return p


def _strict_json_loads(text: str) -> object:
    def _no_dups(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _reject_const(tok: str) -> object:
        raise ValueError(f"Non-finite JSON constant not allowed: {tok!r}")

    return json.loads(text, object_pairs_hook=_no_dups, parse_constant=_reject_const)


def _read_regular_text(path: Path, max_bytes: int = MAX_EVIDENCE_BYTES) -> str:
    _reject_symlink(path, "evidence input")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing symlink evidence file: {_scrub_user_path(path)}") from exc
        if exc.errno in (errno.ENXIO, errno.EAGAIN, errno.EWOULDBLOCK):
            raise ValueError(f"Refusing non-regular or FIFO evidence file: {_scrub_user_path(path)}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular evidence file: {_scrub_user_path(path)}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(f"Refusing unreadable (0o000) evidence file: {_scrub_user_path(path)}")
        if st.st_size > max_bytes:
            raise ValueError(f"Evidence file exceeds {max_bytes} byte cap: {_scrub_user_path(path)}")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ValueError(f"Evidence file exceeds {max_bytes} byte cap: {_scrub_user_path(path)}")
            chunks.append(buf)
        return b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)


def load_evidence(path: Path) -> dict:
    data = _strict_json_loads(_read_regular_text(path))
    if not isinstance(data, dict) or data.get("schema") != "wcos-phase7-exit-evidence-v1":
        raise ValueError("Evidence JSON must have schema 'wcos-phase7-exit-evidence-v1'")
    exits = data.get("exits")
    if not isinstance(exits, list) or len(exits) != 5 or not all(isinstance(ex, dict) for ex in exits):
        raise ValueError("Evidence JSON must contain exactly 5 exit objects")
    return data


def is_signoff_ready(evidence: dict) -> bool:
    pc = evidence.get("passed_count", 0)
    tc = evidence.get("total_count", 0)
    exits = evidence.get("exits", [])
    if isinstance(pc, bool) or isinstance(tc, bool) or not isinstance(pc, int) or not isinstance(tc, int):
        return False
    if not isinstance(exits, list) or len(exits) != 5 or not all(isinstance(ex, dict) for ex in exits):
        return False
    return (
        evidence.get("passed") is True
        and evidence.get("dry_run") is False
        and evidence.get("strict_spdx") is True
        and pc == 5
        and tc == 5
        and all(ex.get("passed") is True for ex in exits)
    )


def render_signoff_markdown(evidence: dict, *, allow_pending: bool = False) -> str:
    ready = is_signoff_ready(evidence)
    if not ready and not allow_pending:
        raise ValueError(
            "Phase 7 evidence is not sign-off ready "
            f"(passed={evidence.get('passed')}, dry_run={evidence.get('dry_run')}, "
            f"strict_spdx={evidence.get('strict_spdx')}, "
            f"{evidence.get('passed_count')}/{evidence.get('total_count')} exits)."
        )

    status_line = (
        "**VERIFIED (5/5 exits PASS, strict SPDX, live mode)**"
        if ready
        else f"**PENDING ({evidence.get('passed_count')}/{evidence.get('total_count')} exits, dry_run={evidence.get('dry_run')})**"
    )
    lines = [
        "# Phase 7 Sign-Off — Desktop Polish, Ecosystem & Broad Hardware Compatibility",
        "<!-- SPDX-License-Identifier: MPL-2.0 -->",
        "",
        f"**Status:** {status_line}",
        f"**Generated (UTC):** `{evidence.get('generated_at_utc', 'unknown')}`",
        f"**Git commit:** `{_scrub_user_path(evidence.get('git_commit') or 'unknown')}`",
        f"**Plan:** `{_scrub_user_path(evidence.get('plan') or 'docs/roadmap/PHASE7_PLAN.md')}`",
        f"**Strict SPDX:** `{bool(evidence.get('strict_spdx'))}`",
        "",
        "## Exit Criteria Summary",
        "",
        "| Exit | ID | Status | Detail |",
        "|---:|---|---|---|",
    ]
    for ex in evidence["exits"]:
        badge = "PASS" if ex.get("passed") else "FAIL"
        detail = " ".join(_scrub_user_path(ex.get("detail", "")).splitlines()).replace("|", "\\|")
        lines.append(f"| {ex.get('number')} | `{ex.get('id')}` | {badge} | {detail} |")
    lines.extend(
        [
            "",
            "## Reproducibility",
            "",
            "Generated by `testing/phase7/generate_phase7_signoff.py` from",
            "`testing/phase7/check_phase7_exits.py --strict-spdx --write-evidence <PATH>`.",
            "",
        ]
    )
    return "\n".join(lines)


def _assert_writable_dir(path: Path, label: str) -> None:
    cur = Path(os.path.normpath(os.path.abspath(str(path))))
    while not cur.exists() and cur != cur.parent:
        cur = cur.parent
    try:
        st = os.lstat(cur)
    except OSError as exc:
        raise PermissionError(f"Cannot stat {label}: {_scrub_user_path(cur)}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"Refusing non-directory {label}: {_scrub_user_path(cur)}")
    if (st.st_mode & 0o222) == 0:
        raise PermissionError(f"Refusing read-only {label}: {_scrub_user_path(cur)}")
    if hasattr(os, "statvfs"):
        try:
            vfs = os.statvfs(cur)
        except OSError:
            vfs = None
        if vfs is not None and hasattr(os, "ST_RDONLY"):
            fl = getattr(vfs, "f_flag", None)
            if isinstance(fl, int) and (fl & os.ST_RDONLY):
                raise PermissionError(f"Refusing read-only filesystem for {label}: {_scrub_user_path(cur)}")


def write_signoff_file(dest: Path | str, content: str) -> Path:
    dest_p = _reject_symlink(dest, "sign-off output")
    try:
        st = os.lstat(dest_p)
    except FileNotFoundError:
        st = None
    if st is not None and not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing non-regular target for sign-off output: {_scrub_user_path(dest_p)}")
    _assert_writable_dir(dest_p.parent, "sign-off output parent")
    dest_p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _reject_symlink(dest_p.parent, "sign-off output parent")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    tmp_name = str(dest_p.parent / f".phase7-signoff-{os.getpid()}-{secrets.token_hex(8)}.tmp")
    fd = os.open(tmp_name, flags, 0o600)
    try:
        try:
            os.fchmod(fd, 0o644)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL, errno.ENOSYS):
                raise
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, dest_p)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return dest_p


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Generate docs/roadmap/PHASE7_SIGNOFF.md from Phase 7 evidence JSON.")
    ap.add_argument("--evidence", type=str, required=True, help="Path to wcos-phase7-exit-evidence-v1 JSON.")
    ap.add_argument("--out", type=str, default=str(DEFAULT_OUT), help="Destination Markdown path.")
    ap.add_argument("--allow-pending", action="store_true", help="Allow generating a PENDING preview when not 5/5 live.")
    args = ap.parse_args(argv)

    try:
        ev_path = _reject_symlink(args.evidence, "evidence input")
        out_path = _reject_symlink(args.out, "sign-off output")
    except ValueError as exc:
        print(f"PHASE7-SIGNOFF-ERROR: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2

    try:
        ev = load_evidence(ev_path)
        md = render_signoff_markdown(ev, allow_pending=args.allow_pending)
        write_signoff_file(out_path, md)
    except Exception as exc:
        print(f"PHASE7-SIGNOFF-ERROR: {_scrub_user_path(exc)}", file=sys.stderr)
        return 1

    print(f"PHASE7-SIGNOFF: wrote {_scrub_user_path(out_path)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
