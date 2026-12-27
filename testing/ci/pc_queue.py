#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Box-side job queue helper for the test mini PC (enforces docs/pc-runner/QUEUE.md).

Subcommands:
  status    Show active queue slot(s) and whether a job can start.
  check     Exit 0 if the single heavy-job slot is free, else 1 (jobs may start at any hour).
  claim     Claim the single heavy-job slot in docs/pc-runner/QUEUE.md.
  release   Release a team's claim from docs/pc-runner/QUEUE.md.
  prepare   Create a git bundle snapshot + job-manifest.json under testing/results/pc-jobs/<sha12>/.
  record    Record a completed job's commit hash and results metadata beside its manifest.
  prune-cmd Print the safe WSL command to prune job folders older than N days (default 7).
"""
import argparse
import contextlib
import fcntl
import secrets
import tempfile
import datetime
import errno
import hashlib
import json
import os
import pathlib
import re
import shlex
import stat
import subprocess
import sys
from zoneinfo import ZoneInfo

ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_QUEUE = ROOT / "docs" / "pc-runner" / "QUEUE.md"
ET = ZoneInfo("America/Toronto")
HEADER_PREFIX = "| Team | Job | Est. minutes | Start (America/Toronto) |"
SEP_PREFIX = "|---|---|---|---|"
FORBIDDEN_SYSTEM_ROOTS = ("/dev", "/proc", "/sys")
MAX_TEXT_BYTES = 1 << 20  # 1 MiB cap for queue and manifest files
MAX_CELL_LEN = 256
MAX_PRUNE_DAYS = 3650

_PII_PATH_RE = re.compile(
    r"""(?:[/\\]root(?:[/\\][^/\\\s'"\):]+)?(?![A-Za-z0-9_-])|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'"\):]+|[A-Za-z]:[/\\]+Users[/\\]+[^/\\\s'"\):]+)""",
    re.IGNORECASE,
)


def _safe_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except (PermissionError, OSError):
        pass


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


def _is_forbidden_system_path(raw: str) -> bool:
    collapsed = "/" + raw.lstrip("/") if raw.startswith("/") else raw
    norm = os.path.normpath(collapsed)
    return any(norm == root or norm.startswith(root + "/") for root in FORBIDDEN_SYSTEM_ROOTS)


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)


def _assert_safe_path(path: pathlib.Path | str, label: str) -> pathlib.Path:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise ValueError(f"invalid {label}: empty, whitespace-only, NUL, or control-character path")
    p = pathlib.Path(raw)
    if ".." in p.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"invalid {label}: '..' traversal refused ({_scrub_pii(repr(raw))})")
    abs_norm = os.path.normpath(os.path.abspath(raw))
    resolved = str(p.resolve(strict=False))
    if (
        _is_forbidden_system_path(raw)
        or _is_forbidden_system_path(abs_norm)
        or _is_forbidden_system_path(resolved)
    ):
        raise ValueError(f"invalid {label}: /dev, /proc, and /sys paths are refused ({_scrub_pii(repr(raw))})")
    cur = pathlib.Path(abs_norm)
    for anc in cur.parents:
        try:
            ast = os.lstat(anc)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"invalid {label}: non-directory ancestor refused ({_scrub_pii(str(anc))})") from exc
        if stat.S_ISLNK(ast.st_mode) or not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"invalid {label}: non-directory or symlinked ancestor refused ({_scrub_pii(str(anc))})")
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError(f"invalid {label}: non-directory ancestor refused ({_scrub_pii(str(cur))})") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"invalid {label}: symlink refused ({_scrub_pii(str(cur))})")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"invalid {label}: special file refused ({_scrub_pii(str(cur))})")
    return p


def _read_regular_text(path: pathlib.Path | str, label: str, max_bytes: int = MAX_TEXT_BYTES) -> str:
    p = _assert_safe_path(path, label)
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    try:
        fd = os.open(str(p), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"invalid {label}: symlink refused ({_scrub_pii(str(p))})") from exc
        if exc.errno in (errno.ENXIO, errno.EAGAIN, errno.EWOULDBLOCK):
            raise ValueError(f"invalid {label}: non-regular file or FIFO refused ({_scrub_pii(str(p))})") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"invalid {label}: not a regular file ({_scrub_pii(str(p))})")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"invalid {label}: file has no read permission bits ({_scrub_pii(str(p))})")
        if st.st_size > max_bytes:
            raise ValueError(f"invalid {label}: file exceeds {max_bytes} byte limit ({_scrub_pii(str(p))})")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"invalid {label}: file exceeds {max_bytes} byte limit ({_scrub_pii(str(p))})")
        return data.decode("utf-8")
    finally:
        if fd >= 0:
            os.close(fd)


def _assert_writable_dir(path: pathlib.Path | str, label: str = "directory") -> pathlib.Path:
    p = _assert_safe_path(path, label)
    target = p
    while not os.path.lexists(target) and target != target.parent:
        target = target.parent
    try:
        st = os.lstat(target)
    except OSError as exc:
        raise ValueError(f"invalid {label}: inaccessible directory ({_scrub_pii(str(target))})") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"invalid {label}: not a directory ({_scrub_pii(str(target))})")
    if (stat.S_IMODE(st.st_mode) & 0o222) == 0 or not os.access(target, os.W_OK):
        raise PermissionError(f"invalid {label}: read-only directory ({_scrub_pii(str(target))})")
    try:
        vfs = os.statvfs(target)
    except OSError:
        vfs = None
    flag = getattr(vfs, "f_flag", None)
    if isinstance(flag, int) and hasattr(os, "ST_RDONLY") and (flag & os.ST_RDONLY):
        raise PermissionError(f"invalid {label}: read-only filesystem ({_scrub_pii(str(target))})")
    return p


def _write_atomic_text(path: pathlib.Path | str, text: str, label: str, mode: int = 0o600) -> None:
    p = _assert_safe_path(path, label)
    try:
        st_existing = os.lstat(p)
    except FileNotFoundError:
        st_existing = None
    if st_existing is not None and not stat.S_ISREG(st_existing.st_mode):
        raise ValueError(f"invalid {label}: target is not a regular file ({_scrub_pii(str(p))})")
    _assert_writable_dir(p.parent, f"{label} parent")
    tmp = str(p.parent / f".{p.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(tmp, flags, 0o600)
    try:
        try:
            _safe_fchmod(fd, mode)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, p)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


def _strict_json_loads(raw: str, label: str) -> object:
    def _no_dups(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"invalid {label}: duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _no_const(tok):
        raise ValueError(f"invalid {label}: non-finite JSON constant {tok!r}")

    return json.loads(raw, object_pairs_hook=_no_dups, parse_constant=_no_const)


@contextlib.contextmanager
def queue_lock(qpath):
    """Exclusive advisory lock (fcntl.flock) for queue read-modify-write cycles.

    The lock lives in a separate file in the system temp directory, named after the resolved queue path,
    so replacing the queue file atomically does not drop it and no lock file appears in the repo.
    Writers (claim, release) take LOCK_EX and wait for each other, so two concurrent claims are
    serialized and only the first one gets the slot."""
    qpath = _assert_safe_path(qpath, "queue")
    key = hashlib.sha256(str(qpath.resolve()).encode()).hexdigest()[:16]
    lock_path = pathlib.Path(tempfile.gettempdir()) / f"wcos-pc-queue-{key}.lock"
    if lock_path.is_symlink():
        raise ValueError(f"invalid queue lock: symlink refused ({_scrub_pii(str(lock_path))})")
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(str(lock_path), flags, 0o600)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError(f"invalid queue lock: not a regular file ({_scrub_pii(str(lock_path))})")
    with os.fdopen(fd, "a+") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def write_queue(qpath, text):
    """Write the queue atomically (temp file in the same directory, then os.replace)."""
    qpath = _assert_safe_path(qpath, "queue")
    mode = qpath.stat().st_mode & 0o7777
    _write_atomic_text(qpath, text, "queue", mode=mode)


def parse_now(raw=None):
    if not raw:
        return datetime.datetime.now(ET)
    dt = datetime.datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=ET)
    return dt.astimezone(ET)


def parse_queue_table(text):
    """Return (lines, sep_idx, rows) where rows is a list of (line_idx, dict)."""
    lines = text.splitlines()
    header_idx = None
    for i, line in enumerate(lines):
        if line.strip() == HEADER_PREFIX:
            header_idx = i
            break
    if header_idx is None or header_idx + 1 >= len(lines) or lines[header_idx + 1].strip() != SEP_PREFIX:
        raise ValueError("queue table header not found in QUEUE.md")
    sep_idx = header_idx + 1
    rows = []
    i = sep_idx + 1
    while i < len(lines):
        s = lines[i].strip()
        if not s:
            break
        if s.startswith("|") and not s.endswith("|"):
            raise ValueError(f"malformed queue row at line {i + 1} (no closing '|', truncated?): {lines[i]!r}")
        if not s.startswith("|"):
            break
        cells = [c.strip() for c in s.strip("|").split("|")]
        if len(cells) != 4:
            raise ValueError(f"malformed queue row at line {i + 1}: {lines[i]!r}")
        rows.append((i, {
            "team": cells[0],
            "job": cells[1],
            "est_minutes": cells[2],
            "start_et": cells[3],
        }))
        i += 1
    return lines, sep_idx, rows


def sanitize_cell(value, field):
    if not isinstance(value, str):
        raise ValueError(f"invalid {field}: must be a string")
    v = value.strip()
    if not v or "|" in v or any(ord(ch) < 32 or ord(ch) == 127 for ch in v):
        raise ValueError(f"invalid {field}: must be non-empty and contain no '|' or control characters")
    if len(v) > MAX_CELL_LEN:
        raise ValueError(f"invalid {field}: exceeds {MAX_CELL_LEN} characters")
    return v


def cmd_status(args):
    qpath = _assert_safe_path(args.queue, "queue")
    now = parse_now(args.now)
    _, _, rows = parse_queue_table(_read_regular_text(qpath, "queue"))
    data = {
        "queue_file": str(qpath),
        "now_et": now.strftime("%Y-%m-%d %H:%M %Z"),
        "busy": bool(rows),
        "active": [r for _, r in rows],
        "can_start": not rows,
    }
    if args.json:
        print(json.dumps(data, indent=2, allow_nan=False))
    else:
        print(f"pc-queue: now={data['now_et']}")
        if not rows:
            print("pc-queue: slot is IDLE")
        else:
            for _, r in rows:
                print(f"pc-queue: BUSY team={r['team']} job={r['job']!r} est={r['est_minutes']}m start={r['start_et']}")
        print(f"pc-queue: can_start={'yes' if data['can_start'] else 'no'}")
    return 0


def cmd_check(args):
    qpath = _assert_safe_path(args.queue, "queue")
    now = parse_now(args.now)
    _, _, rows = parse_queue_table(_read_regular_text(qpath, "queue"))
    if rows:
        r = rows[0][1]
        print(f"pc-queue: BUSY ({r['team']}: {r['job']}, started {r['start_et']})", file=sys.stderr)
        return 1
    print(f"pc-queue: OK (slot free, {now.strftime('%Y-%m-%d %H:%M %Z')})")
    return 0


def cmd_claim(args):
    qpath = _assert_safe_path(args.queue, "queue")
    now = parse_now(args.now)
    team = sanitize_cell(args.team, "team")
    job = sanitize_cell(args.job, "job")
    if args.est_min <= 0:
        print("pc-queue: --est-min must be a positive integer", file=sys.stderr)
        return 2
    with queue_lock(qpath):
        text = _read_regular_text(qpath, "queue")
        lines, sep_idx, rows = parse_queue_table(text)
        if rows:
            r = rows[0][1]
            print(f"pc-queue: cannot claim; slot already held by {r['team']} ({r['job']})", file=sys.stderr)
            return 1
        stamp = now.strftime("%Y-%m-%d %H:%M %Z")
        row = f"| {team} | {job} | {args.est_min} | {stamp} |"
        lines.insert(sep_idx + 1, row)
        write_queue(qpath, "\n".join(lines) + ("\n" if text.endswith("\n") else ""))
    print(f"pc-queue: claimed {row}")
    return 0


def cmd_release(args):
    qpath = _assert_safe_path(args.queue, "queue")
    team = sanitize_cell(args.team, "team")
    with queue_lock(qpath):
        text = _read_regular_text(qpath, "queue")
        lines, _, rows = parse_queue_table(text)
        matches = [idx for idx, r in rows if r["team"].lower() == team.lower()]
        if not matches:
            if rows:
                held = ", ".join(sorted({r["team"] for _, r in rows}))
                print(f"pc-queue: no active claim for team {team!r}; slot held by {held}", file=sys.stderr)
            else:
                print(f"pc-queue: no active claim for team {team!r}; queue is empty", file=sys.stderr)
            return 1
        for idx in reversed(matches):
            del lines[idx]
        write_queue(qpath, "\n".join(lines) + ("\n" if text.endswith("\n") else ""))
    print(f"pc-queue: released {len(matches)} claim(s) for {team}")
    return 0


def sha256_file(path):
    p = _assert_safe_path(path, "bundle")
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    try:
        fd = os.open(str(p), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"invalid bundle: symlink refused ({_scrub_pii(str(p))})") from exc
        if exc.errno in (errno.ENXIO, errno.EAGAIN, errno.EWOULDBLOCK):
            raise ValueError(f"invalid bundle: non-regular file or FIFO refused ({_scrub_pii(str(p))})") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"invalid bundle: not a regular file ({_scrub_pii(str(p))})")
        h = hashlib.sha256()
        with os.fdopen(fd, "rb") as f:
            fd = -1
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    finally:
        if fd >= 0:
            os.close(fd)


def cmd_prepare(args):
    repo = _assert_safe_path(args.repo, "repo").resolve()
    team = sanitize_cell(args.team, "team").lower()
    job = sanitize_cell(args.job, "job")
    now = parse_now(args.now)
    if not args.rev or len(args.rev) > 256 or args.rev.startswith("-") or ".." in args.rev or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in args.rev):
        print(f"pc-queue: invalid revision {args.rev!r}", file=sys.stderr)
        return 2

    rev_p = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--verify", f"{args.rev}^{{commit}}"],
        capture_output=True, text=True,
    )
    if rev_p.returncode != 0:
        print(f"pc-queue: unknown revision {args.rev!r}", file=sys.stderr)
        return 2
    sha = rev_p.stdout.strip()
    s12 = sha[:12]

    out_dir = _assert_safe_path(args.out_dir, "out-dir") if args.out_dir is not None else (repo / "testing" / "results" / "pc-jobs" / s12)
    _assert_writable_dir(out_dir, label="bundle output directory")
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not args.out_dir:
        ig = subprocess.run(["git", "-C", str(repo), "check-ignore", "-q", str(out_dir / "x")], timeout=60)
        if ig.returncode != 0:
            print(f"pc-queue: {_scrub_pii(str(out_dir))} is not git-ignored", file=sys.stderr)
            return 2

    bundle = out_dir / f"wcos-{s12}.bundle"
    ref = f"refs/ci-local/tmp-{s12}-{os.getpid()}"
    subprocess.run(["git", "-C", str(repo), "update-ref", ref, sha], check=True, timeout=60)
    try:
        subprocess.run(
            ["git", "-C", str(repo), "bundle", "create", str(bundle), ref],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    finally:
        subprocess.run(["git", "-C", str(repo), "update-ref", "-d", ref], check=False, timeout=60)
    subprocess.run(
        ["git", "-C", str(repo), "bundle", "verify", str(bundle)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )

    jobs_dir = args.jobs_dir
    stage_dir = args.stage
    manifest = {
        "schema": 1,
        "team": team,
        "job": job,
        "commit": sha,
        "short_sha": s12,
        "created_et": now.strftime("%Y-%m-%d %H:%M:%S %Z"),
        "bundle_file": str(bundle),
        "bundle_bytes": bundle.stat().st_size,
        "bundle_sha256": sha256_file(bundle),
        "jobs_dir": jobs_dir,
        "stage_dir": stage_dir,
    }
    manifest_path = out_dir / "job-manifest.json"
    _write_atomic_text(manifest_path, json.dumps(manifest, indent=2, allow_nan=False) + "\n", "manifest", mode=0o600)

    print(f"pc-queue: prepared bundle {bundle} ({manifest['bundle_bytes']} bytes) for {sha}")
    print(f"pc-queue: manifest {manifest_path}")
    print("pc-queue: on the test mini PC (WSL Debian, as normal user or root):")
    print(f"  WCOS_JOBS_DIR={shlex.quote(jobs_dir)} bash ci_local.sh pc-job "
          f"--bundle {shlex.quote(stage_dir + '/wcos-' + s12 + '.bundle')} "
          f"--sha {sha} --stage {shlex.quote(stage_dir)}")
    print("pc-queue: after copying results back to the box and emptying the stage folder:")
    print(f"  python3 testing/ci/pc_queue.py record --manifest {shlex.quote(str(manifest_path))} "
          f"--status pass --results-dir <copied-results-dir>")
    print(f"  python3 testing/ci/pc_queue.py release --team {shlex.quote(args.team)}")
    return 0


def cmd_record(args):
    mpath = _assert_safe_path(args.manifest, "manifest")
    if not mpath.is_file():
        print(f"pc-queue: manifest not found: {_scrub_pii(str(mpath))}", file=sys.stderr)
        return 2
    try:
        manifest = _strict_json_loads(_read_regular_text(mpath, "manifest"), "manifest")
    except (OSError, ValueError) as e:
        print(f"pc-queue: manifest is not valid JSON: {_scrub_pii(str(mpath))} ({_scrub_pii(str(e))})", file=sys.stderr)
        return 2
    if (
        not isinstance(manifest, dict)
        or not isinstance(manifest.get("commit"), str)
        or not isinstance(manifest.get("short_sha"), str)
        or not isinstance(manifest.get("team"), str)
        or not isinstance(manifest.get("job"), str)
    ):
        print(f"pc-queue: manifest lacks required string fields ('commit'/'short_sha'/'team'/'job'): {_scrub_pii(str(mpath))}", file=sys.stderr)
        return 2
    if args.results_dir is not None:
        rdir = _assert_safe_path(args.results_dir, "results-dir")
        if not rdir.is_dir():
            # Warning only: results are sometimes copied back after record runs, so keep exit codes unchanged.
            print(f"pc-queue: warning: results dir not found: {_scrub_pii(str(args.results_dir))}", file=sys.stderr)
    commit = manifest["commit"]
    if args.commit and args.commit != commit:
        print(f"pc-queue: commit mismatch: --commit {args.commit} != manifest {commit}", file=sys.stderr)
        return 1
    now = parse_now(args.now)
    rec = {
        "schema": 1,
        "commit": commit,
        "short_sha": manifest["short_sha"],
        "team": manifest["team"],
        "job": manifest["job"],
        "status": args.status,
        "recorded_et": now.strftime("%Y-%m-%d %H:%M:%S %Z"),
        "results_dir": args.results_dir or None,
        "summary": args.summary or None,
        "bundle_sha256": manifest.get("bundle_sha256"),
    }
    rpath = mpath.parent / "result.json"
    _write_atomic_text(rpath, json.dumps(rec, indent=2, allow_nan=False) + "\n", "result", mode=0o600)
    print(f"pc-queue: recorded {args.status.upper()} for {commit} -> {rpath}")
    return 0


def build_prune_command(jobs_dir, days=7, apply=False):
    if isinstance(days, bool) or not isinstance(days, int) or days < 1 or days > MAX_PRUNE_DAYS:
        raise ValueError(f"days must be an integer between 1 and {MAX_PRUNE_DAYS}")
    if not isinstance(jobs_dir, str) or not jobs_dir.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in jobs_dir):
        raise ValueError("invalid jobs_dir: empty or control characters refused")
    if ".." in jobs_dir.replace("\\", "/").split("/") or _is_forbidden_system_path(jobs_dir):
        raise ValueError(f"invalid jobs_dir: unsafe path refused ({_scrub_pii(repr(jobs_dir))})")
    base = (
        f"find {shlex.quote(jobs_dir)} -mindepth 1 -maxdepth 1 -type d "
        f"! -name 'ci-local-cache' -mtime +{days}"
    )
    return f"{base} -exec rm -rf -- {{}} +" if apply else f"{base} -print"


def cmd_prune_cmd(args):
    try:
        cmd = build_prune_command(args.jobs_dir, days=args.days, apply=args.apply)
    except ValueError as e:
        print(f"pc-queue: {_scrub_pii(str(e))}", file=sys.stderr)
        return 2
    print(cmd)
    return 0


def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Test mini PC job queue helper (docs/pc-runner/QUEUE.md)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("status", help="Show active queue slot status")
    p_st.add_argument("--queue", default=str(DEFAULT_QUEUE))
    p_st.add_argument("--now", default=None, help="Override current time (ISO-8601, for testing)")
    p_st.add_argument("--json", action="store_true")
    p_st.set_defaults(func=cmd_status)

    p_ck = sub.add_parser("check", help="Exit 0 if slot is free")
    p_ck.add_argument("--queue", default=str(DEFAULT_QUEUE))
    p_ck.add_argument("--now", default=None)
    p_ck.set_defaults(func=cmd_check)

    p_cl = sub.add_parser("claim", help="Claim the single test mini PC slot")
    p_cl.add_argument("--team", required=True)
    p_cl.add_argument("--job", required=True)
    p_cl.add_argument("--est-min", type=int, required=True)
    p_cl.add_argument("--queue", default=str(DEFAULT_QUEUE))
    p_cl.add_argument("--now", default=None)
    p_cl.set_defaults(func=cmd_claim)

    p_rl = sub.add_parser("release", help="Release a team's queue claim")
    p_rl.add_argument("--team", required=True)
    p_rl.add_argument("--queue", default=str(DEFAULT_QUEUE))
    p_rl.set_defaults(func=cmd_release)

    p_pr = sub.add_parser("prepare", help="Create git bundle + manifest for a test mini PC job")
    p_pr.add_argument("--team", required=True)
    p_pr.add_argument("--job", required=True)
    p_pr.add_argument("--rev", default="HEAD")
    p_pr.add_argument("--jobs-dir", default="$HOME/wcos-jobs",
                      help="WSL job directory on the test mini PC (default: $HOME/wcos-jobs)")
    p_pr.add_argument("--stage", default="<stage>", help="Stage directory path on the test mini PC")
    p_pr.add_argument("--out-dir", default=None, help="Override bundle output directory")
    p_pr.add_argument("--repo", default=str(ROOT))
    p_pr.add_argument("--now", default=None)
    p_pr.set_defaults(func=cmd_prepare)

    p_rc = sub.add_parser("record", help="Record commit hash + results metadata beside a job manifest")
    p_rc.add_argument("--manifest", required=True)
    p_rc.add_argument("--status", choices=("pass", "fail", "skip"), required=True)
    p_rc.add_argument("--results-dir", default=None)
    p_rc.add_argument("--summary", default=None)
    p_rc.add_argument("--commit", default=None, help="Optional commit SHA to cross-check against manifest")
    p_rc.add_argument("--now", default=None)
    p_rc.set_defaults(func=cmd_record)

    p_pn = sub.add_parser("prune-cmd", help="Print safe WSL prune command for old job directories")
    p_pn.add_argument("--jobs-dir", default="$HOME/wcos-jobs")
    p_pn.add_argument("--days", type=int, default=7)
    p_pn.add_argument("--apply", action="store_true", help="Emit rm -rf command instead of dry-run -print")
    p_pn.set_defaults(func=cmd_prune_cmd)

    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except FileNotFoundError as e:
        print(f"pc-queue: file not found: {_scrub_pii(str(e.filename))}", file=sys.stderr)
        return 2
    except (ValueError, OSError) as e:
        # malformed queue table, missing table header, invalid cell, bad --now, bad manifest fields
        print(f"pc-queue: {_scrub_pii(str(e))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
