#!/usr/bin/env python3
"""Box-side job queue helper for the test mini PC (enforces docs/pc-runner/QUEUE.md).

Subcommands:
  status    Show active queue slot(s) and 21:15 ET cutoff state.
  check     Exit 0 if the single heavy-job slot is free and within the 21:15 ET cutoff, else 1.
  claim     Claim the single heavy-job slot in docs/pc-runner/QUEUE.md.
  release   Release a team's claim from docs/pc-runner/QUEUE.md.
  prepare   Create a git bundle snapshot + job-manifest.json under testing/results/pc-jobs/<sha12>/.
  record    Record a completed job's commit hash and results metadata beside its manifest.
  prune-cmd Print the safe WSL command to prune job folders older than N days (default 7).
"""
import argparse
import contextlib
import fcntl
import tempfile
import datetime
import hashlib
import json
import os
import pathlib
import shlex
import subprocess
import sys
from zoneinfo import ZoneInfo

ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_QUEUE = ROOT / "docs" / "pc-runner" / "QUEUE.md"
ET = ZoneInfo("America/Toronto")
CUTOFF_HOUR = 21
CUTOFF_MINUTE = 15
HEADER_PREFIX = "| Team | Job | Est. minutes | Start (America/Toronto) |"
SEP_PREFIX = "|---|---|---|---|"


@contextlib.contextmanager
def queue_lock(qpath):
    """Exclusive advisory lock (fcntl.flock) for queue read-modify-write cycles.

    The lock lives in a separate file in the system temp directory, named after the resolved queue path,
    so replacing the queue file atomically does not drop it and no lock file appears in the repo.
    Writers (claim, release) take LOCK_EX and wait for each other, so two concurrent claims are
    serialized and only the first one gets the slot."""
    key = hashlib.sha256(str(qpath.resolve()).encode()).hexdigest()[:16]
    lock_path = pathlib.Path(tempfile.gettempdir()) / f"wcos-pc-queue-{key}.lock"
    with open(lock_path, "a+") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def write_queue(qpath, text):
    """Write the queue atomically (temp file in the same directory, then os.replace)."""
    fd, tmp = tempfile.mkstemp(prefix=f".{qpath.name}.", dir=str(qpath.parent))
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, qpath.stat().st_mode & 0o7777)
        os.replace(tmp, qpath)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


def parse_now(raw=None):
    if not raw:
        return datetime.datetime.now(ET)
    dt = datetime.datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=ET)
    return dt.astimezone(ET)


def is_after_cutoff(dt):
    t = dt.astimezone(ET)
    return (t.hour, t.minute) > (CUTOFF_HOUR, CUTOFF_MINUTE)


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
    v = value.strip()
    if not v or "|" in v or "\n" in v or "\r" in v:
        raise ValueError(f"invalid {field}: must be non-empty and contain no '|' or newlines")
    return v


def cmd_status(args):
    qpath = pathlib.Path(args.queue)
    now = parse_now(args.now)
    _, _, rows = parse_queue_table(qpath.read_text())
    after = is_after_cutoff(now)
    data = {
        "queue_file": str(qpath),
        "now_et": now.strftime("%Y-%m-%d %H:%M %Z"),
        "cutoff_et": f"{CUTOFF_HOUR:02d}:{CUTOFF_MINUTE:02d} ET",
        "after_cutoff": after,
        "busy": bool(rows),
        "active": [r for _, r in rows],
        "can_start": (not rows) and (not after),
    }
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print(f"pc-queue: now={data['now_et']} cutoff={data['cutoff_et']} after_cutoff={after}")
        if not rows:
            print("pc-queue: slot is IDLE")
        else:
            for _, r in rows:
                print(f"pc-queue: BUSY team={r['team']} job={r['job']!r} est={r['est_minutes']}m start={r['start_et']}")
        print(f"pc-queue: can_start={'yes' if data['can_start'] else 'no'}")
    return 0


def cmd_check(args):
    qpath = pathlib.Path(args.queue)
    now = parse_now(args.now)
    _, _, rows = parse_queue_table(qpath.read_text())
    if rows:
        r = rows[0][1]
        print(f"pc-queue: BUSY ({r['team']}: {r['job']}, started {r['start_et']})", file=sys.stderr)
        return 1
    if is_after_cutoff(now) and not args.allow_after_cutoff:
        print(f"pc-queue: after {CUTOFF_HOUR:02d}:{CUTOFF_MINUTE:02d} ET cutoff "
              f"(now {now.strftime('%Y-%m-%d %H:%M %Z')})", file=sys.stderr)
        return 1
    print(f"pc-queue: OK (slot free, {now.strftime('%Y-%m-%d %H:%M %Z')})")
    return 0


def cmd_claim(args):
    qpath = pathlib.Path(args.queue)
    now = parse_now(args.now)
    team = sanitize_cell(args.team, "team")
    job = sanitize_cell(args.job, "job")
    if args.est_min <= 0:
        print("pc-queue: --est-min must be a positive integer", file=sys.stderr)
        return 2
    with queue_lock(qpath):
        text = qpath.read_text()
        lines, sep_idx, rows = parse_queue_table(text)
        if rows:
            r = rows[0][1]
            print(f"pc-queue: cannot claim; slot already held by {r['team']} ({r['job']})", file=sys.stderr)
            return 1
        if is_after_cutoff(now) and not args.allow_after_cutoff:
            print(f"pc-queue: cannot claim after {CUTOFF_HOUR:02d}:{CUTOFF_MINUTE:02d} ET cutoff "
                  f"(now {now.strftime('%Y-%m-%d %H:%M %Z')})", file=sys.stderr)
            return 1
        stamp = now.strftime("%Y-%m-%d %H:%M %Z")
        row = f"| {team} | {job} | {args.est_min} | {stamp} |"
        lines.insert(sep_idx + 1, row)
        write_queue(qpath, "\n".join(lines) + ("\n" if text.endswith("\n") else ""))
    print(f"pc-queue: claimed {row}")
    return 0


def cmd_release(args):
    qpath = pathlib.Path(args.queue)
    team = sanitize_cell(args.team, "team")
    with queue_lock(qpath):
        text = qpath.read_text()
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
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def cmd_prepare(args):
    repo = pathlib.Path(args.repo).resolve()
    team = sanitize_cell(args.team, "team").lower()
    job = sanitize_cell(args.job, "job")
    now = parse_now(args.now)

    rev_p = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--verify", f"{args.rev}^{{commit}}"],
        capture_output=True, text=True,
    )
    if rev_p.returncode != 0:
        print(f"pc-queue: unknown revision {args.rev!r}", file=sys.stderr)
        return 2
    sha = rev_p.stdout.strip()
    s12 = sha[:12]

    out_dir = pathlib.Path(args.out_dir) if args.out_dir else (repo / "testing" / "results" / "pc-jobs" / s12)
    out_dir.mkdir(parents=True, exist_ok=True)
    if not args.out_dir:
        ig = subprocess.run(["git", "-C", str(repo), "check-ignore", "-q", str(out_dir / "x")])
        if ig.returncode != 0:
            print(f"pc-queue: {out_dir} is not git-ignored", file=sys.stderr)
            return 2

    bundle = out_dir / f"wcos-{s12}.bundle"
    ref = f"refs/ci-local/tmp-{s12}-{os.getpid()}"
    subprocess.run(["git", "-C", str(repo), "update-ref", ref, sha], check=True)
    try:
        subprocess.run(
            ["git", "-C", str(repo), "bundle", "create", str(bundle), ref],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    finally:
        subprocess.run(["git", "-C", str(repo), "update-ref", "-d", ref], check=False)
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
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")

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
    mpath = pathlib.Path(args.manifest)
    if not mpath.is_file():
        print(f"pc-queue: manifest not found: {mpath}", file=sys.stderr)
        return 2
    try:
        manifest = json.loads(mpath.read_text())
    except (OSError, ValueError) as e:
        print(f"pc-queue: manifest is not valid JSON: {mpath} ({e})", file=sys.stderr)
        return 2
    if not isinstance(manifest, dict) or not isinstance(manifest.get("commit"), str) \
            or not isinstance(manifest.get("short_sha"), str):
        print(f"pc-queue: manifest lacks string 'commit'/'short_sha': {mpath}", file=sys.stderr)
        return 2
    if args.results_dir and not pathlib.Path(args.results_dir).is_dir():
        # Warning only: results are sometimes copied back after record runs, so keep exit codes unchanged.
        print(f"pc-queue: warning: results dir not found: {args.results_dir}", file=sys.stderr)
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
    rpath.write_text(json.dumps(rec, indent=2) + "\n")
    print(f"pc-queue: recorded {args.status.upper()} for {commit} -> {rpath}")
    return 0


def build_prune_command(jobs_dir, days=7, apply=False):
    if days < 1:
        raise ValueError("days must be >= 1")
    base = (
        f"find {shlex.quote(jobs_dir)} -mindepth 1 -maxdepth 1 -type d "
        f"! -name 'ci-local-cache' -mtime +{days}"
    )
    return f"{base} -exec rm -rf -- {{}} +" if apply else f"{base} -print"


def cmd_prune_cmd(args):
    try:
        cmd = build_prune_command(args.jobs_dir, days=args.days, apply=args.apply)
    except ValueError as e:
        print(f"pc-queue: {e}", file=sys.stderr)
        return 2
    print(cmd)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Test mini PC job queue helper (docs/pc-runner/QUEUE.md)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("status", help="Show active queue slot and cutoff status")
    p_st.add_argument("--queue", default=str(DEFAULT_QUEUE))
    p_st.add_argument("--now", default=None, help="Override current time (ISO-8601, for testing)")
    p_st.add_argument("--json", action="store_true")
    p_st.set_defaults(func=cmd_status)

    p_ck = sub.add_parser("check", help="Exit 0 if slot is free and before 21:15 ET cutoff")
    p_ck.add_argument("--queue", default=str(DEFAULT_QUEUE))
    p_ck.add_argument("--now", default=None)
    p_ck.add_argument("--allow-after-cutoff", action="store_true")
    p_ck.set_defaults(func=cmd_check)

    p_cl = sub.add_parser("claim", help="Claim the single test mini PC slot")
    p_cl.add_argument("--team", required=True)
    p_cl.add_argument("--job", required=True)
    p_cl.add_argument("--est-min", type=int, required=True)
    p_cl.add_argument("--queue", default=str(DEFAULT_QUEUE))
    p_cl.add_argument("--now", default=None)
    p_cl.add_argument("--allow-after-cutoff", action="store_true")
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
        print(f"pc-queue: file not found: {e.filename}", file=sys.stderr)
        return 2
    except ValueError as e:
        # malformed queue table, missing table header, invalid cell, bad --now, bad manifest fields
        print(f"pc-queue: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
