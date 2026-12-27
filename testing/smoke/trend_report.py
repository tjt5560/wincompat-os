#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Smoke trend and flake report (offline, stdlib only).

Reads the smoke runner's results and the test PC job records, and reports per-test trends:

  testing/smoke/trend_report.py [--results-dir testing/results] [--recent N] [--window N] [--since YYYY-MM-DD] [--runner NAME]
                                [--format md|json|both] [--json-out PATH] [--md-out PATH]
                                [--fail-on-flaky] [--fail-on-active-flaky]

Inputs
  <results-dir>/*/summary.json          one smoke run each (schemas 2, 3 and the oldest schema-less form).
                                        Symlinked directories (testing/results/latest) are skipped so a run
                                        is not counted twice. Nested copies (ci-local results) are not scanned.
  <results-dir>/pc-jobs/*/result.json   one test PC job record each.

Runs are ordered chronologically by "started" (then "finished"), falling back to the YYYYmmdd-HHMMSS
stamp in the run directory name, then to the directory name. --runner NAME keeps only runs whose
runner_label equals NAME (case-insensitive); for older runs without runner_label the runner part of the
directory name <YYYYmmdd-HHMMSS>-<runner>-<hex> is used.

Per test (over all scanned runs unless noted)
  runs, pass/fail/skip/xfail/xpass counts and rates (count / runs). "timeout" and any unknown status are
  counted separately and shown in the "other" column.
  p50 / p95 runtime in seconds over runs with a numeric "seconds": linear interpolation between closest
  ranks (the same as numpy's default): index = (n - 1) * p, value = x[floor] + frac * (x[ceil] - x[floor]).
  recent outcome sequence: the test's outcomes in the last N scanned runs (--recent, default 20), oldest
  first, written with one letter each: P pass, F fail, S skip, X xfail, Y xpass, T timeout, ? other.

Flaky rule
  A test is flaky when its recent outcome sequence contains at least one pass and at least one fail.
  timeout counts as a fail; skip, xfail and xpass are ignored. So a steady pass, a steady fail, a steady
  xfail, or pass mixed only with skip/xfail/xpass is not flaky. "transitions" counts how often the outcome
  changes between pass and fail among the pass/fail/timeout outcomes of the recent sequence.

Malformed, truncated or wrongly shaped JSON files are skipped with a warning on stderr; the report is
still produced. Exit: 0 ok | 1 --fail-on-flaky and at least one flaky test | 2 usage error or missing
results dir.
"""
import argparse
import contextlib
import datetime as dt
import errno
import io
import json
import math
import pathlib
import re
import os
import stat
import sys
import tempfile

MAX_JSON_BYTES = 8 * 1024 * 1024
MAX_TOML_BYTES = 4 * 1024 * 1024
MAX_LOG_BYTES = 32 * 1024 * 1024
MAX_TEXT_BYTES = 256 * 1024
_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")


def _is_forbidden_sys_path(raw: str) -> bool:
    collapsed = "/" + raw.lstrip("/") if raw.startswith("/") else raw
    norm = os.path.normpath(collapsed)
    return any(norm == p or norm.startswith(p + "/") for p in _FORBIDDEN_SYS_PREFIXES)


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)


def _assert_safe_path(path: pathlib.Path, label: str = "path") -> pathlib.Path:
    raw = os.fspath(path) if not isinstance(path, str) else path
    if not isinstance(raw, str) or not raw or not raw.strip() or _has_control_chars(raw):
        raise ValueError(f"{label}: empty or control-character path")
    path = Path(raw) if "Path" in globals() else pathlib.Path(raw)
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: refusing parent traversal in {_scrub_pii(str(path))}")
    if _is_forbidden_sys_path(raw):
        raise ValueError(f"{label}: refusing system path {path}")
    cur = path if path.is_absolute() else (pathlib.Path.cwd() / path)
    for anc in cur.parents:
        try:
            ast = os.lstat(anc)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: non-directory ancestor in {_scrub_pii(str(anc))}") from exc
        if stat.S_ISLNK(ast.st_mode) or not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"{label}: refusing non-directory or symlinked ancestor {_scrub_pii(str(anc))}")
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: non-directory ancestor in {_scrub_pii(str(cur))}") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: refusing symlink {_scrub_pii(str(cur))}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"{label}: refusing special file {_scrub_pii(str(cur))}")
    resolved = os.path.realpath(str(cur))
    if _is_forbidden_sys_path(resolved):
        raise ValueError(f"{label}: refusing resolved system path {resolved}")
    return path


def _strict_json_loads(raw: str):
    def _no_dups(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _no_nonfinite(tok: str):
        raise ValueError(f"non-finite JSON constant: {tok!r}")

    return json.loads(raw, object_pairs_hook=_no_dups, parse_constant=_no_nonfinite)


def _read_regular_text(path: pathlib.Path, max_bytes: int, *, errors: str = "strict", label: str = "path") -> str:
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
            raise PermissionError(f"{label}: unreadable file {_scrub_pii(str(path))}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: {path} exceeds {max_bytes} bytes")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label}: {path} exceeds {max_bytes} bytes")
            chunks.append(chunk)
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8", errors=errors)


_PII_PATH_RE = re.compile(
    r"""(?:[/\\]root(?:[/\\][^/\\\s'"\):]+)?(?![A-Za-z0-9_-])|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'"\):]+|[A-Za-z]:[/\\]+Users[/\\]+[^/\\\s'"\):]+)""",
    re.IGNORECASE,
)
_FAT_FCHMOD_ERRNOS = frozenset(
    e for e in (
        getattr(os, "errno", None),
        1,   # EPERM
        22,  # EINVAL
        95,  # EOPNOTSUPP / ENOTSUP
        getattr(errno, "ENOSYS", 38),
    ) if isinstance(e, int)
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


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in _FAT_FCHMOD_ERRNOS:
            raise


def _check_writable_dir(parent: pathlib.Path) -> None:
    try:
        stv = os.statvfs(str(parent))
    except OSError:
        stv = None
    if stv is not None and hasattr(os, "ST_RDONLY"):
        fl = getattr(stv, "f_flag", None)
        if isinstance(fl, int) and (fl & os.ST_RDONLY):
            raise PermissionError(f"output parent is on a read-only filesystem: {_scrub_pii(str(parent))}")
    if not os.access(str(parent), os.W_OK | os.X_OK):
        raise PermissionError(f"output parent is not writable: {_scrub_pii(str(parent))}")


def _assert_writable_dir(path: pathlib.Path, label: str = "directory") -> pathlib.Path:
    p = _assert_safe_path(path, label=label)
    cur = p if p.is_absolute() else (pathlib.Path.cwd() / p)
    while not cur.exists() and cur != cur.parent:
        cur = cur.parent
    try:
        st = os.lstat(cur)
    except OSError as exc:
        raise PermissionError(f"{label}: cannot stat {_scrub_pii(str(cur))}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{label}: not a directory ({_scrub_pii(str(cur))})")
    if (stat.S_IMODE(st.st_mode) & 0o222) == 0:
        raise PermissionError(f"{label}: read-only directory ({_scrub_pii(str(cur))})")
    if hasattr(os, "statvfs"):
        try:
            vfs = os.statvfs(cur)
        except OSError:
            vfs = None
        if vfs is not None and hasattr(os, "ST_RDONLY"):
            fl = getattr(vfs, "f_flag", None)
            if isinstance(fl, int) and (fl & os.ST_RDONLY):
                raise PermissionError(f"{label}: read-only filesystem ({_scrub_pii(str(cur))})")
    return p


def _write_text_atomic(path: pathlib.Path, text: str, mode: int = 0o600) -> None:
    _assert_safe_path(path, label="output")
    try:
        st = os.lstat(str(path))
    except FileNotFoundError:
        st = None
    if st is not None and not stat.S_ISREG(st.st_mode):
        raise ValueError(f"output: refusing non-regular target {path}")
    parent = path.parent
    _assert_writable_dir(parent, label="output directory")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _assert_safe_path(parent, label="output parent")
    _check_writable_dir(parent)
    fd, tmp_name = tempfile.mkstemp(prefix=".trend-", dir=str(parent))
    try:
        _best_effort_fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
import tomllib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import corpus_signoff  # noqa: E402

STATUSES = ("pass", "fail", "skip", "xfail", "xpass")
LETTERS = {"pass": "P", "fail": "F", "skip": "S", "xfail": "X", "xpass": "Y", "timeout": "T"}
STAMP_RE = re.compile(r"^(\d{8})-(\d{6})(?:-(.+)-[0-9A-Za-z]+)?$")
RUN_ID_RUNNER_RE = re.compile(r"^\d{8}-\d{6}-(.+)-[0-9A-Za-z]+$")


def load_json(path, warnings):
    try:
        return _strict_json_loads(_read_regular_text(pathlib.Path(path), MAX_JSON_BYTES, errors="replace", label="json"))
    except (OSError, ValueError) as e:
        warnings.append(f"{path}: unreadable or malformed JSON ({e.__class__.__name__}: {e}); skipped")
        return None


def parse_time(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        t = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    # Drop the offset without converting: run directory stamps are local Eastern time, and every
    # summary.json "started" value seen so far carries the -05:00/-04:00 Eastern offset.
    return t.replace(tzinfo=None)


def stamp_time(name):
    m = STAMP_RE.match(name)
    if not m:
        return None
    try:
        return dt.datetime.strptime(m.group(1) + m.group(2), "%Y%m%d%H%M%S")
    except ValueError:
        return None


def run_runner(summary, dirname):
    label = summary.get("runner_label")
    if isinstance(label, str) and label:
        return label
    machine = summary.get("machine")
    if isinstance(machine, dict) and isinstance(machine.get("runner"), str) and machine["runner"]:
        return machine["runner"]
    m = RUN_ID_RUNNER_RE.match(dirname)
    return m.group(1) if m else ""


def num(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)) and math.isfinite(v):
        return float(v)
    return None


def percentile(values, p):
    """Linear interpolation between closest ranks; None for no values."""
    xs = sorted(values)
    if not xs:
        return None
    k = (len(xs) - 1) * p
    lo = math.floor(k)
    hi = min(lo + 1, len(xs) - 1)
    return xs[lo] + (k - lo) * (xs[hi] - xs[lo])


def scan_runs(results_dir, runner, warnings, since=None):
    runs = []
    no_summary = 0
    for d in sorted(p for p in results_dir.iterdir() if p.is_dir()):
        if d.is_symlink() or d.name == "pc-jobs":
            continue
        f = d / "summary.json"
        if not f.is_file():
            no_summary += 1
            continue
        data = load_json(f, warnings)
        if data is None:
            continue
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            warnings.append(f"{f}: no 'results' list; skipped")
            continue
        label = run_runner(data, d.name)
        if runner and label.lower() != runner.lower():
            continue
        when = parse_time(data.get("started")) or parse_time(data.get("finished")) or stamp_time(d.name)
        if since is not None and (when is None or when < since):
            continue
        results = []
        for t in data["results"]:
            if not isinstance(t, dict) or not isinstance(t.get("name"), str):
                warnings.append(f"{f}: result entry without a name; ignored")
                continue
            status = t.get("status")
            results.append((t["name"], status if isinstance(status, str) else "unknown", num(t.get("seconds"))))
        runs.append({
            "dir": d.name,
            "time": when,
            "runner": label,
            "git": data.get("git") if isinstance(data.get("git"), str) else "",
            "results": results,
        })
    runs.sort(key=lambda r: (r["time"] is None, r["time"] or dt.datetime.min, r["dir"]))
    return runs, no_summary


def is_fail(status):
    return status in ("fail", "timeout")


def per_test(runs, recent, flake_window=5):
    window_start = max(0, len(runs) - recent) if recent else 0
    stats = {}
    for i, run in enumerate(runs):
        for name, status, secs in run["results"]:
            s = stats.setdefault(name, {"runs": 0, "counts": {}, "seconds": [], "recent": [], "all_pf_raw": []})
            s["runs"] += 1
            s["counts"][status] = s["counts"].get(status, 0) + 1
            if secs is not None:
                s["seconds"].append(secs)
            if i >= window_start:
                s["recent"].append(status)
            if status == "pass" or is_fail(status):
                s["all_pf_raw"].append(status)
    out = []
    for name in sorted(stats):
        s = stats[name]
        c = s["counts"]
        n = s["runs"]
        row = {"name": name, "runs": n}
        for st in STATUSES:
            row[st] = c.get(st, 0)
            row[st + "_rate"] = round(c.get(st, 0) / n, 4) if n else 0.0
        row["other"] = n - sum(c.get(st, 0) for st in STATUSES)
        p50, p95 = percentile(s["seconds"], 0.5), percentile(s["seconds"], 0.95)
        row["p50_seconds"] = None if p50 is None else round(p50, 3)
        row["p95_seconds"] = None if p95 is None else round(p95, 3)
        seq = s["recent"]
        pf = ["pass" if x == "pass" else "fail" for x in seq if x == "pass" or is_fail(x)]
        rp, rf = pf.count("pass"), pf.count("fail")
        row["recent_sequence"] = "".join(LETTERS.get(x, "?") for x in seq)
        row["recent_pass"] = rp
        row["recent_fail"] = rf
        row["transitions"] = sum(1 for a, b in zip(pf, pf[1:]) if a != b)
        row["flaky"] = rp > 0 and rf > 0
        all_raw = s["all_pf_raw"]
        all_pf = ["pass" if x == "pass" else "fail" for x in all_raw]
        ever_flaky = ("pass" in all_pf) and ("fail" in all_pf)
        win_raw = all_raw[-flake_window:] if flake_window else all_raw
        win_pf = ["pass" if x == "pass" else "fail" for x in win_raw]
        wp, wf = win_pf.count("pass"), win_pf.count("fail")
        trailing_passes = 0
        for outcome in reversed(all_pf):
            if outcome == "pass":
                trailing_passes += 1
            else:
                break
        if not ever_flaky:
            flake_status = "none"
        elif wf == 0 and wp > 0:
            flake_status = "resolved"
        else:
            flake_status = "active"
        row["flake_status"] = flake_status
        row["window_sequence"] = "".join(LETTERS.get(x, "?") for x in win_raw)
        row["window_pass"] = wp
        row["window_fail"] = wf
        row["trailing_passes"] = trailing_passes
        out.append(row)
    return out


def scan_pc_jobs(results_dir, warnings):
    jobs = []
    base = results_dir / "pc-jobs"
    if not base.is_dir():
        return jobs
    for d in sorted(p for p in base.iterdir() if p.is_dir()):
        f = d / "result.json"
        if not f.is_file():
            warnings.append(f"{d}: no result.json; skipped")
            continue
        data = load_json(f, warnings)
        if data is None:
            continue
        if not isinstance(data, dict):
            warnings.append(f"{f}: not a JSON object; skipped")
            continue

        def s(key):
            v = data.get(key)
            return v if isinstance(v, str) else ""

        jobs.append({
            "dir": d.name,
            "commit": s("short_sha") or s("commit")[:12],
            "team": s("team"),
            "job": s("job"),
            "status": s("status") or "unknown",
            "recorded_et": s("recorded_et"),
        })
    jobs.sort(key=lambda j: (j["recorded_et"], j["dir"]))
    return jobs


def format_since(since):
    if not isinstance(since, dt.datetime):
        return None
    if since.hour == 0 and since.minute == 0 and since.second == 0 and since.microsecond == 0:
        return since.date().isoformat()
    return since.isoformat()


def build_report(results_dir, recent, runner, flake_window=5, since=None):
    warnings = []
    runs, no_summary = scan_runs(results_dir, runner, warnings, since=since)
    tests = per_test(runs, recent, flake_window=flake_window)
    jobs = scan_pc_jobs(results_dir, warnings)
    job_counts = {}
    for j in jobs:
        job_counts[j["status"]] = job_counts.get(j["status"], 0) + 1
    fmt = lambda t: t.isoformat() if t else None
    return {
        "tool": "testing/smoke/trend_report.py",
        "results_dir": str(results_dir),
        "runner_filter": runner or None,
        "since_filter": format_since(since),
        "recent_window": recent,
        "flake_window": flake_window,
        "runs_scanned": len(runs),
        "run_dirs_without_summary": no_summary,
        "first_run": runs[0]["dir"] if runs else None,
        "last_run": runs[-1]["dir"] if runs else None,
        "first_run_time": fmt(runs[0]["time"]) if runs else None,
        "last_run_time": fmt(runs[-1]["time"]) if runs else None,
        "tests_tracked": len(tests),
        "flaky_tests": [t["name"] for t in tests if t["flaky"]],
        "active_flaky_tests": [t["name"] for t in tests if t["flake_status"] == "active"],
        "resolved_flaky_tests": [t["name"] for t in tests if t["flake_status"] == "resolved"],
        "tests": tests,
        "pc_jobs": {"scanned": len(jobs), "status_counts": dict(sorted(job_counts.items())), "jobs": jobs},
        "warnings": warnings,
    }


# ---------------------------------------------------------------- Phase 2 check

WINE_IMAGE = "kernel/boot/work/rootfs-wine.ext4"
STREAK = 3


def phase2_runs(results_dir, warnings):
    """Chronological list of runs with the fields the Phase 2 checks use."""
    runs = []
    for d in sorted(p for p in results_dir.iterdir() if p.is_dir()):
        if d.is_symlink() or d.name == "pc-jobs":
            continue
        f = d / "summary.json"
        if not f.is_file():
            continue
        data = load_json(f, warnings)
        if data is None:
            continue
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            warnings.append(f"{f}: no 'results' list; skipped")
            continue
        machine = data.get("machine") if isinstance(data.get("machine"), dict) else {}
        images = data.get("images") if isinstance(data.get("images"), dict) else {}
        img = images.get(WINE_IMAGE) if isinstance(images.get(WINE_IMAGE), dict) else {}
        results = {}
        for t in data["results"]:
            if isinstance(t, dict) and isinstance(t.get("name"), str):
                results[t["name"]] = t
        runs.append({
            "dir": d.name,
            "time": parse_time(data.get("started")) or parse_time(data.get("finished")) or stamp_time(d.name),
            "runner": run_runner(data, d.name),
            "git": data.get("git") if isinstance(data.get("git"), str) else "",
            "dirty": data.get("dirty") if isinstance(data.get("dirty"), bool) else None,
            "tags": data.get("tags") if isinstance(data.get("tags"), list) else [],
            "only": data.get("only") if isinstance(data.get("only"), str) else "",
            "counts": data.get("counts") if isinstance(data.get("counts"), dict) else {},
            "non_root": machine.get("non_root") if isinstance(machine.get("non_root"), bool) else None,
            "machine_accel": machine.get("qemu_accel") if isinstance(machine.get("qemu_accel"), str) else None,
            "wine_image": img.get("sha256")[:8] if isinstance(img.get("sha256"), str) else None,
            "results": results,
        })
    runs.sort(key=lambda r: (r["time"] is None, r["time"] or dt.datetime.min, r["dir"]))
    return runs


def run_accel(run, test):
    """Accelerator recorded for a test: the result's own "accel", else machine.qemu_accel, else None."""
    a = test.get("accel")
    if isinstance(a, str) and a:
        return a
    return run["machine_accel"]


def describe_run(run, test=None, image=False):
    info = {"run": run["dir"], "commit": run["git"] or None, "dirty": run["dirty"],
            "non_root": run["non_root"]}
    if test is not None:
        info["status"] = test.get("status")
        info["accel"] = run_accel(run, test)
        if image:
            info["wine_image"] = run["wine_image"]
    return info


def streak_check(runs, runner, require_kvm_nonroot):
    """Latest STREAK non-skipped boot.qemu.wine-7zip runs on runner are all pass."""
    name = "boot.qemu.wine-7zip"
    seen = []
    for run in runs:
        if run["runner"].lower() != runner:
            continue
        t = run["results"].get(name)
        if t is None or t.get("status") == "skip":
            continue
        seen.append((run, t))
    latest = seen[-STREAK:]
    problems = []
    streak = 0
    for run, t in reversed(seen):
        if t.get("status") == "pass":
            streak += 1
        else:
            break
    if len(latest) < STREAK:
        problems.append(f"only {len(latest)} non-skipped run(s) on {runner}")
    for run, t in latest:
        if t.get("status") != "pass":
            problems.append(f"{run['dir']}: {t.get('status')}")
        if require_kvm_nonroot:
            accel = run_accel(run, t)
            if accel is not None and accel != "kvm":
                problems.append(f"{run['dir']}: accel={accel}, not kvm")
            if run["non_root"] is False:
                problems.append(f"{run['dir']}: non_root=false")
    images = sorted({run["wine_image"] or "not recorded" for run, _ in latest})
    if len(images) > 1:
        problems.append(f"the runs used different images ({', '.join(images)})")
    commits = sorted({run["git"] or "not recorded" for run, _ in latest})
    detail = ""
    if latest:
        detail = (f"image rootfs-wine.ext4 {', '.join(images)}"
                  f"{' (same image)' if len(images) == 1 else ' (different images)'}; "
                  f"commit {', '.join(commits)}{'' if len(commits) == 1 else ' (different commits)'}")
    return {
        "criterion": f"{STREAK} consecutive green {name} on {runner}"
                     + (" with accel=kvm and non_root=true when recorded" if require_kvm_nonroot else ""),
        "status": "PASS" if not problems else "FAIL",
        "streak": streak,
        "runs": [describe_run(run, t, image=True) for run, t in latest],
        "detail": "; ".join(problems + ([detail] if detail else [])),
    }


def latest_result_check(runs, name, label):
    """Latest non-skipped result of one test, across all runners, is pass."""
    found = None
    for run in runs:
        t = run["results"].get(name)
        if t is not None and t.get("status") != "skip":
            found = (run, t)
    if found is None:
        return {"criterion": label, "status": "FAIL", "streak": None, "runs": [],
                "detail": f"no non-skipped {name} result recorded"}
    run, t = found
    info = describe_run(run, t, image=(name == "boot.qemu.wine-7zip"))
    info["runner"] = run["runner"] or None
    return {"criterion": label, "status": "PASS" if t.get("status") == "pass" else "FAIL", "streak": None,
            "runs": [info], "detail": f"{run['dir']} ({run['runner'] or 'runner not recorded'}): {t.get('status')}"}


def latest_fast_smoke_check(runs):
    """Latest full fast smoke run (tags == ["fast"], no --only) has 0 failed and 0 timeout."""
    label = "latest full fast smoke run (make smoke) has 0 failed"
    found = None
    for run in runs:
        if run["tags"] == ["fast"] and not run["only"]:
            found = run
    if found is None:
        return {"criterion": label, "status": "FAIL", "streak": None, "runs": [],
                "detail": "no full fast smoke run recorded"}
    c = found["counts"]
    fail = sum(v for k, v in c.items() if k in ("fail", "timeout") and isinstance(v, int))
    info = describe_run(found)
    info["runner"] = found["runner"] or None
    info["counts"] = {k: c.get(k) for k in ("pass", "fail", "skip", "timeout") if k in c}
    return {"criterion": label, "status": "PASS" if fail == 0 and c else "FAIL", "streak": None,
            "runs": [info],
            "detail": f"{found['dir']} ({found['runner'] or 'runner not recorded'}): "
                      + ", ".join(f"{c.get(k, 0)} {k}" for k in ("pass", "fail", "skip"))}


def phase2_check(results_dir, corpus=None):
    warnings = []
    runs = phase2_runs(results_dir, warnings)
    corpus = DEFAULT_CORPUS if corpus is None else corpus
    apps, corpus_err = load_corpus_apps(corpus, warnings)
    if corpus_err:
        warnings.append(corpus_err)
    criteria = [
        streak_check(runs, "box", False),
        streak_check(runs, "minipc-kvm", True),
        latest_result_check(runs, "boot.qemu.wine-7zip", "latest boot.qemu.wine-7zip run passes (Phase 2 exit 1)"),
        latest_fast_smoke_check(runs),
        latest_result_check(runs, "compat.corpus", "latest compat.corpus result passes (Phase 2 exit 5)"),
        latest_result_check(runs, "compat.launcher-unit", "latest compat.launcher-unit result passes (Phase 2 exit 5)"),
        latest_result_check(runs, "compat.compat-center",
                            "latest compat.compat-center result passes (Phase 2 exit 4 staleness test)"),
        latest_result_check(runs, "boot.qemu.systemd-image", "latest boot.qemu.systemd-image run passes"),
        per_app_streak_check(results_dir, runs, apps, corpus_err, warnings),
        bit32_check(results_dir, runs, apps, corpus_err, warnings),
        signoff_check(results_dir, "box", "tcg"),
        signoff_check(results_dir, "minipc-kvm", "kvm"),
    ]
    failed = [c["criterion"] for c in criteria if c["status"] != "PASS"]
    return {
        "tool": "testing/smoke/trend_report.py --phase2-check",
        "results_dir": str(results_dir),
        "runs_scanned": len(runs),
        "criteria": criteria,
        "failed_criteria": failed,
        "overall": "PASS" if not failed else "FAIL",
        "corpus": str(corpus),
        "corpus_apps": len(apps) if apps is not None else 0,
        "not_checked": [
            "the boot.qemu.wine-7zip rows use the older test root disk (rootfs-wine.ext4); only the corpus sign-off rows "
            "say anything about the preview image",
        ],
        "warnings": warnings,
    }


# ---------------------------------------------------------------- corpus sign-off runs (Phase 2 exits 2 and 3)

SIGNOFF_DIRS = {"box": "corpus-signoff", "minipc-kvm": "corpus-signoff-minipc-kvm"}  # one folder of runs per machine


def signoff_image():
    """sha256 of the only image the sign-off counts for, from corpus/signoff-image.txt."""
    text = _read_regular_text(corpus_signoff.HERE / "signoff-image.txt", MAX_TEXT_BYTES, label="signoff-image.txt")
    pins = re.findall(r"^([0-9a-f]{64})\b", text, re.M)
    if len(pins) != 1:
        raise ValueError(f"signoff-image.txt must name exactly one image, found {len(pins)}")
    return pins[0]


def signoff_check(results_dir, runner, accel):
    """The latest STREAK corpus_signoff.py runs from one machine pass criterion 2, all on the pinned image.

    Uses the committed corpus and criterion2.txt, like `corpus_signoff.py --criterion2`."""
    want = signoff_image()
    folder = pathlib.Path(results_dir) / SIGNOFF_DIRS[runner]
    dirs = sorted(d for d in folder.iterdir() if d.is_dir())[-STREAK:] if folder.is_dir() else []
    problems, rows = [], []
    for d in dirs:
        try:
            info = _strict_json_loads(_read_regular_text(d / "run.json", MAX_JSON_BYTES, label="run.json"))
        except (OSError, ValueError):
            info = {}
        image = str(info.get("image_sha256") or "")
        rows.append({"run": d.name, "runner": runner, "commit": info.get("commit"), "accel": info.get("accel"),
                     "wine_image": image[:8] or None})
        if image != want:
            problems.append(f"{d.name}: image {image[:8] or 'not recorded'} is not the sign-off image {want[:8]}")
        if info.get("accel") != accel:
            problems.append(f"{d.name}: accel={info.get('accel')}, not {accel}")
    if len(dirs) < STREAK:
        problems.append(f"only {len(dirs)} corpus sign-off run(s) in {SIGNOFF_DIRS[runner]}/")
    else:
        corpus = tomllib.loads(_read_regular_text(DEFAULT_CORPUS, MAX_TOML_BYTES, label="corpus.toml"))
        with contextlib.redirect_stdout(io.StringIO()):
            problems += corpus_signoff.criterion2(corpus, corpus_signoff.wanted_apps(), dirs)
    return {"criterion": f"{STREAK} corpus sign-off runs in a row on {runner} pass every listed app, on the sign-off "
                         "image (Phase 2 exits 2 and 3)",
            "status": "FAIL" if problems else "PASS", "streak": None, "runs": rows,
            "detail": "; ".join([f"sign-off image wcos-systemd-wine.img {want[:8]}"] + problems)}


# ---------------------------------------------------------------- per-app outcomes on the older test root disk

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_CORPUS = REPO_ROOT / "compat" / "apps" / "corpus.toml"
WINE_TEST = "boot.qemu.wine-7zip"
WINE_LOG = "boot.qemu.wine-7zip.log"
MIN_APPS = 5
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
CHECK_RE = re.compile(r"WCOS-WINE: CHECK (\S+) (PASS|FAIL|SKIP)(?=\s|$)")
CHECK_TOKEN_RE = re.compile(r"(?<![\w-])[a-z0-9]+(?:-[a-z0-9]+)+(?![\w-])")
ARCH32 = frozenset({"x86", "win32", "i386", "i686", "x86_32", "32"})
CONSOLE_KINDS = frozenset({"console", "cli"})


def parse_wine_checks(text):
    """{check: PASS|FAIL|SKIP} from 'WCOS-WINE: CHECK <name> PASS|FAIL|SKIP' lines (ANSI/CR stripped).

    If a check is printed more than once, FAIL wins over SKIP wins over PASS."""
    rank = {"PASS": 0, "SKIP": 1, "FAIL": 2}
    out = {}
    for line in ANSI_RE.sub("", text.replace("\r", "")).split("\n"):
        m = CHECK_RE.search(line)
        if not m:
            continue
        name, st = m.group(1), m.group(2)
        if name not in out or rank[st] > rank[out[name]]:
            out[name] = st
    return out


def load_corpus_apps(path, warnings):
    """Corpus apps ([[app]] and [[bundle]]) with arch, kind and the guest check names named in
    guest_check / status. Returns (apps, error)."""
    try:
        import tomllib
    except ImportError:  # pragma: no cover
        return None, "tomllib not available (Python 3.11+ needed)"
    try:
        data = tomllib.loads(_read_regular_text(pathlib.Path(path), MAX_TOML_BYTES, label="--corpus"))
    except FileNotFoundError:
        return None, f"corpus not found: {path}"
    except (OSError, ValueError) as e:
        return None, f"corpus unreadable: {path}: {e}"
    apps = []
    for table in ("app", "bundle"):
        for a in data.get(table, []) if isinstance(data.get(table), list) else []:
            if not isinstance(a, dict) or not isinstance(a.get("id"), str):
                continue
            checks = a.get("checks") if isinstance(a.get("checks"), list) else None
            if checks is None:
                checks = []
                for field in ("guest_check", "status"):
                    for tok in CHECK_TOKEN_RE.findall(str(a.get(field, ""))):
                        if tok not in checks:
                            checks.append(tok)
            apps.append({"id": a["id"], "arch": str(a.get("arch", "")).lower(),
                         "kind": str(a.get("kind", a.get("ui", ""))).lower(),
                         "checks": [c for c in checks if isinstance(c, str)
                                     and not re.fullmatch(r"[\d-]+", c) and c != "passes-in-guest"]})
    if not apps:
        return None, f"corpus has no [[app]] or [[bundle]] entries: {path}"
    return apps, None


def run_checks(results_dir, run, warnings):
    """Per-check outcomes of boot.qemu.wine-7zip in one run: the result's recorded per_app, else the
    run's boot.qemu.wine-7zip.log. Returns (checks or None, source)."""
    t = run["results"].get(WINE_TEST) or {}
    pa = t.get("per_app")
    if isinstance(pa, dict) and isinstance(pa.get("checks"), dict) and pa["checks"]:
        checks = {k: str(v).upper() for k, v in pa["checks"].items()
                  if isinstance(k, str) and str(v).upper() in ("PASS", "FAIL", "SKIP")}
        if checks:
            return checks, "summary.json per_app"
    log = pathlib.Path(results_dir) / run["dir"] / WINE_LOG
    try:
        text = _read_regular_text(log, MAX_LOG_BYTES, errors="replace", label="wine log")
    except OSError:
        return None, "none"
    checks = parse_wine_checks(text)
    return (checks, WINE_LOG) if checks else (None, "none")


def app_outcomes(apps, checks):
    """{app id: PASS|FAIL|SKIP} for corpus apps with at least one recorded check in this run.

    An app is FAIL if any of its checks failed, SKIP if none failed but one was skipped, else PASS."""
    out = {}
    for a in apps:
        seen = [checks[c] for c in a["checks"] if c in checks]
        if not seen:
            continue
        out[a["id"]] = "FAIL" if "FAIL" in seen else ("SKIP" if "SKIP" in seen else "PASS")
    return out


def wine_runs_for(runs, runner):
    seen = []
    for run in runs:
        if run["runner"].lower() != runner:
            continue
        t = run["results"].get(WINE_TEST)
        if t is None or t.get("status") == "skip":
            continue
        seen.append((run, t))
    return seen


def per_app_streak_check(results_dir, runs, apps, corpus_err, warnings):
    label = (f">= {MIN_APPS} corpus apps with {STREAK} consecutive PASS in boot.qemu.wine-7zip on both box and "
             f"minipc-kvm (older test root disk)")
    base = {"criterion": label, "streak": None, "runs": [], "apps": [], "apps_by_runner": {}}
    if apps is None:
        return {**base, "status": "FAIL", "detail": corpus_err}
    problems, rows, qualifying = [], [], {}
    for runner in ("box", "minipc-kvm"):
        seen = wine_runs_for(runs, runner)[-STREAK:]
        if len(seen) < STREAK:
            problems.append(f"only {len(seen)} non-skipped {WINE_TEST} run(s) on {runner}")
        per_run = []
        for run, t in seen:
            checks, source = run_checks(results_dir, run, warnings)
            outcomes = app_outcomes(apps, checks) if checks else {}
            per_run.append(outcomes)
            info = describe_run(run, t, image=True)
            info["runner"] = runner
            info["per_app_source"] = source
            info["apps"] = outcomes
            rows.append(info)
            if checks is None:
                problems.append(f"{run['dir']}: no per-app CHECK lines ({WINE_LOG} missing or empty)")
            if t.get("status") != "pass":
                problems.append(f"{run['dir']}: {WINE_TEST} {t.get('status')}")
        images = sorted({run["wine_image"] for run, _ in seen if run["wine_image"]})
        if len(images) > 1:
            problems.append(f"{runner}: latest {len(seen)} runs used different rootfs-wine images ({', '.join(images)})")
        ok = sorted(a["id"] for a in apps
                    if len(per_run) == STREAK and all(o.get(a["id"]) == "PASS" for o in per_run))
        qualifying[runner] = ok
    both = sorted(set(qualifying.get("box", [])) & set(qualifying.get("minipc-kvm", [])))
    if len(both) < MIN_APPS:
        problems.append(f"only {len(both)} app(s) qualify on both runners (need >= {MIN_APPS})")
    detail = [f"{len(both)} app(s) with {STREAK}/{STREAK} PASS on both runners: {', '.join(both) or 'none'}"]
    for runner in ("box", "minipc-kvm"):
        q = qualifying.get(runner, [])
        detail.append(f"{runner}: {len(q)} ({', '.join(q) or 'none'})")
    detail += problems
    return {**base, "status": "PASS" if not problems else "FAIL", "runs": rows, "apps": both,
            "apps_by_runner": qualifying, "detail": "; ".join(detail)}


def bit32_check(results_dir, runs, apps, corpus_err, warnings):
    label = ("at least one 32-bit GUI app and one 32-bit console/CLI app pass in the latest "
             "boot.qemu.wine-7zip run on box and on minipc-kvm (older test root disk)")
    base = {"criterion": label, "streak": None, "runs": [], "gui_32": {}, "console_32": {}}
    if apps is None:
        return {**base, "status": "FAIL", "detail": corpus_err}
    problems, rows, gui, con = [], [], {}, {}
    for runner in ("box", "minipc-kvm"):
        seen = wine_runs_for(runs, runner)
        if not seen:
            problems.append(f"no non-skipped {WINE_TEST} run on {runner}")
            gui[runner], con[runner] = [], []
            continue
        run, t = seen[-1]
        checks, source = run_checks(results_dir, run, warnings)
        outcomes = app_outcomes(apps, checks) if checks else {}
        info = describe_run(run, t, image=True)
        info["runner"] = runner
        info["per_app_source"] = source
        info["apps"] = outcomes
        rows.append(info)
        if checks is None:
            problems.append(f"{run['dir']}: no per-app CHECK lines ({WINE_LOG} missing or empty)")
        passed = {k for k, v in outcomes.items() if v == "PASS"}
        gui[runner] = sorted(a["id"] for a in apps if a["id"] in passed and a["arch"] in ARCH32 and a["kind"] == "gui")
        con[runner] = sorted(a["id"] for a in apps
                             if a["id"] in passed and a["arch"] in ARCH32 and a["kind"] in CONSOLE_KINDS)
        if not gui[runner]:
            problems.append(f"{runner} ({run['dir']}): no passing 32-bit GUI app")
        if not con[runner]:
            problems.append(f"{runner} ({run['dir']}): no passing 32-bit console/CLI app")
    detail = []
    for runner in ("box", "minipc-kvm"):
        detail.append(f"{runner}: 32-bit GUI {', '.join(gui.get(runner, [])) or 'none'}; "
                      f"32-bit console {', '.join(con.get(runner, [])) or 'none'}")
    detail += problems
    return {**base, "status": "PASS" if not problems else "FAIL", "runs": rows, "gui_32": gui,
            "console_32": con, "detail": "; ".join(detail)}

def fmt_val(v):
    if v is None:
        return "n/r"
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def phase2_run_text(info):
    parts = [info["run"]]
    if "status" in info:
        parts.append(str(info["status"]))
    if info.get("runner"):
        parts.append(f"runner={info['runner']}")
    parts.append(f"commit={fmt_val(info.get('commit'))}")
    if "accel" in info:
        parts.append(f"accel={fmt_val(info.get('accel'))}")
    parts.append(f"non_root={fmt_val(info.get('non_root'))}")
    if "wine_image" in info:
        parts.append(f"image={fmt_val(info.get('wine_image'))}")
    if "counts" in info:
        parts.append(", ".join(f"{v} {k}" for k, v in info["counts"].items()))
    if "per_app_source" in info:
        parts.append(f"per_app={info['per_app_source']}")
    if "apps" in info:
        apps = info["apps"]
        n = {st: sum(1 for v in apps.values() if v == st) for st in ("PASS", "FAIL", "SKIP")}
        parts.append(f"apps: {n['PASS']} PASS, {n['FAIL']} FAIL, {n['SKIP']} SKIP")
    return " ".join(parts)


def render_phase2(rep, fmt):
    L = []
    if fmt == "md":
        L += ["# Phase 2 automated check", "",
              f"- Results dir: {code(rep['results_dir'])}",
              f"- Runs scanned: {rep['runs_scanned']}",
              f"- Corpus: {code(rep['corpus'])} ({rep['corpus_apps']} apps)",
              f"- Overall: **{rep['overall']}** ({len(rep['failed_criteria'])} failing criterion/criteria)", "",
              "| # | Criterion | Status | Streak | Runs (oldest first) | Detail |",
              "|---:|---|---|---:|---|---|"]
        for i, c in enumerate(rep["criteria"], 1):
            runs = "<br>".join(md_escape(phase2_run_text(r)) for r in c["runs"]) or "-"
            streak = "-" if c["streak"] is None else str(c["streak"])
            L.append(f"| {i} | {md_escape(c['criterion'])} | {c['status']} | {streak} | {runs} | {md_escape(c['detail'])} |")
        L += ["", "n/r = not recorded in summary.json.", "", "Not checked automatically:", ""]
        L += [f"- {x}" for x in rep["not_checked"]]
    else:
        L += ["Phase 2 automated check",
              f"results dir: {rep['results_dir']}",
              f"runs scanned: {rep['runs_scanned']}",
              f"corpus: {rep['corpus']} ({rep['corpus_apps']} apps)",
              f"overall: {rep['overall']} ({len(rep['failed_criteria'])} failing criterion/criteria)", ""]
        for i, c in enumerate(rep["criteria"], 1):
            streak = "" if c["streak"] is None else f" streak={c['streak']}"
            L.append(f"[{c['status']}] {i}. {c['criterion']}{streak}")
            for r in c["runs"]:
                L.append(f"       {phase2_run_text(r)}")
            if c["detail"]:
                L.append(f"       detail: {c['detail']}")
        L += ["", "n/r = not recorded in summary.json.", "Not checked automatically:"]
        L += [f"  - {x}" for x in rep["not_checked"]]
    if rep["warnings"]:
        L += ["", "Warnings:"] + [f"- {w}" if fmt == "md" else f"  - {w}" for w in rep["warnings"]]
    L.append("")
    return "\n".join(L)


def md_escape(s):
    return str(s).replace("|", "\\|").replace("\n", " ")


def code(s):
    return chr(96) + str(s) + chr(96)


def fmt_secs(v):
    return "-" if v is None else f"{v:.2f}"


def render_md(rep):
    q = code
    L = ["# Smoke trend and flake report", ""]
    flt = ""
    if rep["runner_filter"]:
        flt += f", runner {q(rep['runner_filter'])}"
    if rep.get("since_filter"):
        flt += f", since {q(rep['since_filter'])}"
    L.append(f"- Results dir: {q(rep['results_dir'])}{flt}")
    span = f" ({rep['first_run']} .. {rep['last_run']})" if rep["runs_scanned"] else ""
    L.append(f"- Runs scanned: {rep['runs_scanned']}{span}")
    L.append(f"- Run dirs without summary.json (ignored): {rep['run_dirs_without_summary']}")
    L.append(f"- Tests tracked: {rep['tests_tracked']}")
    L.append(f"- Recent window: last {rep['recent_window']} scanned runs" if rep["recent_window"]
             else "- Recent window: all scanned runs")
    fw_desc = f"last {rep['flake_window']} non-skipped runs per test" if rep["flake_window"] else "all non-skipped runs per test"
    L.append(f"- Flaky tests: {len(rep['flaky_tests'])}")
    L.append(f"- Flake status ({fw_desc}): {len(rep['active_flaky_tests'])} active, {len(rep['resolved_flaky_tests'])} resolved historical")
    pc = rep["pc_jobs"]
    counts = " (" + ", ".join(f"{k} {v}" for k, v in pc["status_counts"].items()) + ")" if pc["scanned"] else ""
    L.append(f"- PC jobs scanned: {pc['scanned']}{counts}")
    L.append(f"- Warnings: {len(rep['warnings'])}")
    L += ["", "## Flaky Tests", ""]
    L.append("Rule: a test is flaky when its outcomes in the recent window contain at least one pass and at "
             "least one fail (timeout counts as fail; skip, xfail and xpass are ignored). Sequence letters: "
             "P pass, F fail, S skip, X xfail, Y xpass, T timeout, ? other; oldest first.")
    L.append("")
    flaky = [t for t in rep["tests"] if t["flaky"]]
    if flaky:
        L.append("| Test | Flake status | Window seq | Trailing P | Recent sequence | Recent pass | Recent fail | Transitions |")
        L.append("|---|---|---|---:|---|---:|---:|---:|")
        for t in flaky:
            L.append(f"| {md_escape(t['name'])} | {t['flake_status']} | {q(t['window_sequence'])} | "
                     f"{t['trailing_passes']} | {q(t['recent_sequence'])} | {t['recent_pass']} | "
                     f"{t['recent_fail']} | {t['transitions']} |")
    else:
        L.append("None.")
    active_only = [t for t in rep["tests"] if t["flake_status"] == "active"]
    resolved_only = [t for t in rep["tests"] if t["flake_status"] == "resolved"]
    L += ["", "### Active vs Resolved Historical Flakes", ""]
    if active_only or resolved_only:
        L.append("| Test | Status | Window seq | Trailing P | All-time P/F |")
        L.append("|---|---|---|---:|---|")
        for t in active_only + resolved_only:
            all_f = t["fail"] + t["other"]
            L.append(f"| {md_escape(t['name'])} | {t['flake_status']} | {q(t['window_sequence'])} | "
                     f"{t['trailing_passes']} | {t['pass']}/{all_f} |")
    else:
        L.append("None.")
    L += ["", "## Per-Test Summary", ""]
    if rep["tests"]:
        L.append("| Test | Runs | Pass | Fail | Skip | XFail | XPass | Other | Pass rate | p50 s | p95 s | Recent | Flaky |")
        L.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|")
        for t in rep["tests"]:
            L.append(f"| {md_escape(t['name'])} | {t['runs']} | {t['pass']} | {t['fail']} | {t['skip']} | {t['xfail']} | "
                     f"{t['xpass']} | {t['other']} | {t['pass_rate'] * 100:.1f}% | {fmt_secs(t['p50_seconds'])} | "
                     f"{fmt_secs(t['p95_seconds'])} | {q(t['recent_sequence'])} | {'yes' if t['flaky'] else ''} |")
    else:
        L.append("No smoke runs found.")
    L += ["", "## PC Jobs Summary", ""]
    if pc["jobs"]:
        L.append("| Recorded (ET) | Dir | Commit | Team | Job | Status |")
        L.append("|---|---|---|---|---|---|")
        for j in reversed(pc["jobs"]):
            L.append(f"| {md_escape(j['recorded_et'])} | {md_escape(j['dir'])} | {q(md_escape(j['commit']))} | "
                     f"{md_escape(j['team'])} | {md_escape(j['job'])} | {md_escape(j['status'])} |")
    else:
        L.append("No PC job records found.")
    L.append("")
    if rep["warnings"]:
        L += ["## Warnings", ""]
        L += [f"- {md_escape(w)}" for w in rep["warnings"]]
        L.append("")
    return "\n".join(L)


def non_negative_int(v):
    try:
        n = int(v)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {v}")
    if n < 0:
        raise argparse.ArgumentTypeError("must be >= 0")
    return n


SINCE_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def parse_since(v):
    if not isinstance(v, str) or not v.strip():
        raise argparse.ArgumentTypeError("expected YYYY-MM-DD (or ISO-8601 timestamp)")
    s_val = v.strip()
    if SINCE_DATE_RE.match(s_val):
        try:
            d = dt.date.fromisoformat(s_val)
        except ValueError:
            raise argparse.ArgumentTypeError(f"invalid --since date: {v}")
        return dt.datetime(d.year, d.month, d.day)
    if "T" in s_val or " " in s_val:
        t = parse_time(s_val)
        if t is not None:
            return t
    raise argparse.ArgumentTypeError(f"invalid --since value (expected YYYY-MM-DD or ISO-8601 timestamp): {v}")


def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Offline smoke trend and flake report (stdlib only).")
    ap.add_argument("--results-dir", default="testing/results")
    ap.add_argument("--recent", type=non_negative_int, default=20,
                    help="recent window in scanned runs for flakiness (default 20; 0 = all runs)")
    ap.add_argument("--window", type=non_negative_int, default=5,
                    help="per-test window of non-skipped pass/fail/timeout runs for active vs resolved flake status (default 5; 0 = all runs)")
    ap.add_argument("--since", type=parse_since, default=None,
                    help="only include runs at or after YYYY-MM-DD (or ISO-8601 timestamp)")
    ap.add_argument("--runner", default=None, help="only runs with this runner_label (e.g. box, minipc-kvm)")
    ap.add_argument("--format", choices=("md", "json", "both", "text"), default=None,
                    help="default md; text is only for --phase2-check")
    ap.add_argument("--phase2-check", action="store_true",
                    help="check Phase 2 automated exit criteria from the recorded smoke results")
    ap.add_argument("--corpus", default=str(DEFAULT_CORPUS),
                    help="app corpus for the per-app Phase 2 checks (default: <repo>/compat/apps/corpus.toml)")
    ap.add_argument("--json-out", default=None)
    ap.add_argument("--md-out", default=None)
    ap.add_argument("--fail-on-flaky", action="store_true", help="exit 1 if any test is flaky")
    ap.add_argument("--fail-on-active-flaky", action="store_true",
                    help="exit 1 if any historical flake is still active in the last --window non-skipped runs")
    args = ap.parse_args(argv)

    try:
        results_dir = _assert_safe_path(args.results_dir, label="--results-dir")
        if args.phase2_check:
            _assert_safe_path(args.corpus, label="--corpus")
        if args.json_out is not None:
            _assert_safe_path(args.json_out, label="--json-out")
        if args.md_out is not None:
            _assert_safe_path(args.md_out, label="--md-out")
        if args.runner is not None and (not args.runner.strip() or _has_control_chars(args.runner)):
            raise ValueError("--runner: empty or control-character runner name")
    except (ValueError, OSError) as e:
        print(f"trend_report: ERROR {_scrub_pii(str(e))}", file=sys.stderr)
        return 2
    if not results_dir.is_dir():
        print(f"trend_report: results dir not found: {_scrub_pii(str(results_dir))}", file=sys.stderr)
        return 2
    fmt = args.format or ("text" if args.phase2_check else "md")
    if fmt == "text" and not args.phase2_check:
        print("trend_report: --format text is only supported with --phase2-check", file=sys.stderr)
        return 2
    if args.phase2_check:
        if args.since is not None:
            print("trend_report: --since is not supported with --phase2-check", file=sys.stderr)
            return 2
        if fmt == "both":
            print("trend_report: --phase2-check supports --format text, md or json", file=sys.stderr)
            return 2
        try:
            rep = phase2_check(results_dir, pathlib.Path(args.corpus))
        except (OSError, ValueError) as e:
            print(f"trend_report: ERROR {_scrub_pii(str(e))}", file=sys.stderr)
            return 2
        for w in rep["warnings"]:
            print(f"trend_report: warning: {_scrub_pii(str(w))}", file=sys.stderr)
        out = json.dumps(rep, indent=2, sort_keys=True, allow_nan=False) + "\n" if fmt == "json" else render_phase2(rep, fmt)
        target = args.json_out if fmt == "json" else args.md_out
        if target:
            try:
                _write_text_atomic(pathlib.Path(target), out)
            except (OSError, ValueError) as e:
                print(f"trend_report: ERROR {_scrub_pii(str(e))}", file=sys.stderr)
                return 2
        else:
            sys.stdout.write(out)
        return 0 if rep["overall"] == "PASS" else 1
    try:
        rep = build_report(results_dir, args.recent, args.runner, flake_window=args.window, since=args.since)
    except (OSError, ValueError) as e:
        print(f"trend_report: ERROR {_scrub_pii(str(e))}", file=sys.stderr)
        return 2
    for w in rep["warnings"]:
        print(f"trend_report: warning: {_scrub_pii(str(w))}", file=sys.stderr)
    js = json.dumps(rep, indent=2, sort_keys=True, allow_nan=False) + "\n"
    md = render_md(rep)
    try:
        if args.json_out:
            _write_text_atomic(pathlib.Path(args.json_out), js)
        if args.md_out:
            _write_text_atomic(pathlib.Path(args.md_out), md)
    except (OSError, ValueError) as e:
        print(f"trend_report: ERROR {_scrub_pii(str(e))}", file=sys.stderr)
        return 2
    if fmt in ("json", "both") and not args.json_out:
        sys.stdout.write(js)
    if fmt in ("md", "both") and not args.md_out:
        sys.stdout.write(md)
    if fmt == "both" and not args.json_out and not args.md_out:
        sys.stdout.write("\n")
    if args.fail_on_flaky and rep["flaky_tests"]:
        return 1
    if args.fail_on_active_flaky and rep["active_flaky_tests"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
