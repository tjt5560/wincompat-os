#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""M2 Behavioural Rules v1 — local JSONL event-replay CLI & Security Center UI v1 alert log reader.

Clean-room, local-only, zero network I/O:
  - Bounded per-line reads (MAX_LINE_BYTES) so a single giant line cannot OOM the process.
  - Strict JSONL schema validation for both input ProcessEvent streams and stored alert logs.
  - Refuses symlink targets when writing alert logs (0o600 permissions).
"""
from __future__ import annotations

import argparse
import errno
import collections
import json
import math
import os
import re
import stat
import sys
from typing import BinaryIO, Iterator

import behavioural_rules as br

MAX_LINE_BYTES = 16 * 1024
MAX_LINES_DEFAULT = 100_000
MAX_ALERTS_READ_DEFAULT = 500

EVENT_ALLOWED_KEYS = frozenset({
    "ts", "kind", "pid", "ppid", "uid", "app_id", "exe", "path", "dst_path", "bytes_written",
})

ALERT_REQUIRED_KEYS = frozenset({
    "verdict", "rule_id", "rule_name", "severity", "pid", "uid", "app_id", "exe", "ts", "reason", "evidence",
})

VALID_SEVERITIES = frozenset({"high", "medium", "low"})


class LineTooLongError(ValueError):
    """Raised when a single JSONL line exceeds max_line_bytes."""


_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")
_USER_PATH_RE = re.compile(r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s'\"`:;,)\]]+|/root(?:[/\\][^/\\\s'\"`:;,)\]]+)?(?![A-Za-z0-9_-]))", re.IGNORECASE)
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"`:;,)\]]+", re.IGNORECASE)
_FAT_CHMOD_ERRNOS = frozenset(
    e for e in (
        errno.EPERM,
        getattr(errno, "EOPNOTSUPP", errno.EPERM),
        getattr(errno, "ENOTSUP", errno.EPERM),
        errno.EINVAL,
    )
)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        out = _USER_PATH_RE.sub("/<user-dir>", str(text))
        return _WIN_USER_PATH_RE.sub("/<user-dir>", out)
    out = str(text)
    if "%" in out or "\\" in out or "&" in out:
        def _pct_tok(m: re.Match[str]) -> str:
            tok = m.group(0)
            if "%" not in tok and "\\" not in tok and "&" not in tok:
                return tok
            dec = tok
            for _ in range(3):
                nxt = re.sub(r"%(?:[uU]00)?([0-9A-Fa-f]{2})", lambda hm: chr(int(hm.group(1), 16)) if 0x21 <= int(hm.group(1), 16) <= 0x7E else hm.group(0), dec)
                if "&" in nxt:
                    nxt = re.sub(r"(?i)&#(?:92|x5c);|&bsol;", "\\\\", nxt)
                    nxt = re.sub(r"(?i)&#(?:47|x2f);|&sol;", "/", nxt)
                if nxt == dec:
                    break
                dec = nxt
            sub = _core(dec)
            if sub != dec:
                return sub
            if "\\" in dec:
                norm = dec.replace("\\", "/")
                sub_norm = _core(norm)
                if sub_norm != norm:
                    return sub_norm
            return tok
        out = re.sub(r"\S+", _pct_tok, out)
    return _core(out)


def _is_readonly_dir(path: str) -> bool:
    cur = os.path.abspath(path)
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            parent = os.path.dirname(cur)
            if parent == cur:
                return False
            cur = parent
            continue
        except OSError:
            return True
        if not stat.S_ISDIR(st.st_mode):
            return True
        if (st.st_mode & 0o222) == 0:
            return True
        try:
            sv = os.statvfs(cur)
            if isinstance(getattr(sv, "f_flag", None), int) and (sv.f_flag & getattr(os, "ST_RDONLY", 1)):
                return True
        except OSError:
            pass
        return not os.access(cur, os.W_OK | os.X_OK)
    return False


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as e:
        if e.errno not in _FAT_CHMOD_ERRNOS:
            raise


def _assert_safe_path(path: str, *, label: str = "path") -> str:
    if not isinstance(path, str) or not path.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise ValueError(f"invalid {label}: empty or control character")
    sp = _scrub_user_path(path)
    if ".." in path.replace("\\", "/").split("/"):
        raise ValueError(f"refusing '..' traversal in {label}: {sp}")
    raw_norm = path.replace("\\", "/")
    slash_norm = re.sub(r"^/+", "/", raw_norm) if raw_norm.startswith("/") else raw_norm
    for cand in (slash_norm, os.path.normpath(os.path.abspath(path)), os.path.realpath(path)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise ValueError(f"refusing system path in {label}: {sp}")
    abs_p = os.path.abspath(path)
    drive, rest = os.path.splitdrive(abs_p)
    parts = [p for p in rest.split(os.sep) if p]
    cur = (drive + os.sep) if abs_p.startswith(os.sep) else drive
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink component in {label}: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"refusing special file component in {label}: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}")
    return abs_p


def _no_dups(pairs: list[tuple[str, object]]) -> dict:
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_json_constant(token: str):
    raise ValueError(f"non-standard JSON constant {token!r} not allowed")


def _loads_strict_object(raw: bytes, max_line_bytes: int = MAX_LINE_BYTES) -> dict:
    if len(raw) > max_line_bytes:
        raise LineTooLongError(f"line length {len(raw)} exceeds limit {max_line_bytes}")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"invalid UTF-8: {exc}") from exc
    if "\x00" in text:
        raise ValueError("NUL byte not allowed in JSONL line")
    try:
        obj = json.loads(text, object_pairs_hook=_no_dups, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise ValueError("JSONL record must be a JSON object")
    return obj


def _check_nonneg_int(obj: dict, key: str, default: int = 0) -> int:
    val = obj.get(key, default)
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise ValueError(f"field {key!r} must be a non-negative integer")
    return val


def _check_str(obj: dict, key: str, default: str = "") -> str:
    val = obj.get(key, default)
    if not isinstance(val, str):
        raise ValueError(f"field {key!r} must be a string")
    return val


def parse_event_line(raw: bytes, max_line_bytes: int = MAX_LINE_BYTES) -> br.ProcessEvent:
    """Strictly parse and validate one JSONL event line into a ProcessEvent."""
    obj = _loads_strict_object(raw, max_line_bytes=max_line_bytes)
    unknown = set(obj.keys()) - EVENT_ALLOWED_KEYS
    if unknown:
        raise ValueError(f"unknown event field(s): {sorted(unknown)}")
    for req in ("ts", "kind", "pid"):
        if req not in obj:
            raise ValueError(f"missing required field {req!r}")

    ts = obj["ts"]
    if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(ts):
        raise ValueError("field 'ts' must be a finite number")
    kind = obj["kind"]
    if not isinstance(kind, str) or kind not in br.VALID_KINDS:
        raise ValueError(f"field 'kind' must be one of {sorted(br.VALID_KINDS)}")
    pid = obj["pid"]
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ValueError("field 'pid' must be a positive integer")

    return br.ProcessEvent(
        ts=float(ts),
        kind=kind,
        pid=pid,
        ppid=_check_nonneg_int(obj, "ppid", 0),
        uid=_check_nonneg_int(obj, "uid", 0),
        app_id=_check_str(obj, "app_id", "unknown"),
        exe=_check_str(obj, "exe", ""),
        path=_check_str(obj, "path", ""),
        dst_path=_check_str(obj, "dst_path", ""),
        bytes_written=_check_nonneg_int(obj, "bytes_written", 0),
    )


def parse_alert_line(raw: bytes, max_line_bytes: int = MAX_LINE_BYTES) -> dict:
    """Strictly parse and validate one stored BehaviouralAlert JSONL record."""
    obj = _loads_strict_object(raw, max_line_bytes=max_line_bytes)
    missing = ALERT_REQUIRED_KEYS - set(obj.keys())
    if missing:
        raise ValueError(f"missing required alert field(s): {sorted(missing)}")
    extra = set(obj.keys()) - ALERT_REQUIRED_KEYS
    if extra:
        raise ValueError(f"unknown alert field(s): {sorted(extra)}")

    if obj["verdict"] != "suspicious":
        raise ValueError("alert verdict must be 'suspicious'")
    for key in ("rule_id", "rule_name", "app_id", "exe", "reason"):
        if not isinstance(obj[key], str) or (key in ("rule_id", "rule_name", "reason") and not obj[key]):
            raise ValueError(f"invalid alert string field {key!r}")
    if obj["severity"] not in VALID_SEVERITIES:
        raise ValueError(f"invalid alert severity {obj['severity']!r}")
    if isinstance(obj["pid"], bool) or not isinstance(obj["pid"], int) or obj["pid"] <= 0:
        raise ValueError("invalid alert pid")
    if isinstance(obj["uid"], bool) or not isinstance(obj["uid"], int) or obj["uid"] < 0:
        raise ValueError("invalid alert uid")
    ts = obj["ts"]
    if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(ts):
        raise ValueError("invalid alert ts")
    if not isinstance(obj["evidence"], dict):
        raise ValueError("alert evidence must be a JSON object")
    return obj


def iter_bounded_lines(
    stream: BinaryIO,
    max_line_bytes: int = MAX_LINE_BYTES,
    max_lines: int = MAX_LINES_DEFAULT,
) -> Iterator[tuple[int, bytes | None, str | None]]:
    """Yield (line_no, raw_bytes_without_newline, error_or_None) with strict per-line memory bound.

    If a line exceeds max_line_bytes, drains the remainder of that physical line in bounded
    chunks without buffering it in memory, and yields (line_no, None, "line exceeds ...").
    Blank/whitespace-only lines are skipped.
    """
    if isinstance(max_line_bytes, bool) or not isinstance(max_line_bytes, int) or max_line_bytes < 1:
        raise ValueError("max_line_bytes must be >= 1")
    if isinstance(max_lines, bool) or not isinstance(max_lines, int) or max_lines < 1:
        raise ValueError("max_lines must be >= 1")
    line_no = 0
    while line_no < max_lines:
        chunk = stream.readline(max_line_bytes + 1)
        if not chunk:
            break
        line_no += 1
        if len(chunk) > max_line_bytes and not chunk.endswith(b"\n"):
            # Oversized physical line: drain until newline or EOF in bounded chunks.
            while True:
                drain = stream.readline(max_line_bytes)
                if not drain or drain.endswith(b"\n"):
                    break
            yield (line_no, None, f"line exceeds maximum length of {max_line_bytes} bytes")
            continue
        stripped = chunk.rstrip(b"\r\n")
        if len(stripped) > max_line_bytes:
            yield (line_no, None, f"line exceeds maximum length of {max_line_bytes} bytes")
            continue
        if not stripped.strip():
            continue
        yield (line_no, stripped, None)


def _open_input_nosymlink(path: str):
    abs_p = _assert_safe_path(path, label="input")
    sp = _scrub_user_path(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(abs_p, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"input is not a regular file: {sp}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(f"input is not readable: {sp}")
    except Exception:
        os.close(fd)
        raise
    return os.fdopen(fd, "rb")


def _open_output_nosymlink(path: str):
    abs_p = _assert_safe_path(path, label="output")
    sp = _scrub_user_path(path)
    parent = os.path.dirname(abs_p)
    if parent:
        if _is_readonly_dir(parent):
            raise OSError(errno.EROFS, f"output directory is read-only or unwritable: {_scrub_user_path(parent)}")
        os.makedirs(parent, mode=0o700, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(abs_p, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"output is not a regular file: {sp}")
        _best_effort_fchmod(fd, 0o600)
    except Exception:
        os.close(fd)
        raise
    return os.fdopen(fd, "w", encoding="utf-8")


def replay_stream(
    stream: BinaryIO,
    cfg: br.RuleConfig | None = None,
    out_path: str | None = None,
    max_line_bytes: int = MAX_LINE_BYTES,
    max_lines: int = MAX_LINES_DEFAULT,
) -> tuple[dict, list[dict]]:
    """Replay a local JSONL event stream through BehaviouralEvaluator."""
    ev = br.BehaviouralEvaluator(cfg or br.RuleConfig())
    emitted: list[dict] = []
    valid_events = 0
    malformed_lines = 0
    lines_seen = 0
    by_rule: collections.Counter = collections.Counter()

    out_fh = _open_output_nosymlink(out_path) if out_path is not None else None
    try:
        for _, raw, err in iter_bounded_lines(stream, max_line_bytes=max_line_bytes, max_lines=max_lines):
            lines_seen += 1
            if err is not None or raw is None:
                malformed_lines += 1
                continue
            try:
                pe = parse_event_line(raw, max_line_bytes=max_line_bytes)
            except ValueError:
                malformed_lines += 1
                continue
            valid_events += 1
            for alert in ev.process(pe):
                d = alert.to_dict()
                emitted.append(d)
                by_rule[alert.rule_id] += 1
                if out_fh is not None:
                    out_fh.write(json.dumps(d, separators=(",", ":"), sort_keys=True, allow_nan=False) + "\n")
    finally:
        if out_fh is not None:
            out_fh.close()

    summary = {
        "lines_seen": lines_seen,
        "valid_events": valid_events,
        "malformed_lines": malformed_lines,
        "alerts_emitted": len(emitted),
        "by_rule": dict(sorted(by_rule.items())),
        "tracked_pids": ev.tracked_pid_count,
        "pids_evicted": ev.stats["pids_evicted"],
    }
    return summary, emitted


def read_alert_log(
    stream: BinaryIO,
    rule_id: str | None = None,
    severity: str | None = None,
    pid: int | None = None,
    limit: int = MAX_ALERTS_READ_DEFAULT,
    max_line_bytes: int = MAX_LINE_BYTES,
    max_lines: int = MAX_LINES_DEFAULT,
) -> dict:
    """Read and filter a local alert JSONL log for Security Center UI v1 (newest first)."""
    if limit < 1:
        raise ValueError("limit must be >= 1")
    ring: collections.deque[dict] = collections.deque(maxlen=limit)
    total_valid = 0
    total_matched = 0
    malformed_lines = 0
    by_rule: collections.Counter = collections.Counter()
    by_severity: collections.Counter = collections.Counter()

    for _, raw, err in iter_bounded_lines(stream, max_line_bytes=max_line_bytes, max_lines=max_lines):
        if err is not None or raw is None:
            malformed_lines += 1
            continue
        try:
            rec = parse_alert_line(raw, max_line_bytes=max_line_bytes)
        except ValueError:
            malformed_lines += 1
            continue
        total_valid += 1
        by_rule[rec["rule_id"]] += 1
        by_severity[rec["severity"]] += 1
        if rule_id and rec["rule_id"] != rule_id:
            continue
        if severity and rec["severity"] != severity:
            continue
        if pid is not None and rec["pid"] != pid:
            continue
        total_matched += 1
        ring.append(rec)

    alerts_newest_first = list(reversed(ring))
    return {
        "schema_version": 1,
        "total_valid": total_valid,
        "total_matched": total_matched,
        "returned": len(alerts_newest_first),
        "malformed_lines": malformed_lines,
        "by_rule": dict(sorted(by_rule.items())),
        "by_severity": dict(sorted(by_severity.items())),
        "alerts": alerts_newest_first,
    }


def _cmd_replay(args: argparse.Namespace) -> int:
    cfg = br.RuleConfig(
        doc_window_s=args.doc_window,
        doc_threshold=args.doc_threshold,
    )
    if args.input == "-":
        summary, _ = replay_stream(
            sys.stdin.buffer,
            cfg=cfg,
            out_path=args.out,
            max_line_bytes=args.max_line_bytes,
            max_lines=args.max_lines,
        )
    else:
        with _open_input_nosymlink(args.input) as fh:
            summary, _ = replay_stream(
                fh,
                cfg=cfg,
                out_path=args.out,
                max_line_bytes=args.max_line_bytes,
                max_lines=args.max_lines,
            )

    if args.json:
        print(json.dumps(summary, sort_keys=True, allow_nan=False))
    else:
        print(
            f"replay: valid={summary['valid_events']} malformed={summary['malformed_lines']} "
            f"alerts={summary['alerts_emitted']} by_rule={summary['by_rule']}"
        )

    if args.strict and summary["malformed_lines"] > 0:
        return 2
    return 1 if summary["alerts_emitted"] > 0 else 0


def _cmd_alerts(args: argparse.Namespace) -> int:
    if args.input == "-":
        report = read_alert_log(
            sys.stdin.buffer,
            rule_id=args.rule,
            severity=args.severity,
            pid=args.pid,
            limit=args.limit,
            max_line_bytes=args.max_line_bytes,
            max_lines=args.max_lines,
        )
    else:
        with _open_input_nosymlink(args.input) as fh:
            report = read_alert_log(
                fh,
                rule_id=args.rule,
                severity=args.severity,
                pid=args.pid,
                limit=args.limit,
                max_line_bytes=args.max_line_bytes,
                max_lines=args.max_lines,
            )

    if args.json:
        print(json.dumps(report, sort_keys=True, allow_nan=False))
    else:
        print(
            f"alerts: returned={report['returned']}/{report['total_matched']} "
            f"valid={report['total_valid']} malformed={report['malformed_lines']}"
        )
        for a in report["alerts"]:
            print(f"[{a['severity'].upper()}] {a['rule_id']} pid={a['pid']} app={a['app_id']} ts={a['ts']:.2f} {a['reason']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="WCOS M2 behavioural rules JSONL replay CLI & alert log reader")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_rep = sub.add_parser("replay", help="Replay a local JSONL event stream through BehaviouralEvaluator")
    p_rep.add_argument("input", help="Path to events JSONL file (or '-' for stdin)")
    p_rep.add_argument("--out", help="Optional path to write emitted alerts as JSONL (0o600, no symlinks)")
    p_rep.add_argument("--strict", action="store_true", help="Exit 2 if any malformed line is encountered")
    p_rep.add_argument("--json", action="store_true", help="Emit summary as JSON")
    p_rep.add_argument("--doc-window", type=float, default=10.0, help="Document burst window in seconds")
    p_rep.add_argument("--doc-threshold", type=int, default=12, help="Distinct document threshold")
    p_rep.add_argument("--max-line-bytes", type=int, default=MAX_LINE_BYTES, help="Max bytes per JSONL line")
    p_rep.add_argument("--max-lines", type=int, default=MAX_LINES_DEFAULT, help="Max lines to read")
    p_rep.set_defaults(func=_cmd_replay)

    p_al = sub.add_parser("alerts", help="Read and filter a local alert JSONL log for Security Center UI v1")
    p_al.add_argument("input", help="Path to alerts JSONL file (or '-' for stdin)")
    p_al.add_argument("--rule", help="Filter by rule_id (e.g. WCOS-BEH-001)")
    p_al.add_argument("--severity", choices=sorted(VALID_SEVERITIES), help="Filter by severity")
    p_al.add_argument("--pid", type=int, help="Filter by process ID")
    p_al.add_argument("--limit", type=int, default=MAX_ALERTS_READ_DEFAULT, help="Max alerts to return (newest first)")
    p_al.add_argument("--max-line-bytes", type=int, default=MAX_LINE_BYTES, help="Max bytes per JSONL line")
    p_al.add_argument("--max-lines", type=int, default=MAX_LINES_DEFAULT, help="Max lines to read")
    p_al.add_argument("--json", action="store_true", help="Emit structured Security Center UI v1 JSON")
    p_al.set_defaults(func=_cmd_alerts)

    os.umask(0o077)
    args = p.parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError, RecursionError) as exc:
        print(f"error: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
