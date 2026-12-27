#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Machine-verifiable Phase 4 sign-off evaluator across Exits 1-7.

    python3 testing/smoke/phase4_signoff_check.py --run-dir DIR [--json]

Reads saved guest harness logs and smoke summary JSON from a sign-off run directory:
  - exits124.log (JSON summary line from phase4_exits_guest_test.py -> Exits 1, 2, 4)
  - exit3.log    (JSON summary line from phase4_exit3_guest_test.py -> Exit 3)
  - exit5.log    (optional A/B rollback results -> Exit 5)
  - exit6/serial.log or exit6.log (`UPDATE-PRIVACY: SUMMARY {...}` -> Exit 6)
  - smoke_summary.json (smoke.py summary.json with failed==0 -> Exit 7)

Prints `PHASE4-SIGNOFF: PASS` (exit 0) only when all 7 exits pass, else `FAIL` (exit 1).
"""
import argparse
import json
import os
import pathlib
import re
import stat
import sys

MAX_LOG_BYTES = 16 * 1024 * 1024
_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")


def _is_forbidden_sys_path(raw: str) -> bool:
    collapsed = "/" + raw.lstrip("/") if raw.startswith("/") else raw
    norm = os.path.normpath(collapsed)
    return any(norm == pref or norm.startswith(pref + "/") for pref in _FORBIDDEN_SYS_PREFIXES)


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)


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

def _assert_safe_path(path, label: str = "path") -> pathlib.Path:
    raw = os.fspath(path) if not isinstance(path, str) else path
    if not isinstance(raw, str) or not raw or not raw.strip() or _has_control_chars(raw):
        raise ValueError(f"{label}: empty, whitespace-only, or control-character path")
    p = pathlib.Path(raw)
    if ".." in p.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: refusing parent traversal in {_scrub_pii(str(p))}")
    if _is_forbidden_sys_path(raw):
        raise ValueError(f"{label}: refusing system path {_scrub_pii(str(p))}")
    cur = p if p.is_absolute() else (pathlib.Path.cwd() / p)
    for anc in cur.parents:
        try:
            ast = os.lstat(anc)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_pii(str(anc))}") from exc
        if stat.S_ISLNK(ast.st_mode) or not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"{label}: refusing non-directory or symlinked ancestor {_scrub_pii(str(anc))}")
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_pii(str(cur))}") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: refusing symlink {_scrub_pii(str(p))}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"{label}: refusing special file {_scrub_pii(str(p))}")
    resolved = os.path.realpath(str(cur))
    if _is_forbidden_sys_path(resolved):
        raise ValueError(f"{label}: refusing resolved system path {_scrub_pii(str(resolved))}")
    return p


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


def _read_regular_text(path: pathlib.Path, max_bytes: int = MAX_LOG_BYTES, label: str = "log") -> str:
    path = _assert_safe_path(path, label=label)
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

EXIT6_SUMMARY_RE = re.compile(r"UPDATE-PRIVACY: SUMMARY (\{[^\r\n]*\})")


def _last_json_object(text):
    for line in reversed(text.replace("\r", "").splitlines()):
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                return _strict_json_loads(s)
            except (json.JSONDecodeError, ValueError):
                continue
    return None


def eval_exits_1_2_4(text):
    """Split phase4_exits_guest_test.py JSON output into Exit 1, Exit 2, and Exit 4 verdicts."""
    obj = _last_json_object(text or "")
    if not obj or not isinstance(obj.get("checks"), dict):
        missing = {"passed": False, "detail": "missing or unparseable exits124 JSON"}
        return missing, missing, missing
    checks = obj["checks"]

    def group(prefix, expected_keys):
        bad = []
        for k in expected_keys:
            c = checks.get(k)
            if not isinstance(c, dict):
                bad.append(f"{k}: missing")
            elif not c.get("passed"):
                bad.append(f"{k}: {c.get('detail', 'failed')}")
        passed_n = len(expected_keys) - len(bad)
        return {
            "passed": not bad,
            "count": f"{passed_n}/{len(expected_keys)}",
            "detail": "all checks passed" if not bad else "; ".join(bad),
        }

    e1 = group("exit1", (
        "exit1_bad_rules_fail_closed",
        "exit1_ipc_loss_fail_closed",
        "exit1_worker_crash_fail_closed",
    ))
    e2 = group("exit2", (
        "exit2_cli_clean_and_eicar",
        "exit2_dbus_broker_and_status",
        "exit2_scan_hook_clean_and_eicar",
    ))
    e4 = group("exit4", ("exit4_worker_unprivileged_and_seccomp",))
    return e1, e2, e4


def eval_exit3(text):
    """Evaluate phase4_exit3_guest_test.py JSON output."""
    obj = _last_json_object(text or "")
    if not obj or not isinstance(obj.get("checks"), dict):
        return {"passed": False, "detail": "missing or unparseable exit3 JSON"}
    checks = obj["checks"]
    keys = (
        "exit3_eicar_plain_and_archives",
        "exit3_synthetic_samples_100pct",
        "exit3_zero_fp_shipped_files",
    )
    bad = [
        f"{k}: {checks[k].get('detail', 'failed')}" if k in checks else f"{k}: missing"
        for k in keys
        if not (isinstance(checks.get(k), dict) and checks[k].get("passed"))
    ]
    return {
        "passed": not bad,
        "count": f"{len(keys) - len(bad)}/{len(keys)}",
        "detail": "all checks passed" if not bad else "; ".join(bad),
    }


def eval_exit5(text):
    """Evaluate A/B rollback log (requires both bootcheck and watchdog PASS markers)."""
    t = (text or "").replace("\r", "")
    has_boot = "PASS  kernel.ab-rollback.bootcheck" in t or "AB-ROLLBACK-BOOTCHECK: PASS" in t
    has_wdog = "PASS  kernel.ab-rollback.watchdog" in t or "AB-ROLLBACK-WATCHDOG: PASS" in t
    missing = [name for name, ok in (("bootcheck", has_boot), ("watchdog", has_wdog)) if not ok]
    return {
        "passed": not missing,
        "count": f"{2 - len(missing)}/2",
        "detail": "bootcheck + watchdog passed" if not missing else f"missing PASS: {', '.join(missing)}",
    }


def eval_exit6(text):
    """Evaluate update_privacy_test.py serial/stdout log."""
    m = EXIT6_SUMMARY_RE.findall((text or "").replace("\r", ""))
    if not m:
        return {"passed": False, "detail": "missing UPDATE-PRIVACY: SUMMARY line"}
    try:
        s = _strict_json_loads(m[-1])
    except (json.JSONDecodeError, ValueError):
        return {"passed": False, "detail": "invalid UPDATE-PRIVACY: SUMMARY JSON"}
    if not isinstance(s, dict):
        return {"passed": False, "detail": "invalid UPDATE-PRIVACY: SUMMARY JSON"}
    raw_passed = s.get("passed", 0)
    raw_failed = s.get("failed", 0)
    if (
        isinstance(raw_passed, bool)
        or isinstance(raw_failed, bool)
        or not isinstance(raw_passed, int)
        or not isinstance(raw_failed, int)
        or raw_passed < 0
        or raw_failed < 0
    ):
        return {"passed": False, "detail": "invalid UPDATE-PRIVACY: SUMMARY counts"}
    passed_n = raw_passed
    failed_n = raw_failed
    ok = (s.get("phase4_exit6") is True) and failed_n == 0 and passed_n >= 7
    return {
        "passed": ok,
        "count": f"{passed_n}/{passed_n + failed_n}",
        "detail": "all checks passed" if ok else f"passed={passed_n} failed={failed_n}",
    }


def eval_exit7(text):
    """Evaluate smoke.py summary.json (0 failed, 0 skipped, >= 1 passed)."""
    if not text:
        return {"passed": False, "detail": "missing smoke summary.json"}
    try:
        obj = _strict_json_loads(text)
    except (json.JSONDecodeError, ValueError):
        return {"passed": False, "detail": "invalid smoke summary.json"}
    if not isinstance(obj, dict):
        return {"passed": False, "detail": "invalid smoke summary.json"}
    counts = obj.get("counts") if isinstance(obj.get("counts"), dict) else obj
    vals = []
    for raw_v in (
        counts.get("pass", counts.get("passed", 0)),
        counts.get("fail", counts.get("failed", 0)),
        counts.get("skip", counts.get("skipped", 0)),
        counts.get("timeout", 0),
    ):
        if isinstance(raw_v, bool) or not isinstance(raw_v, int) or raw_v < 0:
            return {"passed": False, "detail": "invalid smoke summary.json counts"}
        vals.append(raw_v)
    passed_n, failed_n, skipped_n, timeout_n = vals
    ok = passed_n > 0 and failed_n == 0 and skipped_n == 0 and timeout_n == 0
    return {
        "passed": ok,
        "count": f"{passed_n} passed, {failed_n} failed, {skipped_n} skipped, {timeout_n} timed out",
        "detail": "clean make smoke" if ok else f"passed={passed_n} failed={failed_n} skipped={skipped_n} timeout={timeout_n}",
    }


def _assert_readable_dir(path, label: str = "--run-dir") -> pathlib.Path:
    d = _assert_safe_path(path, label=label)
    if not d.is_dir():
        raise ValueError(f"{label}: not a directory ({_scrub_pii(str(d))})")
    st = os.lstat(d)
    if (stat.S_IMODE(st.st_mode) & 0o555) == 0 or not os.access(d, os.R_OK | os.X_OK):
        raise PermissionError(f"{label}: unreadable directory ({_scrub_pii(str(d))})")
    return d


def evaluate_run_dir(run_dir):
    d = _assert_readable_dir(run_dir, label="--run-dir")

    def read_first(*relpaths):
        for rel in relpaths:
            p = d / rel
            if p.exists() or p.is_symlink():
                try:
                    return _read_regular_text(p, MAX_LOG_BYTES, label=rel)
                except (OSError, ValueError):
                    return ""
        return ""

    e1, e2, e4 = eval_exits_1_2_4(read_first("exits124.log", "exits124/result.json"))
    e3 = eval_exit3(read_first("exit3.log", "exit3/result.json"))
    e5 = eval_exit5(read_first("exit5.log", "ab_rollback.log"))
    e6 = eval_exit6(read_first("exit6/serial.log", "exit6.log"))
    e7 = eval_exit7(read_first("smoke_summary.json", "smoke/summary.json"))

    exits = {
        "exit1": e1,
        "exit2": e2,
        "exit3": e3,
        "exit4": e4,
        "exit5": e5,
        "exit6": e6,
        "exit7": e7,
    }
    passed_exits = sum(1 for v in exits.values() if v["passed"])
    return {
        "passed": passed_exits == 7,
        "passed_exits": passed_exits,
        "total_exits": 7,
        "exits": exits,
    }


def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Evaluate Phase 4 sign-off run directory (Exits 1-7).")
    ap.add_argument("--run-dir", type=str, required=True)
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args(argv)
    try:
        run_dir = _assert_safe_path(args.run_dir, label="--run-dir")
        res = evaluate_run_dir(run_dir)
    except (ValueError, OSError) as exc:
        print(f"phase4_signoff_check: ERROR {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
    else:
        for k, v in res["exits"].items():
            tag = "PASS" if v["passed"] else "FAIL"
            cnt = f" ({v['count']})" if "count" in v else ""
            print(f"  {k}: {tag}{cnt} - {v['detail']}")
        print(f"PHASE4-SIGNOFF: {'PASS' if res['passed'] else 'FAIL'} ({res['passed_exits']}/7 exits)")
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
