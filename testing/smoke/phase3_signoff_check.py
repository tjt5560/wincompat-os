#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Machine-verifiable Phase 3 sign-off evaluator across Exits 1-5.

    python3 testing/smoke/phase3_signoff_check.py --ref-dir DIR [--network-log FILE] [--json]
    python3 testing/smoke/phase3_signoff_check.py --box-dir DIR [--json]

Reads saved logs from either:
  - A `desktop_reference.sh` run directory (`--ref-dir DIR`):
      * machine.txt            (display setup, accel, image SHA-256)
      * picture.log            (`DESKTOP-SCREENSHOT: PASS` -> Exit 1)
      * window.log             (`DESKTOP-WINDOW: PASS` -> Exit 2)
      * themes-scroll-{1,2,3}.log (`SHELL-LIVE-THEMES: PASS` -> Exit 3;
                                   3 consecutive `SHELL-LIVE-SCROLL: PASS` on `QEMU kvm`
                                   with fps >= 57.0, p95_ms <= 20.0, longest_ms <= 100.0 -> Exit 4)
      * network_quiet.log (or --network-log FILE) (`NETWORK-QUIET: PASS` + 0 quiet packets + controls -> Exit 5)
  - A box-side run directory (`--box-dir DIR`):
      * desktop_screenshot.log, desktop_window.log, shell_live.log, network_quiet.log
      * Box scroll numbers are recorded for comparison only and NEVER pass Exit 4.

Prints `PHASE3-SIGNOFF: PASS (5/5 exits)` (exit 0) only when all 5 exits pass strict criteria,
otherwise `PHASE3-SIGNOFF: FAIL (...)` (exit 1).
"""
import argparse
import errno
import json
import math
import os
import pathlib
import re
import stat
import sys

MEASURED_RE = re.compile(
    r"measured:\s*frames\s+(\d+),\s*fps\s+([0-9.]+),\s*median_ms\s+([0-9.]+),"
    r"\s*p95_ms\s+([0-9.]+),\s*over_33ms\s+(\d+),\s*longest_ms\s+([0-9.]+)"
)
ON_LINE_RE = re.compile(r"^\s*on:\s*QEMU\s+(\S+),\s*(.+?),\s*(hardware|software)\s+graphics\s*$", re.M)
NET_PHASE_RE = re.compile(r"^\s*(early|off|default|manual|control-name|control-address|end):\s*(\d+)\s+packet\(s\)", re.M)

MIN_REFERENCE_FPS = 57.0
MAX_REFERENCE_P95_MS = 20.0
MAX_REFERENCE_LONGEST_MS = 100.0


MAX_LOG_BYTES = 16 * 1024 * 1024
_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")


def _is_forbidden_sys_path(raw: str) -> bool:
    collapsed = "/" + raw.lstrip("/") if raw.startswith("/") else raw
    norm = os.path.normpath(collapsed)
    return any(norm == p or norm.startswith(p + "/") for p in _FORBIDDEN_SYS_PREFIXES)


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
    raw = os.fspath(path)
    if not raw or not raw.strip() or "\x00" in raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"{label}: empty, whitespace, NUL, or control-character path refused")
    p = pathlib.Path(raw)
    if ".." in p.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: '..' traversal refused ({_scrub_pii(repr(raw))})")
    abs_norm = os.path.normpath(os.path.abspath(raw))
    real_norm = os.path.normpath(os.path.realpath(abs_norm))
    for cand in (raw, abs_norm, real_norm):
        if _is_forbidden_sys_path(cand):
            raise ValueError(f"{label}: /dev, /proc, and /sys paths are refused ({_scrub_pii(repr(raw))})")
    cur = p if p.is_absolute() else (pathlib.Path.cwd() / p)
    for node in (cur, *cur.parents):
        try:
            st = os.lstat(node)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: non-directory ancestor refused ({_scrub_pii(str(node))})") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: symlink refused ({_scrub_pii(str(node))})")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"{label}: special file refused ({_scrub_pii(str(node))})")
        if node != cur and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"{label}: non-directory ancestor refused ({_scrub_pii(str(node))})")
    return p


def _read_text(path):
    if path is None:
        return ""
    p = _assert_safe_path(path, label="log file")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(str(p), flags)
    except FileNotFoundError:
        return ""
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"log file: symlink refused ({_scrub_pii(str(p))})") from exc
        if exc.errno in (errno.ENXIO, errno.EAGAIN, errno.EWOULDBLOCK):
            raise ValueError(f"log file: non-regular file or FIFO refused ({_scrub_pii(str(p))})") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"log file: non-regular file refused ({_scrub_pii(str(p))})")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"log file: unreadable file ({_scrub_pii(str(p))})")
        if st.st_size > MAX_LOG_BYTES:
            raise ValueError(f"log file: exceeds {MAX_LOG_BYTES} byte limit ({_scrub_pii(str(p))})")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_LOG_BYTES:
                raise ValueError(f"log file: exceeds {MAX_LOG_BYTES} byte limit ({_scrub_pii(str(p))})")
            chunks.append(chunk)
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8", errors="replace").replace("\r", "")


def eval_exit1(text):
    """Evaluate desktop_screenshot.py output (Exit 1)."""
    t = (text or "").replace("\r", "")
    has_pass = bool(re.search(r"^DESKTOP-SCREENSHOT:\s*PASS\s*$", t, re.M))
    has_fail = bool(re.search(r"^DESKTOP-SCREENSHOT:\s*FAIL\b", t, re.M))
    ok = has_pass and not has_fail
    detail = "DESKTOP-SCREENSHOT: PASS" if ok else (
        "DESKTOP-SCREENSHOT: FAIL present" if has_fail else "missing DESKTOP-SCREENSHOT: PASS"
    )
    return {"passed": ok, "detail": detail}


def eval_exit2(text):
    """Evaluate desktop_window.py output (Exit 2)."""
    t = (text or "").replace("\r", "")
    has_pass = bool(re.search(r"^DESKTOP-WINDOW:\s*PASS\s*$", t, re.M))
    has_fail = bool(re.search(r"^DESKTOP-WINDOW:\s*FAIL\b", t, re.M))
    ok = has_pass and not has_fail
    detail = "DESKTOP-WINDOW: PASS" if ok else (
        "DESKTOP-WINDOW: FAIL present" if has_fail else "missing DESKTOP-WINDOW: PASS"
    )
    return {"passed": ok, "detail": detail}


def eval_exit3(logs):
    """Evaluate SHELL-LIVE-THEMES across one or more shell_live.py logs (Exit 3)."""
    if not logs:
        return {"passed": False, "count": "0/0", "detail": "no shell_live logs provided"}
    bad = []
    passed_n = 0
    for name, text in logs:
        t = (text or "").replace("\r", "")
        has_pass = bool(re.search(r"^SHELL-LIVE-THEMES:\s*PASS\s*$", t, re.M))
        has_fail = bool(re.search(r"^SHELL-LIVE-THEMES:\s*FAIL\b", t, re.M))
        if has_pass and not has_fail:
            passed_n += 1
        elif has_fail:
            bad.append(f"{name}: SHELL-LIVE-THEMES: FAIL")
        else:
            bad.append(f"{name}: missing SHELL-LIVE-THEMES: PASS")
    return {
        "passed": not bad,
        "count": f"{passed_n}/{len(logs)}",
        "detail": "all runs SHELL-LIVE-THEMES: PASS" if not bad else "; ".join(bad),
    }


def parse_scroll_run(text):
    """Parse one shell_live.py log's scroll verdict, metrics, and display/graphics line."""
    t = (text or "").replace("\r", "")
    verdict = None
    m_v = re.search(r"^SHELL-LIVE-SCROLL:\s*(PASS|FAIL|RECORDED\b.*)$", t, re.M)
    if m_v:
        verdict = m_v.group(1).strip()

    metrics = None
    m_m = MEASURED_RE.search(t)
    if m_m:
        cand = {
            "frames": int(m_m.group(1)),
            "fps": float(m_m.group(2)),
            "median_ms": float(m_m.group(3)),
            "p95_ms": float(m_m.group(4)),
            "over_33ms": int(m_m.group(5)),
            "longest_ms": float(m_m.group(6)),
        }
        if all(math.isfinite(cand[k]) for k in ("fps", "median_ms", "p95_ms", "longest_ms")):
            metrics = cand

    env = None
    m_o = ON_LINE_RE.search(t)
    if m_o:
        env = {
            "accel": m_o.group(1).strip(),
            "display": m_o.group(2).strip(),
            "graphics": m_o.group(3).strip(),
        }
    return {"verdict": verdict, "metrics": metrics, "env": env}


def eval_exit4(logs, required_runs=3):
    """Evaluate Exit 4: requires 3 consecutive KVM reference PASS runs meeting 60 fps thresholds."""
    runs = []
    bad = []
    if len(logs) < required_runs:
        bad.append(f"need {required_runs} consecutive reference runs, got {len(logs)}")

    for name, text in logs:
        parsed = parse_scroll_run(text)
        run_issues = []
        v = parsed["verdict"]
        if v != "PASS":
            run_issues.append(f"verdict={v or 'missing'}")
        env = parsed["env"]
        if not env:
            run_issues.append("missing 'on: QEMU ...' line")
        elif env["accel"] != "kvm":
            run_issues.append(f"accel={env['accel']} (must be kvm)")
        m = parsed["metrics"]
        if not m:
            run_issues.append("missing measured scroll metrics")
        else:
            if m["fps"] < MIN_REFERENCE_FPS:
                run_issues.append(f"fps={m['fps']} < {MIN_REFERENCE_FPS}")
            if m["p95_ms"] > MAX_REFERENCE_P95_MS:
                run_issues.append(f"p95_ms={m['p95_ms']} > {MAX_REFERENCE_P95_MS}")
            if m["longest_ms"] > MAX_REFERENCE_LONGEST_MS:
                run_issues.append(f"longest_ms={m['longest_ms']} > {MAX_REFERENCE_LONGEST_MS}")
        if run_issues:
            bad.append(f"{name}: {', '.join(run_issues)}")
        runs.append({"name": name, **parsed, "passed": not run_issues})

    passed_n = sum(1 for r in runs if r["passed"])
    return {
        "passed": not bad and passed_n >= required_runs,
        "count": f"{passed_n}/{max(required_runs, len(logs))}",
        "runs": runs,
        "detail": (
            f"{passed_n}/{len(runs)} KVM reference runs passed"
            if not bad else "; ".join(bad)
        ),
    }


def eval_exit5(text):
    """Evaluate network_quiet.py output (Exit 5): PASS + 0 quiet packets + controls fired."""
    t = (text or "").replace("\r", "")
    has_pass = bool(re.search(r"^NETWORK-QUIET:\s*PASS\s*$", t, re.M))
    has_fail = bool(re.search(r"^NETWORK-QUIET:\s*FAIL\b", t, re.M))
    phases = {m.group(1): int(m.group(2)) for m in NET_PHASE_RE.finditer(t)}

    issues = []
    if has_fail:
        issues.append("NETWORK-QUIET: FAIL present")
    if not has_pass:
        issues.append("missing NETWORK-QUIET: PASS")

    for q in ("early", "off", "default", "manual", "end"):
        if q not in phases:
            issues.append(f"missing {q} phase")
        elif phases[q] != 0:
            issues.append(f"{q}={phases[q]} packets (expected 0)")

    for ctrl in ("control-name", "control-address"):
        if ctrl not in phases:
            issues.append(f"missing {ctrl} phase")
        elif phases[ctrl] < 1:
            issues.append(f"{ctrl}=0 packets (control did not fire)")

    return {
        "passed": not issues,
        "phases": phases,
        "detail": "NETWORK-QUIET: PASS (0 quiet packets, controls verified)" if not issues else "; ".join(issues),
    }


def parse_machine_info(text):
    """Extract key-value metadata lines from desktop_reference.sh machine.txt."""
    info = {}
    for line in (text or "").replace("\r", "").splitlines():
        if ":" in line:
            k, _, v = line.partition(":")
            key = k.strip().lower()
            if key in ("commit", "image", "accel", "display", "kernel", "cpus", "render nodes"):
                info[key] = v.strip()
    return info


def _assert_readable_dir(path, label: str = "dir") -> pathlib.Path:
    d = _assert_safe_path(path, label=label)
    if not d.is_dir():
        raise ValueError(f"{label}: not a directory ({_scrub_pii(str(d))})")
    st = os.lstat(d)
    if (stat.S_IMODE(st.st_mode) & 0o555) == 0 or not os.access(d, os.R_OK | os.X_OK):
        raise PermissionError(f"{label}: unreadable directory ({_scrub_pii(str(d))})")
    return d


def evaluate_ref_dir(ref_dir, network_log=None):
    """Evaluate a desktop_reference.sh run directory + optional external network_quiet.log."""
    d = _assert_readable_dir(ref_dir, label="ref-dir")
    e1 = eval_exit1(_read_text(d / "picture.log"))
    e2 = eval_exit2(_read_text(d / "window.log"))
    scroll_logs = [(f"themes-scroll-{i}", _read_text(d / f"themes-scroll-{i}.log")) for i in (1, 2, 3)]
    e3 = eval_exit3(scroll_logs)
    e4 = eval_exit4(scroll_logs, required_runs=3)
    net_path = _assert_safe_path(network_log, label="network-log") if network_log is not None else (d / "network_quiet.log")
    e5 = eval_exit5(_read_text(net_path))
    exits = {"exit1": e1, "exit2": e2, "exit3": e3, "exit4": e4, "exit5": e5}
    passed_n = sum(1 for v in exits.values() if v["passed"])
    return {
        "mode": "reference",
        "machine": parse_machine_info(_read_text(d / "machine.txt")),
        "exits": exits,
        "passed": passed_n,
        "total": 5,
        "all_passed": passed_n == 5,
    }


def evaluate_box_dir(box_dir):
    """Evaluate a box-side Phase 3 run directory (Exit 4 always fails strict sign-off)."""
    d = _assert_readable_dir(box_dir, label="box-dir")
    e1 = eval_exit1(_read_text(d / "desktop_screenshot.log"))
    e2 = eval_exit2(_read_text(d / "desktop_window.log"))
    sl = [("shell_live", _read_text(d / "shell_live.log"))]
    e3 = eval_exit3(sl)
    e4 = eval_exit4(sl, required_runs=3)
    e5 = eval_exit5(_read_text(d / "network_quiet.log"))
    exits = {"exit1": e1, "exit2": e2, "exit3": e3, "exit4": e4, "exit5": e5}
    passed_n = sum(1 for v in exits.values() if v["passed"])
    return {
        "mode": "box",
        "machine": {},
        "exits": exits,
        "passed": passed_n,
        "total": 5,
        "all_passed": passed_n == 5,
    }


def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Evaluate Phase 3 sign-off run artifacts (Exits 1-5).")
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--ref-dir", type=str, help="desktop_reference.sh output directory")
    group.add_argument("--box-dir", type=str, help="box-side Phase 3 run directory")
    ap.add_argument("--network-log", type=str, help="optional network_quiet.log path for --ref-dir")
    ap.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = ap.parse_args(argv)

    try:
        result = evaluate_ref_dir(args.ref_dir, args.network_log) if args.ref_dir is not None else evaluate_box_dir(args.box_dir)
    except (ValueError, OSError) as exc:
        print(f"phase3_signoff_check: {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
    else:
        for key in ("exit1", "exit2", "exit3", "exit4", "exit5"):
            v = result["exits"][key]
            status = "PASS" if v["passed"] else "FAIL"
            print(f"  {key}: {status} — {v['detail']}")
        verdict = "PASS" if result["all_passed"] else "FAIL"
        print(f"PHASE3-SIGNOFF: {verdict} ({result['passed']}/{result['total']} exits)")
    return 0 if result["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
