#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS Phase 7 (P7-31) ACPI / S0ix / S3 sleep & resume readiness and cycle checker.

Inspects sysfs power state, mem_sleep modes, ACPI PM profile, suspend_stats,
S0ix residency counters, and optional battery levels; recommends the safest
sleep mode (s2idle vs deep), evaluates recorded sleep/resume cycles (resume
latency, battery drain %/hr, S0ix residency, failed devices), and emits plain
user-facing reports + JSON for Shell/Testing.

Host-testable, offline, zero network.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import pathlib
import re
import stat
import sys

SCHEMA_VERSION = "wcos-sleep-report-v1"
MAX_ACCEPTABLE_RESUME_MS = 5000
MAX_ACCEPTABLE_DRAIN_PCT_PER_HR = 2.0

PM_PROFILES = {
    "0": "unspecified",
    "1": "desktop",
    "2": "mobile",
    "3": "workstation",
    "4": "enterprise_server",
    "5": "soho_server",
    "6": "appliance_pc",
    "7": "performance_server",
    "8": "tablet",
}


MAX_SYSFS_BYTES = 256 * 1024


USER_PATH_PII_RE = re.compile(
    r"""(?i)([/\\](?:home|Users|run[/\\]media|media|mnt)[/\\]|[A-Za-z]:[/\\]+Users[/\\]+)[^/\s'"\\,;]+|(?:(?<=file://localhost)|(?<![A-Za-z0-9_]))[/\\]root(?:[/\\][^/\s'"\\,;]*|(?![A-Za-z0-9_-]))"""
)


def _decode_pct_ascii(text: str) -> str:
    cur = text
    for _ in range(4):
        nxt = re.sub(
            r"(?i)%(?:u00)?([0-9A-Fa-f]{2})|&#(?:x([0-9A-Fa-f]{1,4})|([0-9]{1,4}));|&(bsol|sol);",
            lambda m: (
                chr(int(m.group(1), 16)) if (m.group(1) and 0x20 <= int(m.group(1), 16) <= 0x7E)
                else chr(int(m.group(2), 16)) if (m.group(2) and 0x20 <= int(m.group(2), 16) <= 0x7E)
                else chr(int(m.group(3), 10)) if (m.group(3) and 0x20 <= int(m.group(3), 10) <= 0x7E)
                else ("\\" if (m.group(4) or "").lower() == "bsol" else "/" if m.group(4) else m.group(0))
            ),
            cur,
        )
        if nxt == cur:
            break
        cur = nxt
    return cur


def _redact_user_path(text: str) -> str:
    _repl = lambda m: f"{m.group(1)}[REDACTED]" if m.group(1) else "[REDACTED]"
    if "%" in text or "&" in text:
        dec = _decode_pct_ascii(text)
        if dec != text:
            dec_out = USER_PATH_PII_RE.sub(_repl, dec)
            if dec_out != dec:
                return dec_out
    out = USER_PATH_PII_RE.sub(_repl, text)
    return out


def _read_text(path: pathlib.Path) -> str | None:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = -1
    try:
        fd = os.open(str(path), flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(MAX_SYSFS_BYTES)
        return data.decode("utf-8", errors="replace").strip()
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)


def _read_int(path: pathlib.Path) -> int | None:
    txt = _read_text(path)
    if txt is None:
        return None
    try:
        return int(txt)
    except ValueError:
        return None


def _parse_mem_sleep(raw: str | None) -> tuple[list[str], str | None]:
    if not raw:
        return [], None
    modes: list[str] = []
    active: str | None = None
    for tok in raw.split():
        if tok.startswith("[") and tok.endswith("]"):
            name = tok[1:-1]
            modes.append(name)
            active = name
        else:
            modes.append(tok)
    return modes, active


def _assert_safe_sysfs_root(sysfs_root: pathlib.Path) -> None:
    raw = str(sysfs_root)
    if not raw.strip() or "\x00" in raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"sysfs_root is empty or contains NUL/control characters: {_redact_user_path(raw)!r}")
    if ".." in sysfs_root.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"sysfs_root must not contain '..' traversal: {_redact_user_path(str(sysfs_root))}")
    if sysfs_root.is_symlink():
        raise ValueError(f"sysfs_root must not be a symlink: {_redact_user_path(str(sysfs_root))}")
    for ancestor in sysfs_root.parents:
        if ancestor == pathlib.Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise ValueError(f"sysfs_root must not have a symlinked ancestor: {_redact_user_path(str(ancestor))}")
        if ancestor.exists() and not ancestor.is_dir():
            raise ValueError(f"non-directory ancestor refused for sysfs_root: {_redact_user_path(str(ancestor))}")
    if os.path.lexists(raw):
        st = os.lstat(raw)
        if (
            stat.S_ISFIFO(st.st_mode)
            or stat.S_ISSOCK(st.st_mode)
            or stat.S_ISBLK(st.st_mode)
            or stat.S_ISCHR(st.st_mode)
        ):
            raise ValueError(f"sysfs_root must not be a special file: {_redact_user_path(str(sysfs_root))}")
        if stat.S_ISDIR(st.st_mode) and (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"sysfs_root directory is unreadable (0o000): {_redact_user_path(str(sysfs_root))}")
    if os.path.lexists(raw):
        st = os.lstat(raw)
        if (
            stat.S_ISFIFO(st.st_mode)
            or stat.S_ISSOCK(st.st_mode)
            or stat.S_ISBLK(st.st_mode)
            or stat.S_ISCHR(st.st_mode)
        ):
            raise ValueError(f"sysfs_root must not be a special file: {_redact_user_path(str(sysfs_root))}")


def probe_sleep_readiness(sysfs_root: pathlib.Path = pathlib.Path("/sys")) -> dict:
    _assert_safe_sysfs_root(sysfs_root)
    power_states_raw = _read_text(sysfs_root / "power" / "state") or ""
    power_states = power_states_raw.split()
    mem_modes, active_mem_sleep = _parse_mem_sleep(_read_text(sysfs_root / "power" / "mem_sleep"))
    pm_code = _read_text(sysfs_root / "firmware" / "acpi" / "pm_profile")
    pm_profile = PM_PROFILES.get(pm_code or "", "unknown")
    has_battery = False
    ps_dir = sysfs_root / "class" / "power_supply"
    try:
        ps_ok = ps_dir.is_dir() and not ps_dir.is_symlink()
    except OSError:
        ps_ok = False
    if ps_ok:
        try:
            for entry in sorted(ps_dir.iterdir(), key=lambda p: p.name):
                if (_read_text(entry / "type") or "").strip().lower() == "battery":
                    has_battery = True
                    break
        except OSError:
            pass

    stats_dir = sysfs_root / "power" / "suspend_stats"
    raw_last_dev = _read_text(stats_dir / "last_failed_dev") or ""
    clean_last_dev = _redact_user_path("".join(ch for ch in raw_last_dev if 0x20 <= ord(ch) != 0x7F)).strip()
    suspend_stats = {
        "success": max(0, _read_int(stats_dir / "success") or 0),
        "fail": max(0, _read_int(stats_dir / "fail") or 0),
        "failed_suspend": max(0, _read_int(stats_dir / "failed_suspend") or 0),
        "failed_resume": max(0, _read_int(stats_dir / "failed_resume") or 0),
        "last_failed_dev": clean_last_dev,
    }

    s0ix_residency_us = _read_int(
        sysfs_root / "devices" / "system" / "cpu" / "cpuidle" / "low_power_idle_system_residency_us"
    )
    if s0ix_residency_us is None:
        s0ix_residency_us = _read_int(sysfs_root / "kernel" / "debug" / "pmc_core" / "slp_s0_residency_usec")

    # Recommend sleep mode
    warnings: list[str] = []
    if "mem" not in power_states and "freeze" not in power_states:
        recommended_mode = "unavailable"
        status = "unsupported"
        warnings.append("Kernel/firmware does not expose suspend-to-RAM (mem) or freeze.")
    elif "deep" in mem_modes and s0ix_residency_us is None:
        recommended_mode = "deep"
        status = "ready"
        if active_mem_sleep != "deep":
            warnings.append("Hardware exposes S3 (deep) without S0ix residency counters; prefer mem_sleep=deep.")
    elif "s2idle" in mem_modes:
        recommended_mode = "s2idle"
        status = "ready"
        if pm_profile in ("mobile", "tablet") and s0ix_residency_us is None:
            warnings.append("Laptop uses s2idle without an exposed S0ix residency counter; verify battery drain.")
    elif "deep" in mem_modes:
        recommended_mode = "deep"
        status = "ready"
    else:
        recommended_mode = "freeze"
        status = "degraded"
        warnings.append("Only basic freeze is available; deep sleep and s2idle are absent.")

    if suspend_stats["fail"] > 0 or suspend_stats["failed_resume"] > 0:
        status = "degraded"
        dev_note = f" (last failed device: {suspend_stats['last_failed_dev']})" if suspend_stats["last_failed_dev"] else ""
        warnings.append(f"Recorded {suspend_stats['fail']} suspend/resume failure(s){dev_note}.")

    if status == "ready":
        summary = f"Sleep is ready (recommended mode: {recommended_mode}, active: {active_mem_sleep or 'default'})."
    elif status == "degraded":
        summary = f"Sleep may be unreliable on this device: {' '.join(warnings)}"
    else:
        summary = "This device does not currently support sleep mode."

    return {
        "schema": SCHEMA_VERSION,
        "telemetry_enabled": False,
        "status": status,
        "pm_profile": pm_profile,
        "has_battery": has_battery,
        "power_states": power_states,
        "mem_sleep_modes": mem_modes,
        "active_mem_sleep": active_mem_sleep,
        "recommended_mode": recommended_mode,
        "s0ix_residency_us": s0ix_residency_us,
        "suspend_stats": suspend_stats,
        "warnings": warnings,
        "summary": summary,
    }


def evaluate_cycle(
    mode: str,
    before_pct: float,
    after_pct: float,
    duration_sec: float,
    resume_ms: int,
    s0ix_before_us: int | None = None,
    s0ix_after_us: int | None = None,
    failed_dev: str = "",
) -> dict:
    if not math.isfinite(before_pct) or not math.isfinite(after_pct) or not math.isfinite(duration_sec):
        raise ValueError("before_pct, after_pct, and duration_sec must be finite numbers")
    if before_pct < 0.0 or before_pct > 100.0 or after_pct < 0.0 or after_pct > 100.0:
        raise ValueError("before_pct and after_pct must be within 0..100")
    if duration_sec <= 0:
        raise ValueError("duration_sec must be > 0")
    if isinstance(resume_ms, bool) or resume_ms < 0:
        raise ValueError("resume_ms must be >= 0")
    if (s0ix_before_us is not None and s0ix_before_us < 0) or (s0ix_after_us is not None and s0ix_after_us < 0):
        raise ValueError("s0ix residency counters must be >= 0")

    drain_pct = max(0.0, before_pct - after_pct)
    drain_pct_per_hr = round(drain_pct / (duration_sec / 3600.0), 2)
    issues: list[str] = []

    if failed_dev.strip():
        issues.append(f"Device failed during suspend/resume: {failed_dev.strip()}.")
    if resume_ms > MAX_ACCEPTABLE_RESUME_MS:
        issues.append(
            f"Slow resume ({resume_ms} ms exceeds {MAX_ACCEPTABLE_RESUME_MS} ms target)."
        )
    if drain_pct_per_hr > MAX_ACCEPTABLE_DRAIN_PCT_PER_HR:
        issues.append(
            f"High battery drain while asleep ({drain_pct_per_hr:.2f}%/hr exceeds "
            f"{MAX_ACCEPTABLE_DRAIN_PCT_PER_HR:.1f}%/hr target)."
        )

    s0ix_delta_us: int | None = None
    if s0ix_before_us is not None and s0ix_after_us is not None:
        s0ix_delta_us = s0ix_after_us - s0ix_before_us
        if mode == "s2idle" and s0ix_delta_us <= 0:
            issues.append("s2idle did not enter low-power S0ix residency during sleep.")

    verdict = "pass" if not issues else ("fail" if failed_dev.strip() else "warn")
    summary = (
        f"Sleep/resume cycle passed ({mode}, resumed in {resume_ms} ms, drain {drain_pct_per_hr:.2f}%/hr)."
        if not issues
        else f"Sleep/resume needs attention ({mode}): {' '.join(issues)}"
    )
    return {
        "schema": SCHEMA_VERSION,
        "telemetry_enabled": False,
        "mode": mode,
        "verdict": verdict,
        "resume_ms": resume_ms,
        "drain_pct": round(drain_pct, 2),
        "drain_pct_per_hr": drain_pct_per_hr,
        "s0ix_delta_us": s0ix_delta_us,
        "failed_dev": failed_dev.strip(),
        "issues": issues,
        "summary": summary,
    }


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="WCOS P7-31 ACPI/S0ix/S3 sleep & resume readiness CLI.")
    ap.add_argument("--sysfs-root", type=str, default="/sys")
    ap.add_argument("--json", action="store_true")

    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("probe", help="Inspect ACPI/S0ix/S3 sleep readiness")

    p_ev = sub.add_parser("evaluate-cycle", help="Evaluate a recorded sleep/resume cycle")
    p_ev.add_argument("--mode", choices=("s2idle", "deep", "freeze"), default="s2idle")
    p_ev.add_argument("--before-pct", type=float, required=True)
    p_ev.add_argument("--after-pct", type=float, required=True)
    p_ev.add_argument("--duration-sec", type=float, required=True)
    p_ev.add_argument("--resume-ms", type=int, required=True)
    p_ev.add_argument("--s0ix-before-us", type=int, default=None)
    p_ev.add_argument("--s0ix-after-us", type=int, default=None)
    p_ev.add_argument("--failed-dev", default="")

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    for idx, tok in enumerate(raw_argv):
        if tok == "--sysfs-root" and idx + 1 < len(raw_argv) and not raw_argv[idx + 1].strip():
            print("SLEEP-CHECK: ERROR - --sysfs-root must not be empty", file=sys.stderr)
            return 2
        if tok.startswith("--sysfs-root=") and not tok.split("=", 1)[1].strip():
            print("SLEEP-CHECK: ERROR - --sysfs-root must not be empty", file=sys.stderr)
            return 2
    args = ap.parse_args(argv)
    if not isinstance(args.sysfs_root, str) or not args.sysfs_root.strip():
        print("SLEEP-CHECK: ERROR - --sysfs-root must not be empty", file=sys.stderr)
        return 2
    args.sysfs_root = pathlib.Path(args.sysfs_root)
    try:
        if args.cmd == "probe":
            out = probe_sleep_readiness(args.sysfs_root)
        elif args.cmd == "evaluate-cycle":
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in args.failed_dev):
                raise ValueError("--failed-dev must not contain control characters")
            out = evaluate_cycle(
                mode=args.mode,
                before_pct=args.before_pct,
                after_pct=args.after_pct,
                duration_sec=args.duration_sec,
                resume_ms=args.resume_ms,
                s0ix_before_us=args.s0ix_before_us,
                s0ix_after_us=args.s0ix_after_us,
                failed_dev=args.failed_dev,
            )
        else:
            return 2
    except (ValueError, OSError) as exc:
        msg = _redact_user_path(str(exc))
        if args.json:
            print(json.dumps({"schema": SCHEMA_VERSION, "ok": False, "error": msg}, indent=2, allow_nan=False))
        else:
            print(f"SLEEP-CHECK: ERROR - {msg}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(out, indent=2, allow_nan=False))
    else:
        print(f"SLEEP-CHECK ({args.cmd.upper()}): {out['summary']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
