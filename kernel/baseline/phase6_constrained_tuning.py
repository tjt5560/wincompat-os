#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Parse and compare Phase 6 older-hardware / constrained-RAM KVM runs.

Offline-only helper that parses serial logs emitted by the WCOS Phase 6
constrained-RAM benchmark (`SandyBridge`, 2 vCPU, 1024 MiB and 4096 MiB RAM,
before vs after tuning), computes boot / Wine prefix / app launch deltas, and
emits a deterministic `wcos-phase6-constrained-baseline-v1` JSON report.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import secrets
import stat
import tempfile
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "wcos-phase6-constrained-baseline-v1"

TUNED_KERNEL_CMDLINE_FLAGS: tuple[str, ...] = (
    "quiet",
    "loglevel=3",
)

TUNED_SYSCTL_PROFILE: dict[str, int] = {
    "vm.swappiness": 10,
    "vm.vfs_cache_pressure": 50,
    "vm.dirty_ratio": 10,
    "vm.dirty_background_ratio": 5,
}

_DMESG_PREFIX_RE = re.compile(r"\[\s*\d+\.\d+\]\s+[^\n]*")


def _strip_interleaved_dmesg(text: str) -> str:
    """Reassemble BENCH-* lines split by interleaved serial kernel messages."""
    cleaned = text.replace("\r\n", "\n").replace("\r", "\n")
    # Join continuations where a kernel timestamp interrupted a BENCH-META line.
    lines = cleaned.splitlines()
    out: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("BENCH-META:") and "[" in line:
            parts = [_DMESG_PREFIX_RE.sub("", line)]
            j = i + 1
            while j < len(lines) and not lines[j].startswith("BENCH-"):
                seg = _DMESG_PREFIX_RE.sub("", lines[j]).strip()
                if seg:
                    parts.append(seg)
                j += 1
            out.append("".join(parts))
            i = j
            continue
        out.append(line)
        i += 1
    return "\n".join(out)


def parse_bench_log(log_text: str) -> dict[str, Any]:
    """Parse one KVM serial benchmark log into structured metrics."""
    normalized = _strip_interleaved_dmesg(log_text)
    result: dict[str, Any] = {
        "mode": None,
        "boot_uptime_s": None,
        "mem_total_kb": None,
        "mem_avail_pre_kb": None,
        "mem_used_pre_kb": None,
        "mem_avail_post_kb": None,
        "prefix_init_ms": None,
        "apps": {},
        "done_rc": None,
    }

    for raw_line in normalized.splitlines():
        idx = raw_line.find("BENCH-")
        if idx < 0:
            continue
        line = raw_line[idx:]
        if line.startswith("BENCH-META:"):
            m_mode = re.search(r"\bmode=(\S+)", line)
            m_up = re.search(r"\buptime_s=([0-9]+(?:\.[0-9]+)?)", line)
            m_tot = re.search(r"\bmem_total_kb=(\d+)", line)
            m_av = re.search(r"\bmem_avail_kb=(\d+)", line)
            m_us = re.search(r"\bmem_used_kb=(\d+)", line)
            if m_mode:
                result["mode"] = m_mode.group(1)
            if m_up:
                result["boot_uptime_s"] = float(m_up.group(1))
            if m_tot:
                result["mem_total_kb"] = int(m_tot.group(1))
            if m_av:
                result["mem_avail_pre_kb"] = int(m_av.group(1))
            if m_us:
                result["mem_used_pre_kb"] = int(m_us.group(1))
        elif line.startswith("BENCH-PREFIX:"):
            m_mode = re.search(r"\bmode=(\S+)", line)
            m_ms = re.search(r"\belapsed_ms=(\d+)", line)
            if m_mode and result["mode"] is None:
                result["mode"] = m_mode.group(1)
            if m_ms:
                result["prefix_init_ms"] = int(m_ms.group(1))
        elif line.startswith("BENCH-APP:"):
            m_app = re.search(r"\bapp=(\S+)", line)
            m_rc = re.search(r"\brc=(-?\d+)", line)
            m_ms = re.search(r"\belapsed_ms=(\d+)", line)
            if m_app and m_rc and m_ms:
                result["apps"][m_app.group(1)] = {
                    "rc": int(m_rc.group(1)),
                    "elapsed_ms": int(m_ms.group(1)),
                }
        elif line.startswith("BENCH-POST:"):
            m_av = re.search(r"\bmem_avail_post_kb=(\d+)", line)
            if m_av:
                result["mem_avail_post_kb"] = int(m_av.group(1))
        elif line.startswith("BENCH-DONE:"):
            m_rc = re.search(r"\brc=(-?\d+)", line)
            if m_rc:
                result["done_rc"] = int(m_rc.group(1))

    return result


def parse_wall_times(wall_text: str) -> dict[str, dict[str, Any]]:
    """Parse `wall_times.txt` (`<name> <cpu> <smp> <ram_mib> <mode> <rc> <wall_ms>`)."""
    rows: dict[str, dict[str, Any]] = {}
    for raw in wall_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 7:
            raise ValueError(f"Malformed wall_times row: {line!r}")
        name, cpu, smp, ram_mib, mode, rc, wall_ms = parts
        if name in rows:
            raise ValueError(f"Duplicate wall_times entry: {name!r}")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name) or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cpu):
            raise ValueError(f"Control character in wall_times row: {name!r}")
        vcpus_i = int(smp)
        ram_i = int(ram_mib)
        rc_i = int(rc)
        wall_i = int(wall_ms)
        if vcpus_i <= 0 or ram_i <= 0 or wall_i < 0:
            raise ValueError(f"Invalid numeric bounds in wall_times row: {name!r}")
        if mode not in ("before", "after"):
            raise ValueError(f"Unsupported mode in wall_times row: {mode!r}")
        rows[name] = {
            "cpu_model": cpu,
            "vcpus": vcpus_i,
            "ram_mib": ram_i,
            "mode": mode,
            "rc": rc_i,
            "wall_ms": wall_i,
        }
    return rows


def _pct_delta(before: float | int | None, after: float | int | None) -> float | None:
    if before is None or after is None or before <= 0:
        return None
    return round(((after - before) / before) * 100.0, 1)


def _speedup(before: float | int | None, after: float | int | None) -> float | None:
    if before is None or after is None or after <= 0:
        return None
    return round(before / after, 2)


def compare_pair(
    before: dict[str, Any],
    after: dict[str, Any],
    *,
    profile_name: str,
    cpu_model: str,
    vcpus: int,
    ram_mib: int,
    before_wall_ms: int | None = None,
    after_wall_ms: int | None = None,
) -> dict[str, Any]:
    """Compare one before/after benchmark pair for a hardware profile."""
    app_names = sorted(set(before["apps"]) | set(after["apps"]))
    app_deltas: dict[str, Any] = {}
    all_apps_ok = True
    for app in app_names:
        b = before["apps"].get(app)
        a = after["apps"].get(app)
        if not b or not a or b["rc"] != 0 or a["rc"] != 0:
            all_apps_ok = False
        app_deltas[app] = {
            "before_ms": b["elapsed_ms"] if b else None,
            "after_ms": a["elapsed_ms"] if a else None,
            "before_rc": b["rc"] if b else None,
            "after_rc": a["rc"] if a else None,
        }

    before_total_wine_ms = (
        (before["prefix_init_ms"] or 0)
        + sum(v["elapsed_ms"] for v in before["apps"].values())
    )
    after_total_wine_ms = (
        (after["prefix_init_ms"] or 0)
        + sum(v["elapsed_ms"] for v in after["apps"].values())
    )

    return {
        "profile": profile_name,
        "cpu_model": cpu_model,
        "vcpus": vcpus,
        "ram_mib": ram_mib,
        "all_apps_passed": all_apps_ok and before["done_rc"] == 0 and after["done_rc"] == 0,
        "boot_uptime_s": {
            "before": before["boot_uptime_s"],
            "after": after["boot_uptime_s"],
            "delta_pct": _pct_delta(before["boot_uptime_s"], after["boot_uptime_s"]),
            "speedup_x": _speedup(before["boot_uptime_s"], after["boot_uptime_s"]),
        },
        "prefix_init_ms": {
            "before": before["prefix_init_ms"],
            "after": after["prefix_init_ms"],
            "delta_pct": _pct_delta(before["prefix_init_ms"], after["prefix_init_ms"]),
            "speedup_x": _speedup(before["prefix_init_ms"], after["prefix_init_ms"]),
        },
        "wine_session_total_ms": {
            "before": before_total_wine_ms,
            "after": after_total_wine_ms,
            "delta_pct": _pct_delta(before_total_wine_ms, after_total_wine_ms),
            "speedup_x": _speedup(before_total_wine_ms, after_total_wine_ms),
        },
        "wall_ms": {
            "before": before_wall_ms,
            "after": after_wall_ms,
            "delta_pct": _pct_delta(before_wall_ms, after_wall_ms),
            "speedup_x": _speedup(before_wall_ms, after_wall_ms),
        },
        "memory_kb": {
            "before_avail_post_kb": before["mem_avail_post_kb"],
            "after_avail_pre_kb": after["mem_avail_pre_kb"],
            "after_used_pre_kb": after["mem_used_pre_kb"],
            "after_avail_post_kb": after["mem_avail_post_kb"],
        },
        "apps": app_deltas,
    }



USER_PATH_PII_RE = re.compile(
    r"""([/\\](?:home|Users|run[/\\]media|media|mnt)[/\\]|[A-Za-z]:[/\\]+Users[/\\]+)[^/\\\s'"\,;]+|(?:(?<=file://localhost)|(?<![A-Za-z0-9_]))[/\\]root(?:[/\\][^/\\\s'"\,;]*|(?![A-Za-z0-9_-]))""",
    re.IGNORECASE,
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


def _redact_user_path(text: Any) -> str:
    _repl = lambda m: f"{m.group(1)}[REDACTED]" if m.group(1) else "/<user-dir>"
    raw = str(text)
    if "%" in raw or "&" in raw:
        dec = _decode_pct_ascii(raw)
        if dec != raw:
            dec_out = USER_PATH_PII_RE.sub(_repl, dec)
            if dec_out != dec:
                return dec_out
    out = USER_PATH_PII_RE.sub(_repl, raw)
    return out


def _is_readonly_target(directory: Path) -> bool:
    cur = directory
    while not os.path.lexists(str(cur)) and cur != cur.parent:
        cur = cur.parent
    try:
        lst = os.lstat(str(cur))
    except OSError:
        lst = None
    if lst is not None and not stat.S_ISLNK(lst.st_mode):
        if stat.S_ISDIR(lst.st_mode) and (stat.S_IMODE(lst.st_mode) & 0o222) == 0:
            return True
        try:
            st_vfs = os.statvfs(str(cur))
        except OSError:
            st_vfs = None
        if st_vfs is not None:
            flag = getattr(st_vfs, "f_flag", None)
            if isinstance(flag, int) and bool(flag & getattr(os, "ST_RDONLY", 1)):
                return True
    return False


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, errno.ENOSYS):
            raise


FORBIDDEN_PREFIXES = ("/dev", "/proc", "/sys")
MAX_LOG_BYTES = 16 * 1024 * 1024


def _assert_safe_path(path: Path, label: str = "path") -> Path:
    s = str(path)
    if not s.strip() or "\x00" in s or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in s):
        raise ValueError(f"{label}: empty, NUL, or control-character path refused")
    if ".." in path.parts or ".." in str(path).replace("\\", "/").split("/"):
        raise ValueError(f"{label}: path traversal refused: {_redact_user_path(s)}")
    if path.is_symlink():
        raise ValueError(f"{label}: symlink refused: {_redact_user_path(s)}")
    for ancestor in path.parents:
        if ancestor == Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise ValueError(f"{label}: symlinked ancestor refused: {ancestor}")
        if ancestor.exists() and not ancestor.is_dir():
            raise ValueError(f"{label}: non-directory ancestor refused: {ancestor}")
    for candidate in (s, s.replace("\\", "/"), os.path.normpath(s), str(path.resolve(strict=False))):
        norm = "/" + candidate.lstrip("/") if candidate.startswith("/") else candidate
        for forbidden in FORBIDDEN_PREFIXES:
            if norm == forbidden or norm.startswith(forbidden + "/"):
                raise ValueError(f"{label}: system path refused: {_redact_user_path(s)}")
    if os.path.lexists(s):
        st = os.lstat(s)
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise ValueError(f"{label}: special file refused: {_redact_user_path(s)}")
    return path


def _read_safe_text(path: Path, label: str = "input", max_bytes: int = MAX_LOG_BYTES, errors: str = "strict") -> str:
    _assert_safe_path(path, label)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: not a regular file: {path}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise ValueError(f"{label}: unreadable file permissions: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: exceeds {max_bytes} byte cap: {path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(max_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > max_bytes:
        raise ValueError(f"{label}: exceeded {max_bytes} byte cap: {path}")
    return raw.decode("utf-8", errors=errors)


def _atomic_write_text(dest: Path, text: str, mode: int = 0o600) -> None:
    _assert_safe_path(dest, "out")
    if dest.exists() and dest.is_dir():
        raise ValueError(f"out: refusing to overwrite directory: {dest}")
    if _is_readonly_target(dest.parent):
        raise PermissionError(errno.EROFS, "read-only output directory", str(dest.parent))
    dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if _is_readonly_target(dest.parent):
        raise PermissionError(errno.EROFS, "read-only output directory", str(dest.parent))
    tmp_name = str(dest.parent / f".wcos-p6-{os.getpid()}-{secrets.token_hex(6)}.tmp")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(tmp_name, flags, mode)
    try:
        _best_effort_fchmod(fd, mode)
        raw = text.encode("utf-8")
        view = memoryview(raw)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(f"short write to {tmp_name}")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, str(dest))
    except Exception:
        if fd >= 0:
            os.close(fd)
        if os.path.lexists(tmp_name):
            os.unlink(tmp_name)
        raise


def build_report(baseline_dir: Path) -> dict[str, Any]:
    """Build a full Phase 6 constrained-RAM comparison report from a log dir."""
    _assert_safe_path(baseline_dir, "baseline-dir")
    if not baseline_dir.is_dir():
        raise ValueError(f"baseline-dir must be an existing directory: {_redact_user_path(baseline_dir)}")
    wall_path = baseline_dir / "wall_times.txt"
    if not wall_path.is_file():
        raise FileNotFoundError(f"Missing wall_times.txt in {baseline_dir}")
    walls = parse_wall_times(_read_safe_text(wall_path, "wall_times.txt"))

    grouped: dict[tuple[str, int, int], dict[str, tuple[str, dict[str, Any]]]] = {}
    for name, meta in walls.items():
        key = (meta["cpu_model"], meta["vcpus"], meta["ram_mib"])
        grouped.setdefault(key, {})[meta["mode"]] = (name, meta)

    comparisons: list[dict[str, Any]] = []
    for (cpu, vcpus, ram_mib), modes in sorted(grouped.items()):
        if "before" not in modes or "after" not in modes:
            continue
        b_name, b_meta = modes["before"]
        a_name, a_meta = modes["after"]
        for nm in (b_name, a_name):
            if not nm or "/" in nm or "\\" in nm or ".." in nm or "\x00" in nm:
                raise ValueError(f"unsafe log stem in wall_times.txt: {nm!r}")
        b_log = parse_bench_log(_read_safe_text(baseline_dir / f"{b_name}.log", f"{b_name}.log", errors="replace"))
        a_log = parse_bench_log(_read_safe_text(baseline_dir / f"{a_name}.log", f"{a_name}.log", errors="replace"))
        comparisons.append(
            compare_pair(
                b_log,
                a_log,
                profile_name=f"{cpu.lower()}-{vcpus}vcpu-{ram_mib}mib",
                cpu_model=cpu,
                vcpus=vcpus,
                ram_mib=ram_mib,
                before_wall_ms=b_meta["wall_ms"],
                after_wall_ms=a_meta["wall_ms"],
            )
        )

    if not comparisons:
        raise ValueError(f"No complete before/after pairs found in {baseline_dir}")

    return {
        "schema": SCHEMA_VERSION,
        "tuning_profile": {
            "kernel_cmdline": list(TUNED_KERNEL_CMDLINE_FLAGS),
            "sysctl": dict(TUNED_SYSCTL_PROFILE),
            "wine": {
                "prefix_strategy": "pre-warmed template copy (cp -a /usr/share/wcos/wine-prefix-template)",
                "wineserver_persistence": "wineserver -p30",
            },
        },
        "all_profiles_passed": all(c["all_apps_passed"] for c in comparisons),
        "profiles": comparisons,
    }


def _parse_cli_path(raw: str | None, label: str) -> Path | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"{label}: empty, NUL, or control-character path refused")
    return _assert_safe_path(Path(raw), label)


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(
        description="Build Phase 6 older-hardware / constrained-RAM comparison JSON from KVM logs."
    )
    parser.add_argument("--baseline-dir", type=str, required=True, help="Directory with wall_times.txt and *.log")
    parser.add_argument("--out", type=str, help="Optional path to write JSON report")
    args = parser.parse_args(argv)

    try:
        baseline_dir = _parse_cli_path(args.baseline_dir, "baseline-dir")
        assert baseline_dir is not None
        out_path = _parse_cli_path(args.out, "out")
        report = build_report(baseline_dir)
        payload = json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n"
        if out_path is not None:
            _atomic_write_text(out_path, payload, mode=0o600)
    except (ValueError, OSError) as exc:
        sys.stderr.write(f"error: {_redact_user_path(exc)}\n")
        return 2
    else:
        sys.stdout.write(payload)
    return 0 if report["all_profiles_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
