#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Measure WCOS boot time, idle RAM, and disk footprint against the roadmap's
proposed minimum hardware target (docs/roadmap/PHASES.md).

Supports two modes:
  1. Live VM mode (--bundle DIR or --image PATH): boots the image non-root
     using kernel/preview/run-wcos-vm.sh (with a temporary overlay so the base
     image is never modified), records wall-clock boot milestones and host
     QEMU process RSS (/proc/<pid>/status), and parses guest serial telemetry.
  2. Offline log mode (--from-log PATH): parses an already-captured serial log
     and optional image/disk metrics so CI and unit tests can evaluate results
     without starting QEMU.

Emits a structured JSON report (--json-out) and a short summary (--summary-out
and stdout). Requires only the Python standard library; no sudo needed.
"""

from __future__ import annotations

import argparse
import datetime
import errno
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "wcos.hardware_baseline.v1"

# Proposed minimum hardware target from docs/roadmap/PHASES.md (2026-12-15).
# Status in PHASES.md: owner proposal, still to be validated by measurements.
MIN_HARDWARE_TARGET: dict[str, Any] = {
    "source": "docs/roadmap/PHASES.md (Proposed minimum hardware target, 2026-12-15)",
    "cpu": "64-bit x86, about 2012 or newer",
    "ram_min_mib": 4096,
    "ram_recommended_mib": 8192,
    "storage_min_gib": 64,
    "firmware": "UEFI or legacy BIOS boot",
}

# Evaluation budgets against the 4 GiB RAM / 64 GiB storage minimum target.
# - Idle OS RAM must leave comfortable headroom for Windows apps on a 4 GiB PC:
#   default budget <= 1024 MiB (25% of 4 GiB minimum).
# - OS disk footprint (apparent image size) must leave comfortable headroom on
#   a 64 GiB drive: default budget <= 16 GiB (25% of 64 GiB minimum).
# - Boot time to multi-user.target is evaluated only under KVM/bare-metal
#   (default budget <= 30.0 s); under TCG software emulation it is recorded as
#   informational because TCG is 5-10x slower than real hardware.
DEFAULT_BUDGETS: dict[str, float] = {
    "idle_ram_max_mib": 1024.0,
    "disk_apparent_max_gib": 16.0,
    "boot_multi_user_kvm_max_s": 30.0,
}

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\r")
DMESG_TS_RE = re.compile(r"\[\s*(\d+\.\d+)\]\s*(.*)$")
MEM_BASELINE_RE = re.compile(
    r"WCOS-BASELINE:.*mem_total_kb=(\d+).*mem_available_kb=(\d+)"
    r"(?:.*mem_used_kb=(\d+))?(?:.*mem_free_kb=(\d+))?"
)
GUEST_MEM_TOTAL_RE = re.compile(r"WCOS-GUEST:.*,\s*(\d+)\s*MB")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def parse_serial_log(log_text: str) -> dict[str, Any]:
    """Extract boot milestones, kernel version, and guest RAM telemetry."""
    clean = strip_ansi(log_text)
    result: dict[str, Any] = {
        "kernel_version": None,
        "loader": None,
        "boot_entry": None,
        "bless_state": None,
        "multi_user_guest_s": None,
        "boot_complete_guest_s": None,
        "power_down_guest_s": None,
        "guest_mem_total_mib": None,
        "guest_mem_available_mib": None,
        "guest_mem_used_mib": None,
        "guest_mem_free_mib": None,
        "guest_mem_source": None,
        "selftest_ok": False,
    }

    for raw_line in clean.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        ts: float | None = None
        body = line
        m_ts = DMESG_TS_RE.search(line)
        if m_ts:
            ts = float(m_ts.group(1))
            body = m_ts.group(2)

        if "WCOS-SELFTEST: kernel=" in body and result["kernel_version"] is None:
            m = re.search(r"kernel=(\S+)", body)
            if m:
                result["kernel_version"] = m.group(1)

        if "WCOS-SELFTEST: loader=" in body and result["loader"] is None:
            m_ld = re.search(r"loader=(.+?)\s+entry=(\S+)", body)
            if m_ld:
                result["loader"] = m_ld.group(1).strip()
                result["boot_entry"] = m_ld.group(2).strip()

        if "WCOS-SELFTEST: multi-user.target=active" in body and result["multi_user_guest_s"] is None:
            if ts is not None:
                result["multi_user_guest_s"] = round(ts, 3)

        if "WCOS-SELFTEST: boot-assessment" in body:
            if ts is not None and result["boot_complete_guest_s"] is None:
                result["boot_complete_guest_s"] = round(ts, 3)
            m_bl = re.search(r"bless=(\S+)", body)
            if m_bl:
                result["bless_state"] = m_bl.group(1)

        if "reboot: Power down" in body and ts is not None:
            result["power_down_guest_s"] = round(ts, 3)

        if "WCOS-SYSTEMD-OK" in body or (
            "WCOS-SELFTEST: phase1-slot3" in body and "bless=good" in body
        ):
            result["selftest_ok"] = True

        m_base = MEM_BASELINE_RE.search(body)
        if m_base:
            tot_kb = int(m_base.group(1))
            avail_kb = int(m_base.group(2))
            used_kb = int(m_base.group(3)) if m_base.group(3) else max(0, tot_kb - avail_kb)
            result["guest_mem_total_mib"] = round(tot_kb / 1024.0, 1)
            result["guest_mem_available_mib"] = round(avail_kb / 1024.0, 1)
            result["guest_mem_used_mib"] = round(used_kb / 1024.0, 1)
            if m_base.group(4):
                result["guest_mem_free_mib"] = round(int(m_base.group(4)) / 1024.0, 1)
            result["guest_mem_source"] = "guest_proc_meminfo"

        if result["guest_mem_total_mib"] is None:
            m_gt = GUEST_MEM_TOTAL_RE.search(body)
            if m_gt:
                result["guest_mem_total_mib"] = float(m_gt.group(1))

    return result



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
MAX_LOG_BYTES = 32 * 1024 * 1024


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


def _read_safe_text(path: Path, label: str = "log", max_bytes: int = MAX_LOG_BYTES) -> str:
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
    return raw.decode("utf-8", errors="replace")


def _strict_json_loads(raw_text: str, label: str = "json") -> Any:
    def _no_dup(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"{label}: duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"{label}: non-standard JSON constant {tok!r}")

    return json.loads(raw_text, object_pairs_hook=_no_dup, parse_constant=_reject_const)


def _atomic_write_text(dest: Path, text: str, mode: int = 0o600) -> None:
    _assert_safe_path(dest, "output")
    if dest.exists() and dest.is_dir():
        raise ValueError(f"output: refusing to overwrite directory: {dest}")
    if _is_readonly_target(dest.parent):
        raise PermissionError(errno.EROFS, "read-only output directory", str(dest.parent))
    dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if _is_readonly_target(dest.parent):
        raise PermissionError(errno.EROFS, "read-only output directory", str(dest.parent))
    tmp_name = str(dest.parent / f".wcos-mhb-{os.getpid()}-{secrets.token_hex(6)}.tmp")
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


def inspect_disk_footprint(image_path: Path | None) -> dict[str, Any]:
    """Measure apparent, allocated (sparse), and virtual image disk sizes."""
    if image_path is None:
        return {
            "path": None,
            "format": None,
            "file_apparent_bytes": None,
            "file_allocated_bytes": None,
            "virtual_size_bytes": None,
            "footprint_gib": None,
            "allocated_mib": None,
        }

    _assert_safe_path(image_path, "disk-image")
    st = os.lstat(str(image_path))
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"disk-image: not a regular file: {_redact_user_path(image_path)}")
    if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
        raise ValueError(f"disk-image: unreadable file permissions: {_redact_user_path(image_path)}")
    apparent = st.st_size
    allocated = st.st_blocks * 512
    fmt = "qcow2" if image_path.suffix == ".qcow2" else "raw"
    virtual_size = apparent

    # Use qemu-img info --output=json when available to get exact virtual size
    # for qcow2 images (whose file size is compressed, smaller than virtual).
    try:
        proc = subprocess.run(
            ["qemu-img", "info", "--output=json", str(image_path)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            info = _strict_json_loads(proc.stdout, "qemu-img")
            if isinstance(info, dict):
                if isinstance(info.get("format"), str):
                    fmt = info["format"]
                if isinstance(info.get("virtual-size"), int) and not isinstance(info.get("virtual-size"), bool):
                    virtual_size = info["virtual-size"]
                if isinstance(info.get("actual-size"), int) and not isinstance(info.get("actual-size"), bool):
                    allocated = info["actual-size"]
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired, ValueError):
        pass

    footprint_bytes = virtual_size if virtual_size else apparent
    return {
        "path": str(image_path),
        "format": fmt,
        "file_apparent_bytes": apparent,
        "file_allocated_bytes": allocated,
        "virtual_size_bytes": virtual_size,
        "footprint_gib": round(footprint_bytes / (1024**3), 3),
        "allocated_mib": round(allocated / (1024**2), 1),
    }


def read_proc_rss_mib(pid: int) -> tuple[float | None, float | None]:
    """Read VmRSS and VmHWM (in MiB) from /proc/<pid>/status."""
    status_path = Path(f"/proc/{pid}/status")
    try:
        text = status_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None, None
    rss_kb: int | None = None
    hwm_kb: int | None = None
    for line in text.splitlines():
        if line.startswith("VmRSS:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                rss_kb = int(parts[1])
        elif line.startswith("VmHWM:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                hwm_kb = int(parts[1])
    return (
        round(rss_kb / 1024.0, 1) if rss_kb is not None else None,
        round(hwm_kb / 1024.0, 1) if hwm_kb is not None else None,
    )


def find_child_qemu_pid(parent_pid: int) -> int | None:
    """Locate any qemu-system-* descendant under a wrapper launcher PID."""
    proc_dir = Path("/proc")
    try:
        entries = list(proc_dir.iterdir())
    except OSError:
        return None
    children: dict[int, list[int]] = {}
    comms: dict[int, str] = {}
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            stat_text = (entry / "stat").read_text(encoding="utf-8", errors="replace")
            rparen = stat_text.rfind(")")
            if rparen == -1:
                continue
            comm = stat_text[stat_text.find("(") + 1 : rparen]
            rest = stat_text[rparen + 2 :].split()
            ppid = int(rest[1])
            comms[pid] = comm
            children.setdefault(ppid, []).append(pid)
        except (OSError, ValueError, IndexError):
            continue
    stack = [parent_pid]
    seen: set[int] = set()
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        if "qemu-system" in comms.get(cur, ""):
            return cur
        stack.extend(children.get(cur, ()))
    return None


def detect_accel(requested: str) -> str:
    if requested in ("kvm", "tcg"):
        return requested
    try:
        if os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK):
            return "kvm"
    except OSError:
        pass
    return "tcg"


def run_live_vm(
    *,
    launcher: Path,
    bundle_dir: Path | None,
    image_path: Path | None,
    accel: str,
    mem_mb: int,
    smp: int,
    timeout_s: int,
    serial_log_path: Path,
) -> dict[str, Any]:
    """Boot the VM non-root via run-wcos-vm.sh, sampling QEMU RSS while running."""
    cmd = [
        str(launcher),
        "--accel",
        accel,
        "--mem",
        str(mem_mb),
        "--smp",
        str(smp),
        "--timeout",
        str(timeout_s),
        "--serial-log",
        str(serial_log_path),
    ]
    if image_path is not None:
        cmd.extend(["--image", str(image_path), "--no-verify"])
    cwd = str(bundle_dir) if bundle_dir is not None else None

    t0 = time.monotonic()
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    peak_rss_mib: float | None = None
    last_rss_mib: float | None = None
    qemu_pid: int | None = None

    while proc.poll() is None:
        if qemu_pid is None:
            qemu_pid = find_child_qemu_pid(proc.pid)
        if qemu_pid is not None:
            rss, hwm = read_proc_rss_mib(qemu_pid)
            if rss is not None:
                last_rss_mib = rss
                if peak_rss_mib is None or rss > peak_rss_mib:
                    peak_rss_mib = rss
            if hwm is not None and (peak_rss_mib is None or hwm > peak_rss_mib):
                peak_rss_mib = hwm
        time.sleep(0.25)

    wall_total_s = round(time.monotonic() - t0, 3)
    launcher_out = proc.stdout.read() if proc.stdout else ""
    return {
        "exit_code": proc.returncode,
        "wall_total_s": wall_total_s,
        "qemu_last_rss_mib": last_rss_mib,
        "qemu_peak_rss_mib": peak_rss_mib,
        "launcher_output_tail": launcher_out.splitlines()[-10:],
    }


def evaluate_baseline(
    *,
    parsed_log: dict[str, Any],
    disk: dict[str, Any],
    accel: str,
    mem_mb: int,
    smp: int,
    runner: str,
    live_stats: dict[str, Any] | None = None,
    budgets: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Build the structured JSON report and evaluate against minimum targets."""
    b = dict(DEFAULT_BUDGETS)
    if budgets:
        b.update(budgets)

    # Pick best idle RAM figure: guest /proc/meminfo if present, else host QEMU RSS.
    idle_ram_mib: float | None = parsed_log.get("guest_mem_used_mib")
    idle_ram_source = parsed_log.get("guest_mem_source")
    if idle_ram_mib is None and live_stats is not None:
        if live_stats.get("qemu_last_rss_mib") is not None:
            idle_ram_mib = live_stats["qemu_last_rss_mib"]
            idle_ram_source = "host_qemu_rss"
        elif live_stats.get("qemu_peak_rss_mib") is not None:
            idle_ram_mib = live_stats["qemu_peak_rss_mib"]
            idle_ram_source = "host_qemu_peak_rss"

    boot_multi_user_s = parsed_log.get("multi_user_guest_s")
    footprint_gib = disk.get("footprint_gib")

    checks: dict[str, dict[str, Any]] = {}

    # 1. Boot time check
    if boot_multi_user_s is None:
        checks["boot_time"] = {
            "status": "fail",
            "measured_s": None,
            "budget_s": b["boot_multi_user_kvm_max_s"],
            "note": "multi-user.target timestamp not found in serial log",
        }
    elif accel == "tcg":
        checks["boot_time"] = {
            "status": "info",
            "measured_s": boot_multi_user_s,
            "budget_s": b["boot_multi_user_kvm_max_s"],
            "note": (
                "measured under TCG software emulation (not bare-metal/KVM); "
                "run under KVM to gate against the 30 s target"
            ),
        }
    else:
        ok = boot_multi_user_s <= b["boot_multi_user_kvm_max_s"]
        checks["boot_time"] = {
            "status": "pass" if ok else "fail",
            "measured_s": boot_multi_user_s,
            "budget_s": b["boot_multi_user_kvm_max_s"],
            "note": (
                f"reached multi-user.target in {boot_multi_user_s:.2f}s "
                f"(budget <= {b['boot_multi_user_kvm_max_s']:.1f}s)"
            ),
        }

    # 2. Idle RAM check against 4 GiB minimum target
    ram_min = float(MIN_HARDWARE_TARGET["ram_min_mib"])
    if idle_ram_mib is None:
        checks["idle_ram"] = {
            "status": "info",
            "measured_mib": None,
            "source": None,
            "budget_mib": b["idle_ram_max_mib"],
            "pct_of_min_target": None,
            "headroom_mib": None,
            "note": "no guest /proc/meminfo or host QEMU RSS measurement provided",
        }
    else:
        pct = round((idle_ram_mib / ram_min) * 100.0, 1)
        headroom = round(ram_min - idle_ram_mib, 1)
        ok = idle_ram_mib <= b["idle_ram_max_mib"]
        checks["idle_ram"] = {
            "status": "pass" if ok else "fail",
            "measured_mib": idle_ram_mib,
            "source": idle_ram_source,
            "budget_mib": b["idle_ram_max_mib"],
            "pct_of_min_target": pct,
            "headroom_mib": headroom,
            "note": (
                f"{idle_ram_mib:.1f} MiB ({pct:.1f}% of 4096 MiB minimum target, "
                f"{headroom:.1f} MiB headroom; source={idle_ram_source})"
            ),
        }

    # 3. Disk footprint check against 64 GiB minimum storage target
    storage_min = float(MIN_HARDWARE_TARGET["storage_min_gib"])
    if footprint_gib is None:
        checks["disk_footprint"] = {
            "status": "info",
            "measured_gib": None,
            "budget_gib": b["disk_apparent_max_gib"],
            "pct_of_min_target": None,
            "headroom_gib": None,
            "note": "no image file provided for disk footprint measurement",
        }
    else:
        pct = round((footprint_gib / storage_min) * 100.0, 2)
        headroom = round(storage_min - footprint_gib, 3)
        ok = footprint_gib <= b["disk_apparent_max_gib"]
        checks["disk_footprint"] = {
            "status": "pass" if ok else "fail",
            "measured_gib": footprint_gib,
            "allocated_mib": disk.get("allocated_mib"),
            "budget_gib": b["disk_apparent_max_gib"],
            "pct_of_min_target": pct,
            "headroom_gib": headroom,
            "note": (
                f"{footprint_gib:.3f} GiB virtual ({disk.get('allocated_mib')} MiB allocated, "
                f"{pct:.2f}% of 64 GiB minimum storage target)"
            ),
        }

    statuses = [c["status"] for c in checks.values()]
    if "fail" in statuses:
        overall = "fail"
    elif any(s == "pass" for s in statuses):
        overall = "pass"
    else:
        overall = "info"

    return {
        "schema_version": SCHEMA_VERSION,
        "measured_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "target": MIN_HARDWARE_TARGET,
        "budgets": b,
        "environment": {
            "runner": runner,
            "accel": accel,
            "vm_mem_mib": mem_mb,
            "vm_smp": smp,
            "non_root": os.geteuid() != 0,
        },
        "metrics": {
            "boot_time": {
                "multi_user_guest_s": boot_multi_user_s,
                "boot_complete_guest_s": parsed_log.get("boot_complete_guest_s"),
                "power_down_guest_s": parsed_log.get("power_down_guest_s"),
                "wall_total_s": live_stats.get("wall_total_s") if live_stats else None,
            },
            "idle_ram": {
                "measured_mib": idle_ram_mib,
                "source": idle_ram_source,
                "guest_mem_total_mib": parsed_log.get("guest_mem_total_mib"),
                "guest_mem_available_mib": parsed_log.get("guest_mem_available_mib"),
                "guest_mem_free_mib": parsed_log.get("guest_mem_free_mib"),
                "qemu_last_rss_mib": live_stats.get("qemu_last_rss_mib") if live_stats else None,
                "qemu_peak_rss_mib": live_stats.get("qemu_peak_rss_mib") if live_stats else None,
            },
            "disk_footprint": disk,
            "guest": {
                "kernel_version": parsed_log.get("kernel_version"),
                "loader": parsed_log.get("loader"),
                "boot_entry": parsed_log.get("boot_entry"),
                "bless_state": parsed_log.get("bless_state"),
                "selftest_ok": parsed_log.get("selftest_ok"),
            },
        },
        "checks": checks,
        "overall_status": overall,
    }


def render_summary(report: dict[str, Any]) -> str:
    """Render a short human-readable summary of the baseline report."""
    env = report["environment"]
    guest = report["metrics"]["guest"]
    checks = report["checks"]
    lines = [
        f"WCOS Hardware Baseline Summary ({report['overall_status'].upper()})",
        f"  Target:  {report['target']['ram_min_mib']} MiB RAM min / "
        f"{report['target']['storage_min_gib']} GiB storage min ({report['target']['cpu']})",
        f"  Runner:  {env['runner']} (accel={env['accel']}, vm_mem={env['vm_mem_mib']} MiB, "
        f"smp={env['vm_smp']}, non_root={env['non_root']})",
        f"  Guest:   kernel={guest.get('kernel_version') or 'unknown'}, "
        f"bless={guest.get('bless_state') or 'unknown'}, "
        f"selftest_ok={guest.get('selftest_ok')}",
        f"  Boot:    [{checks['boot_time']['status'].upper()}] {checks['boot_time']['note']}",
        f"  RAM:     [{checks['idle_ram']['status'].upper()}] {checks['idle_ram']['note']}",
        f"  Disk:    [{checks['disk_footprint']['status'].upper()}] {checks['disk_footprint']['note']}",
    ]
    return "\n".join(lines) + "\n"


def _parse_cli_path(raw: str | None, label: str) -> Path | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"{label}: empty, NUL, or control-character path refused")
    return _assert_safe_path(Path(raw), label)


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    repo_root = Path(__file__).resolve().parents[2]
    default_launcher = str(repo_root / "kernel" / "preview" / "run-wcos-vm.sh")

    p = argparse.ArgumentParser(
        description="Measure WCOS boot time, idle RAM, and disk footprint vs roadmap minimum hardware target."
    )
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--bundle", type=str, help="Packaged preview bundle directory (from package-vm-preview.sh)")
    src.add_argument("--image", type=str, help="UEFI disk image (.qcow2 or .img) to boot and measure")
    src.add_argument("--from-log", type=str, help="Offline mode: parse an existing serial boot log")

    p.add_argument("--disk-image", type=str, help="Image file to measure disk footprint in --from-log mode")
    p.add_argument("--launcher", type=str, default=default_launcher, help="Path to run-wcos-vm.sh")
    p.add_argument("--accel", choices=("auto", "kvm", "tcg"), default="auto")
    p.add_argument("--mem", type=int, default=2048, help="Guest RAM in MiB (default: 2048)")
    p.add_argument("--smp", type=int, default=4, help="Guest vCPUs (default: 4)")
    p.add_argument("--timeout", type=int, default=300, help="QEMU timeout in seconds (default: 300)")
    p.add_argument("--runner", default="box", help="Runner label for the report (e.g. box, minipc-kvm)")
    p.add_argument("--json-out", type=str, help="Write structured JSON report to this path")
    p.add_argument("--summary-out", type=str, help="Write text summary to this path")
    p.add_argument("--serial-log-out", type=str, help="Save captured serial log (live mode)")
    args = p.parse_args(argv)

    try:
        args.from_log = _parse_cli_path(args.from_log, "from-log")
        args.disk_image = _parse_cli_path(args.disk_image, "disk-image")
        args.bundle = _parse_cli_path(args.bundle, "bundle")
        args.image = _parse_cli_path(args.image, "image")
        args.launcher = _parse_cli_path(args.launcher, "launcher")
        args.json_out = _parse_cli_path(args.json_out, "json-out")
        args.summary_out = _parse_cli_path(args.summary_out, "summary-out")
        args.serial_log_out = _parse_cli_path(args.serial_log_out, "serial-log-out")
    except ValueError as exc:
        sys.stderr.write(f"error: {_redact_user_path(exc)}\n")
        return 2

    if args.mem <= 0 or args.mem > 1048576:
        sys.stderr.write("error: --mem must be between 1 and 1048576 MiB\n")
        return 2
    if args.smp <= 0 or args.smp > 1024:
        sys.stderr.write("error: --smp must be between 1 and 1024\n")
        return 2
    if args.timeout <= 0 or args.timeout > 86400:
        sys.stderr.write("error: --timeout must be between 1 and 86400 seconds\n")
        return 2
    if not isinstance(args.runner, str) or not args.runner.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in args.runner):
        sys.stderr.write("error: --runner must not be empty or contain control characters\n")
        return 2

    accel = detect_accel(args.accel)
    live_stats: dict[str, Any] | None = None
    disk_path: Path | None = None

    if args.from_log is not None:
        if not args.from_log.is_file():
            sys.stderr.write(f"error: serial log not found: {_redact_user_path(args.from_log)}\n")
            return 2
        try:
            log_text = _read_safe_text(args.from_log, "from-log")
        except (ValueError, OSError) as exc:
            sys.stderr.write(f"error: {_redact_user_path(exc)}\n")
            return 2
        disk_path = args.disk_image
    else:
        bundle_dir: Path | None = None
        image_path: Path | None = None
        if args.bundle is not None:
            if not args.bundle.is_dir():
                sys.stderr.write(f"error: --bundle must be an existing directory: {_redact_user_path(args.bundle)}\n")
                return 2
            bundle_dir = args.bundle.resolve()
            candidates = sorted(bundle_dir.glob("wcos-*.qcow2")) + sorted(bundle_dir.glob("wcos-*.img"))
            if not candidates:
                sys.stderr.write(f"error: no wcos-*.qcow2 or wcos-*.img found in {_redact_user_path(bundle_dir)}\n")
                return 2
            disk_path = candidates[0]
            launcher = bundle_dir / "run-wcos-vm.sh"
            if not launcher.is_file():
                launcher = args.launcher
        else:
            image_path = args.image.resolve()
            if not image_path.is_file():
                sys.stderr.write(f"error: image not found: {_redact_user_path(image_path)}\n")
                return 2
            disk_path = image_path
            launcher = args.launcher

        if not launcher.is_file():
            sys.stderr.write(f"error: launcher not found: {_redact_user_path(launcher)}\n")
            return 2

        with tempfile.TemporaryDirectory(prefix="wcos-baseline-") as td:
            serial_path = args.serial_log_out or (Path(td) / "serial.log")
            if _is_readonly_target(serial_path.parent):
                sys.stderr.write(
                    f"error: refusing write to read-only directory: {_redact_user_path(serial_path.parent)}\n"
                )
                return 2
            serial_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            live_stats = run_live_vm(
                launcher=launcher,
                bundle_dir=bundle_dir,
                image_path=image_path,
                accel=accel,
                mem_mb=args.mem,
                smp=args.smp,
                timeout_s=args.timeout,
                serial_log_path=serial_path,
            )
            log_text = (
                _read_safe_text(serial_path, "serial-log")
                if serial_path.is_file()
                else ""
            )

    parsed_log = parse_serial_log(log_text)
    try:
        disk_info = inspect_disk_footprint(disk_path)
    except (ValueError, OSError) as exc:
        sys.stderr.write(f"error: {_redact_user_path(exc)}\n")
        return 2
    report = evaluate_baseline(
        parsed_log=parsed_log,
        disk=disk_info,
        accel=accel,
        mem_mb=args.mem,
        smp=args.smp,
        runner=args.runner,
        live_stats=live_stats,
    )
    summary = render_summary(report)

    try:
        if args.json_out is not None:
            _atomic_write_text(args.json_out, json.dumps(report, indent=2, allow_nan=False) + "\n", mode=0o600)
        if args.summary_out is not None:
            _atomic_write_text(args.summary_out, summary, mode=0o600)
    except (ValueError, OSError) as exc:
        sys.stderr.write(f"error: {_redact_user_path(exc)}\n")
        return 2

    sys.stdout.write(summary)
    return 1 if report["overall_status"] == "fail" else 0


if __name__ == "__main__":
    raise SystemExit(main())
