#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Phase 3 graphics-boot & smooth-scrolling kernel readiness probe.

Inspects DRM/KMS capabilities, vsync/vblank behaviour, CLOCK_MONOTONIC
resolution, clocksource, CONFIG_HIGH_RES_TIMERS, and 60 Hz frame pacing on a
Linux DRM device (default /dev/dri/card0).

Designed to run both:
  - inside a WCOS guest via virtio-gpu-test.sh (injected through wcos-extra-units),
  - offline/on-host in unit tests with injected ioctl, clock, and sysfs fixtures.

Emits structured ``WCOS-GRAPHICS:`` lines (or ``--json``) and exits 0 on PASS,
1 on FAIL.
"""

from __future__ import annotations

import argparse
import errno
import fcntl
import gzip
import json
import math
import os
import re
import stat
import statistics
import struct
import sys
import time
import zlib
from pathlib import Path
from typing import Any, Callable

# Linux x86_64 UAPI constants (include/uapi/drm/drm.h).
DRM_IOCTL_GET_CAP = 0xC010640C
DRM_IOCTL_WAIT_VBLANK = 0xC018643A

DRM_CAP_DUMB_BUFFER = 0x1
DRM_CAP_PRIME = 0x5
DRM_CAP_TIMESTAMP_MONOTONIC = 0x6
DRM_CAP_CRTC_IN_VBLANK_EVENT = 0x12

DRM_VBLANK_RELATIVE = 0x1

# Virtual / paravirtual KMS drivers that do not provide hardware vblank IRQs
# and therefore rely on software presentation timers in the compositor.
VIRTUAL_DRIVERS = frozenset({
    "virtio-pci",
    "virtio_gpu",
    "virtio-gpu",
    "bochs-drm",
    "bochs",
    "simpledrm",
    "simple-framebuffer",
    "vkms",
    "qxl",
    "cirrus",
    "vmwgfx",
    "vboxvideo",
    "hyperv_drm",
})

# Phase 3 Exit 4 smooth-scrolling thresholds (aligned with testing/smoke/shell_scroll.py).
STRICT_MIN_FPS = 57.0
STRICT_MAX_P95_MS = 20.0
STRICT_MAX_GAP_MS = 100.0
MAX_CLOCK_RES_NS = 1_000_000  # 1 ms ceiling; hrtimers normally report 1 ns.
MAX_FRAMES = 10_000
MAX_TARGET_FPS = 10_000.0
MAX_CLOCKSOURCE_BYTES = 4096
MAX_CONFIG_GZ_LINES = 50_000


USER_PATH_PII_RE = re.compile(
    r"""(?i)([/\\](?:home|Users|run[/\\]media|media|mnt)[/\\]|[A-Za-z]:[/\\]+Users[/\\]+)[^/\s'"\\,;]+|(?:(?<=file://localhost)|(?<![A-Za-z0-9_]))[/\\]root(?:[/\\][^/\s'"\\,;:]+)?(?![A-Za-z0-9_-])"""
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
    _repl = lambda m: f"{m.group(1)}[REDACTED]" if m.group(1) else "/<user-dir>"
    if "%" in text or "&" in text:
        dec = _decode_pct_ascii(text)
        if dec != text:
            dec_out = USER_PATH_PII_RE.sub(_repl, dec)
            if dec_out != dec:
                return dec_out
    out = USER_PATH_PII_RE.sub(_repl, text)
    return out


def _validate_no_traversal_or_symlink(path_str: str, label: str) -> Path:
    if (
        not isinstance(path_str, str)
        or not path_str.strip()
        or "\x00" in path_str
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path_str)
    ):
        raise ValueError(f"{label} is empty or contains NUL/control characters")
    p = Path(path_str)
    if ".." in p.parts or ".." in str(p).replace("\\", "/").split("/"):
        raise ValueError(f"path traversal refused for {label}: {_redact_user_path(path_str)}")
    if p.is_symlink():
        raise ValueError(f"symlink refused for {label}: {_redact_user_path(path_str)}")
    for ancestor in p.parents:
        if ancestor == Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise ValueError(f"symlinked ancestor refused for {label}: {_redact_user_path(str(ancestor))}")
        if ancestor.exists() and not ancestor.is_dir():
            raise ValueError(f"non-directory ancestor refused for {label}: {_redact_user_path(str(ancestor))}")
    if os.path.lexists(path_str):
        st = os.lstat(path_str)
        if (
            stat.S_ISFIFO(st.st_mode)
            or stat.S_ISSOCK(st.st_mode)
            or stat.S_ISBLK(st.st_mode)
            or stat.S_ISCHR(st.st_mode)
        ):
            raise ValueError(f"special file refused for {label}: {_redact_user_path(path_str)}")
    return p


IoctlFn = Callable[[int, int, bytearray, bool], int]


def _default_ioctl(fd: int, req: int, buf: bytearray, mutate: bool = True) -> int:
    return fcntl.ioctl(fd, req, buf, mutate)


def probe_drm_caps(
    card_path: str = "/dev/dri/card0",
    ioctl_fn: IoctlFn = _default_ioctl,
    open_fn: Callable[[str, int], int] = os.open,
    close_fn: Callable[[int], None] = os.close,
) -> dict[str, Any]:
    """Query DRM_IOCTL_GET_CAP for monotonic timestamps, dumb buffers, PRIME, and vblank CRTC."""
    result: dict[str, Any] = {
        "card": card_path,
        "timestamp_monotonic": None,
        "dumb_buffer": None,
        "prime": None,
        "crtc_in_vblank": None,
        "ok": False,
        "error": None,
    }
    _validate_no_traversal_or_symlink(card_path, "card_path")
    fd: int | None = None
    try:
        fd = open_fn(card_path, os.O_RDWR | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0))
        caps = {
            "timestamp_monotonic": DRM_CAP_TIMESTAMP_MONOTONIC,
            "dumb_buffer": DRM_CAP_DUMB_BUFFER,
            "prime": DRM_CAP_PRIME,
            "crtc_in_vblank": DRM_CAP_CRTC_IN_VBLANK_EVENT,
        }
        for name, cap_id in caps.items():
            buf = bytearray(struct.pack("=QQ", cap_id, 0))
            try:
                ioctl_fn(fd, DRM_IOCTL_GET_CAP, buf, True)
                _, val = struct.unpack("=QQ", buf)
                result[name] = int(val)
            except OSError as exc:
                if exc.errno in (errno.EINVAL, errno.EOPNOTSUPP):
                    result[name] = 0
                else:
                    raise
        # Monotonic DRM timestamps are required so wp_presentation uses CLOCK_MONOTONIC;
        # dumb buffers are required for software-rendered KMS (WLR_RENDERER=pixman).
        result["ok"] = (
            result["timestamp_monotonic"] == 1
            and result["dumb_buffer"] == 1
        )
        if not result["ok"]:
            reasons = []
            if result["timestamp_monotonic"] != 1:
                reasons.append("timestamp_monotonic!=1")
            if result["dumb_buffer"] != 1:
                reasons.append("dumb_buffer!=1")
            result["error"] = ",".join(reasons)
    except OSError as exc:
        result["error"] = f"errno={exc.errno}({exc.strerror or str(exc)})"
    finally:
        if fd is not None:
            close_fn(fd)
    return result


def probe_vsync(
    card_path: str = "/dev/dri/card0",
    driver: str = "unknown",
    samples: int = 4,
    require_hw_vblank: bool = False,
    ioctl_fn: IoctlFn = _default_ioctl,
    open_fn: Callable[[str, int], int] = os.open,
    close_fn: Callable[[int], None] = os.close,
) -> dict[str, Any]:
    """Probe DRM_IOCTL_WAIT_VBLANK and classify vsync as hw_vblank or software_paced."""
    result: dict[str, Any] = {
        "driver": driver,
        "mode": "unknown",
        "hw_vblank": False,
        "samples": 0,
        "median_ms": None,
        "hz": None,
        "ok": False,
        "error": None,
    }
    if isinstance(samples, bool) or not isinstance(samples, int) or samples < 0 or samples > MAX_FRAMES:
        raise ValueError(f"samples out of bounds (0..{MAX_FRAMES}): {samples!r}")
    if samples < 2:
        samples = 2

    _validate_no_traversal_or_symlink(card_path, "card_path")
    fd: int | None = None
    try:
        fd = open_fn(card_path, os.O_RDWR | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0))
        timestamps_ns: list[int] = []
        for _ in range(samples):
            buf = bytearray(struct.pack("=IIqq", DRM_VBLANK_RELATIVE, 1, 0, 0))
            try:
                ioctl_fn(fd, DRM_IOCTL_WAIT_VBLANK, buf, True)
            except OSError as exc:
                if exc.errno in (errno.EOPNOTSUPP, errno.EINVAL, errno.ENOTTY):
                    is_virtual = driver in VIRTUAL_DRIVERS or driver.startswith("virtio")
                    result["mode"] = "software_paced"
                    result["hw_vblank"] = False
                    if require_hw_vblank:
                        result["ok"] = False
                        result["error"] = "hw_vblank_required"
                    elif is_virtual:
                        result["ok"] = True
                    else:
                        # Real hardware driver without an active CRTC mode set yet
                        # (e.g., headless probe before compositor starts).
                        result["ok"] = True
                    return result
                result["mode"] = "error"
                result["error"] = f"errno={exc.errno}({exc.strerror or str(exc)})"
                return result

            _, _seq, sec, usec = struct.unpack("=IIqq", buf)
            if sec < 0 or usec < 0 or usec >= 1_000_000:
                result["mode"] = "hw_vblank"
                result["hw_vblank"] = True
                result["error"] = "invalid_vblank_timestamp"
                return result
            timestamps_ns.append(sec * 1_000_000_000 + usec * 1_000)

        gaps_ms = [
            (b - a) / 1e6 for a, b in zip(timestamps_ns, timestamps_ns[1:])
        ]
        if not gaps_ms or any(g <= 0.0 or g >= 1000.0 for g in gaps_ms):
            result["mode"] = "hw_vblank"
            result["hw_vblank"] = True
            result["samples"] = len(timestamps_ns)
            result["error"] = "non_monotonic_or_out_of_range_vblank"
            return result

        med = statistics.median(gaps_ms)
        result["mode"] = "hw_vblank"
        result["hw_vblank"] = True
        result["samples"] = len(timestamps_ns)
        result["median_ms"] = round(med, 2)
        result["hz"] = round(1000.0 / med, 1)
        result["ok"] = True
    except OSError as exc:
        result["mode"] = "error"
        result["error"] = f"errno={exc.errno}({exc.strerror or str(exc)})"
    finally:
        if fd is not None:
            close_fn(fd)
    return result


def probe_timer_readiness(
    clocksource_path: str = "/sys/devices/system/clocksource/clocksource0/current_clocksource",
    config_gz_path: str = "/proc/config.gz",
    clock_getres_fn: Callable[[int], float] = time.clock_getres,
) -> dict[str, Any]:
    """Verify CLOCK_MONOTONIC resolution, active clocksource, and CONFIG_HIGH_RES_TIMERS=y."""
    result: dict[str, Any] = {
        "clock_res_ns": None,
        "clocksource": "unknown",
        "hrtimer": "unknown",
        "ok": False,
        "error": None,
    }
    reasons: list[str] = []

    cs_file = _validate_no_traversal_or_symlink(clocksource_path, "clocksource_path")
    cfg_file = _validate_no_traversal_or_symlink(config_gz_path, "config_gz_path")

    try:
        res_s = clock_getres_fn(time.CLOCK_MONOTONIC)
        if not isinstance(res_s, (int, float)) or not math.isfinite(res_s):
            raise ValueError(f"non-finite clock_getres value: {res_s!r}")
        res_ns = int(round(res_s * 1e9))
        result["clock_res_ns"] = res_ns
        if res_ns <= 0 or res_ns > MAX_CLOCK_RES_NS:
            reasons.append(f"clock_res_ns={res_ns}")
    except OSError as exc:
        reasons.append(f"clock_getres_err={exc.errno}")

    ro_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        cs_fd = os.open(str(cs_file), ro_flags)
        try:
            st = os.fstat(cs_fd)
            if not stat.S_ISREG(st.st_mode) or (stat.S_IMODE(st.st_mode) & 0o444) == 0:
                raise OSError(errno.EINVAL, "clocksource is not a readable regular file")
            with os.fdopen(cs_fd, "rb") as fh:
                cs_fd = -1
                cs = fh.read(MAX_CLOCKSOURCE_BYTES).decode("utf-8", errors="replace").strip()
        finally:
            if cs_fd >= 0:
                os.close(cs_fd)
        result["clocksource"] = cs or "empty"
        if not cs or cs == "jiffies":
            reasons.append(f"clocksource={result['clocksource']}")
    except OSError:
        result["clocksource"] = "missing"
        reasons.append("clocksource=missing")

    if cfg_file.is_file():
        try:
            cfg_fd = os.open(str(cfg_file), ro_flags)
            try:
                st = os.fstat(cfg_fd)
                if not stat.S_ISREG(st.st_mode) or (stat.S_IMODE(st.st_mode) & 0o444) == 0:
                    raise OSError(errno.EINVAL, "config.gz is not a readable regular file")
                with os.fdopen(cfg_fd, "rb") as raw_fh:
                    cfg_fd = -1
                    with gzip.open(raw_fh, "rt", encoding="utf-8", errors="replace") as fh:
                        found = False
                        for idx, line in enumerate(fh):
                            if idx >= MAX_CONFIG_GZ_LINES:
                                break
                            if line.strip() == "CONFIG_HIGH_RES_TIMERS=y":
                                found = True
                                break
            finally:
                if cfg_fd >= 0:
                    os.close(cfg_fd)
            result["hrtimer"] = "y" if found else "n"
            if not found:
                reasons.append("hrtimer=n")
        except (OSError, EOFError, zlib.error):
            result["hrtimer"] = "unreadable"
            reasons.append("hrtimer=unreadable")
    else:
        result["hrtimer"] = "missing"
        reasons.append("config_gz=missing")

    result["ok"] = len(reasons) == 0
    if reasons:
        result["error"] = ",".join(reasons)
    return result


def probe_frame_pacing(
    frames: int = 8,
    target_fps: float = 60.0,
    strict_60fps: bool = False,
    clock_ns_fn: Callable[[], int] = time.monotonic_ns,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Run a short monotonic deadline pacing loop and record frame-interval statistics."""
    if isinstance(frames, bool) or not isinstance(frames, int) or frames < 0 or frames > MAX_FRAMES:
        raise ValueError(f"frames out of bounds (0..{MAX_FRAMES}): {frames!r}")
    if frames < 3:
        frames = 3
    if isinstance(target_fps, bool) or not isinstance(target_fps, (int, float)) or not math.isfinite(target_fps) or target_fps <= 0.0 or target_fps > MAX_TARGET_FPS:
        raise ValueError(f"target_fps must be finite and in (0, {MAX_TARGET_FPS}]: {target_fps!r}")

    period_ns = int(round(1e9 / target_fps))
    timestamps: list[int] = []
    start_ns = clock_ns_fn()
    timestamps.append(start_ns)
    next_deadline = start_ns

    for _ in range(frames):
        next_deadline += period_ns
        now = clock_ns_fn()
        rem_ns = next_deadline - now
        if rem_ns > 0:
            sleep_fn(rem_ns / 1e9)
        timestamps.append(clock_ns_fn())

    gaps_ms = [(b - a) / 1e6 for a, b in zip(timestamps, timestamps[1:])]
    sorted_gaps = sorted(gaps_ms)
    total_s = (timestamps[-1] - timestamps[0]) / 1e9
    eff_fps = (len(gaps_ms) / total_s) if total_s > 0.0 else 0.0
    p95_idx = min(len(sorted_gaps) - 1, int(len(sorted_gaps) * 0.95))

    result: dict[str, Any] = {
        "frames": len(gaps_ms),
        "target_fps": round(target_fps, 1),
        "fps": round(eff_fps, 1),
        "median_ms": round(statistics.median(sorted_gaps), 2),
        "p95_ms": round(sorted_gaps[p95_idx], 2),
        "max_ms": round(sorted_gaps[-1], 2),
        "over_33ms": sum(1 for g in sorted_gaps if g > 33.3),
        "strict": strict_60fps,
        "ok": False,
        "error": None,
    }

    reasons: list[str] = []
    if any(g <= 0.0 for g in sorted_gaps):
        reasons.append("non_monotonic_frame_gap")
    if sorted_gaps[-1] >= 5000.0:
        reasons.append(f"stalled_gap_ms={result['max_ms']}")
    if strict_60fps:
        if result["fps"] < STRICT_MIN_FPS:
            reasons.append(f"fps={result['fps']}<{STRICT_MIN_FPS}")
        if result["p95_ms"] > STRICT_MAX_P95_MS:
            reasons.append(f"p95_ms={result['p95_ms']}>{STRICT_MAX_P95_MS}")
        if result["max_ms"] > STRICT_MAX_GAP_MS:
            reasons.append(f"max_ms={result['max_ms']}>{STRICT_MAX_GAP_MS}")

    result["ok"] = len(reasons) == 0
    if reasons:
        result["error"] = ",".join(reasons)
    return result


def run_probe(
    *,
    card_path: str = "/dev/dri/card0",
    driver: str = "unknown",
    frames: int = 8,
    target_fps: float = 60.0,
    strict_60fps: bool = False,
    require_hw_vblank: bool = False,
    clocksource_path: str = "/sys/devices/system/clocksource/clocksource0/current_clocksource",
    config_gz_path: str = "/proc/config.gz",
    ioctl_fn: IoctlFn = _default_ioctl,
    open_fn: Callable[[str, int], int] = os.open,
    close_fn: Callable[[int], None] = os.close,
    clock_getres_fn: Callable[[int], float] = time.clock_getres,
    clock_ns_fn: Callable[[], int] = time.monotonic_ns,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Run all Phase 3 graphics timing / vsync readiness checks and return structured report."""
    caps = probe_drm_caps(
        card_path=card_path,
        ioctl_fn=ioctl_fn,
        open_fn=open_fn,
        close_fn=close_fn,
    )
    vsync = probe_vsync(
        card_path=card_path,
        driver=driver,
        require_hw_vblank=require_hw_vblank,
        ioctl_fn=ioctl_fn,
        open_fn=open_fn,
        close_fn=close_fn,
    )
    timer = probe_timer_readiness(
        clocksource_path=clocksource_path,
        config_gz_path=config_gz_path,
        clock_getres_fn=clock_getres_fn,
    )
    pacing = probe_frame_pacing(
        frames=frames,
        target_fps=target_fps,
        strict_60fps=strict_60fps,
        clock_ns_fn=clock_ns_fn,
        sleep_fn=sleep_fn,
    )
    ok = caps["ok"] and vsync["ok"] and timer["ok"] and pacing["ok"]
    return {
        "drm_caps": caps,
        "vsync": vsync,
        "timer": timer,
        "frame_pacing": pacing,
        "ok": ok,
    }


def format_graphics_lines(report: dict[str, Any]) -> list[str]:
    """Format report as WCOS-GRAPHICS: lines for serial log parsing."""
    caps = report["drm_caps"]
    vsync = report["vsync"]
    timer = report["timer"]
    pacing = report["frame_pacing"]

    lines: list[str] = []
    caps_status = "PASS" if caps["ok"] else "FAIL"
    lines.append(
        f"WCOS-GRAPHICS: drm_caps timestamp_monotonic={caps['timestamp_monotonic']} "
        f"dumb_buffer={caps['dumb_buffer']} prime={caps['prime']} "
        f"crtc_in_vblank={caps['crtc_in_vblank']} {caps_status}"
    )

    vsync_status = "PASS" if vsync["ok"] else "FAIL"
    hw_flag = "yes" if vsync["hw_vblank"] else "no"
    extra = ""
    if vsync["hz"] is not None and vsync["median_ms"] is not None:
        extra = f" hz={vsync['hz']} median_ms={vsync['median_ms']}"
    lines.append(
        f"WCOS-GRAPHICS: vsync mode={vsync['mode']} driver={vsync['driver']} "
        f"hw_vblank={hw_flag}{extra} {vsync_status}"
    )

    timer_status = "PASS" if timer["ok"] else "FAIL"
    lines.append(
        f"WCOS-GRAPHICS: timer clock_res_ns={timer['clock_res_ns']} "
        f"clocksource={timer['clocksource']} hrtimer={timer['hrtimer']} {timer_status}"
    )

    pacing_status = "PASS" if pacing["ok"] else "FAIL"
    strict_flag = "yes" if pacing["strict"] else "no"
    lines.append(
        f"WCOS-GRAPHICS: frame_pacing frames={pacing['frames']} "
        f"target_fps={pacing['target_fps']} fps={pacing['fps']} "
        f"median_ms={pacing['median_ms']} p95_ms={pacing['p95_ms']} "
        f"max_ms={pacing['max_ms']} strict={strict_flag} {pacing_status}"
    )

    lines.append(
        f"WCOS-GRAPHICS: timing_verdict={'PASS' if report['ok'] else 'FAIL'}"
    )
    return lines


def detect_drm_driver(card_name: str = "card0") -> str:
    """Read DRM driver name from /sys/class/drm/<card>/device/driver or uevent."""
    if not card_name or "/" in card_name or "\\" in card_name or "\x00" in card_name or card_name in (".", "..") or ".." in card_name:
        return "unknown"
    base = Path("/sys/class/drm") / card_name / "device"
    drv_link = base / "driver"
    if drv_link.is_symlink():
        try:
            return drv_link.resolve().name
        except OSError:
            pass
    uevent = base / "uevent"
    if uevent.is_file():
        try:
            for line in uevent.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("DRIVER="):
                    return line.split("=", 1)[1].strip() or "unknown"
        except OSError:
            pass
    return "unknown"


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(
        description="WCOS Phase 3 virtio-gpu / DRM frame-timing and vsync readiness probe"
    )
    parser.add_argument("--card", default="/dev/dri/card0", help="DRM device node")
    parser.add_argument("--driver", default="", help="DRM driver name (auto-detected if omitted)")
    parser.add_argument("--frames", type=int, default=8, help="Pacing loop frames (default: 8)")
    parser.add_argument("--target-fps", type=float, default=60.0, help="Target FPS (default: 60.0)")
    parser.add_argument(
        "--strict-60fps",
        action="store_true",
        help="Enforce Phase 3 Exit 4 60 fps thresholds (fps>=57, p95<=20ms, max<=100ms)",
    )
    parser.add_argument(
        "--require-hw-vblank",
        action="store_true",
        help="Fail unless DRM_IOCTL_WAIT_VBLANK succeeds with hardware vblank timestamps",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report instead of WCOS-GRAPHICS lines")
    args = parser.parse_args(argv)

    try:
        _validate_no_traversal_or_symlink(args.card, "card_path")
        if args.driver and any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in args.driver):
            raise ValueError("driver name contains control characters")
        driver = args.driver or detect_drm_driver(Path(args.card).name)
        report = run_probe(
            card_path=args.card,
            driver=driver,
            frames=args.frames,
            target_fps=args.target_fps,
            strict_60fps=args.strict_60fps,
            require_hw_vblank=args.require_hw_vblank,
        )
    except (ValueError, OSError) as exc:
        print(f"error: {_redact_user_path(str(exc))}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    else:
        for line in format_graphics_lines(report):
            print(line, flush=True)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
