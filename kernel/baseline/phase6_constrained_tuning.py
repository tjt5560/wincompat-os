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
import json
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
        rows[name] = {
            "cpu_model": cpu,
            "vcpus": int(smp),
            "ram_mib": int(ram_mib),
            "mode": mode,
            "rc": int(rc),
            "wall_ms": int(wall_ms),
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


def build_report(baseline_dir: Path) -> dict[str, Any]:
    """Build a full Phase 6 constrained-RAM comparison report from a log dir."""
    wall_path = baseline_dir / "wall_times.txt"
    if not wall_path.is_file():
        raise FileNotFoundError(f"Missing wall_times.txt in {baseline_dir}")
    walls = parse_wall_times(wall_path.read_text(encoding="utf-8"))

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
        b_log = parse_bench_log((baseline_dir / f"{b_name}.log").read_text(encoding="utf-8", errors="replace"))
        a_log = parse_bench_log((baseline_dir / f"{a_name}.log").read_text(encoding="utf-8", errors="replace"))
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build Phase 6 older-hardware / constrained-RAM comparison JSON from KVM logs."
    )
    parser.add_argument("--baseline-dir", type=Path, required=True, help="Directory with wall_times.txt and *.log")
    parser.add_argument("--out", type=Path, help="Optional path to write JSON report")
    args = parser.parse_args(argv)

    report = build_report(args.baseline_dir)
    payload = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)
    return 0 if report["all_profiles_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
