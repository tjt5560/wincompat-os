#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host driver and verdict judge for desktop security status guest checks (A7, A8, L7, L11, L16).

Usage:
    python3 security/scanner-proto/guest_desktop_status/desktop_status_guest_test.py --stage-only DIR
    python3 security/scanner-proto/guest_desktop_status/desktop_status_guest_test.py --verdict-only DIR
    python3 security/scanner-proto/guest_desktop_status/desktop_status_guest_test.py --image IMAGE

Exits 77 when --image is omitted without --stage-only or --verdict-only.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RUN_UEFI_QEMU = ROOT / "kernel/systemd-image/run-uefi-qemu.sh"
DEFAULT_RESULTS_DIR = ROOT / "testing/results/desktop-status-guest"

sys.path[:0] = [str(HERE)]
import guest_desktop_status as guest  # noqa: E402

CHECK_RE = re.compile(r"DESKTOP-STATUS: CHECK (\S+) (PASS|FAIL) - (.*)")
SUMMARY_RE = re.compile(r"DESKTOP-STATUS: SUMMARY (\{.*\})")


def stage_extra_units(dest: pathlib.Path) -> pathlib.Path:
    """Stage the guest-root --extra-units tree expected by run-uefi-qemu.sh."""
    sbin_dir = dest / "usr/local/sbin"
    unit_dir = dest / "etc/systemd/system"
    wants_dir = unit_dir / "multi-user.target.wants"
    for d in (sbin_dir, unit_dir, wants_dir):
        d.mkdir(parents=True, exist_ok=True)

    script_src = HERE / "guest_desktop_status.py"
    unit_src = HERE / "wcos-desktop-status-test.service"
    for src in (script_src, unit_src):
        if not src.is_file():
            raise FileNotFoundError(f"missing staged source: {src}")

    script_dst = sbin_dir / "wcos-desktop-status-guest"
    shutil.copy2(script_src, script_dst)
    os.chmod(script_dst, 0o755)

    unit_dst = unit_dir / "wcos-desktop-status-test.service"
    shutil.copy2(unit_src, unit_dst)
    os.chmod(unit_dst, 0o644)

    link = wants_dir / "wcos-desktop-status-test.service"
    if link.exists() or link.is_symlink():
        link.unlink()
    link.symlink_to("/etc/systemd/system/wcos-desktop-status-test.service")
    return dest


def judge_serial_log(serial_text: str) -> dict[str, Any]:
    checks: dict[str, dict[str, Any]] = {}
    for m in CHECK_RE.finditer(serial_text):
        checks[m.group(1)] = {"passed": m.group(2) == "PASS", "detail": m.group(3).strip()}

    summary: dict[str, Any] | None = None
    for m in SUMMARY_RE.finditer(serial_text):
        try:
            summary = json.loads(m.group(1))
        except json.JSONDecodeError:
            summary = None

    missing = [name for name in guest.REQUIRED_CHECKS if name not in checks]
    failed = [name for name, info in checks.items() if not info["passed"]]
    overall = (
        summary is not None
        and summary.get("desktop_status_guest") is True
        and summary.get("failed") == 0
        and summary.get("passed") == len(guest.REQUIRED_CHECKS)
        and not missing
        and not failed
    )
    return {
        "passed": overall,
        "missing_checks": missing,
        "failed_checks": failed,
        "checks": checks,
        "summary": summary,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--stage-only", type=pathlib.Path, help="Stage --extra-units tree into DIR and exit")
    ap.add_argument("--verdict-only", type=pathlib.Path, help="Judge serial.log inside DIR and write verdict.json")
    ap.add_argument("--image", type=pathlib.Path, help="Guest disk image to boot in QEMU")
    ap.add_argument("--results-dir", type=pathlib.Path, default=DEFAULT_RESULTS_DIR)
    ap.add_argument("--timeout", type=int, default=360)
    args = ap.parse_args(argv)

    if args.stage_only is not None:
        stage_extra_units(args.stage_only)
        print(f"staged desktop status guest test into {args.stage_only}")
        return 0

    if args.verdict_only is not None:
        log_path = args.verdict_only / "serial.log"
        if not log_path.is_file():
            print(f"missing {log_path}", file=sys.stderr)
            return 2
        verdict = judge_serial_log(log_path.read_text(encoding="utf-8", errors="replace"))
        (args.verdict_only / "verdict.json").write_text(
            json.dumps(verdict, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(json.dumps(verdict, sort_keys=True))
        return 0 if verdict["passed"] else 1

    if args.image is None:
        print("desktop_status_guest_test: --image not provided (skipping guest boot)", file=sys.stderr)
        return 77

    if not args.image.is_file():
        print(f"missing image: {args.image}", file=sys.stderr)
        return 2
    if not RUN_UEFI_QEMU.is_file():
        print(f"missing QEMU runner: {RUN_UEFI_QEMU}", file=sys.stderr)
        return 2

    args.results_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="wcos-desktop-status-stage-") as tmp:
        stage_dir = stage_extra_units(pathlib.Path(tmp) / "extra-units")
        log_path = args.results_dir / "serial.log"
        env = dict(os.environ)
        env["QEMU_LOG"] = str(log_path)
        env["QEMU_TIMEOUT"] = str(args.timeout)
        cp = subprocess.run(
            [str(RUN_UEFI_QEMU), "--extra-units", str(stage_dir), str(args.image)],
            env=env,
            timeout=args.timeout + 30,
            check=False,
        )
        text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
        verdict = judge_serial_log(text)
        verdict["qemu_rc"] = cp.returncode
        (args.results_dir / "verdict.json").write_text(
            json.dumps(verdict, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(json.dumps(verdict, sort_keys=True))
        return 0 if verdict["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
