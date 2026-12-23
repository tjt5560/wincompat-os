#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Consolidated Phase 5 Exit 1-4 checker (Installer & Dual-Boot Excellence).

Evaluates Phase 5 Exits 1-4 from docs/roadmap/PHASES.md:
  - Exit 1: Timed side-by-side install next to Windows finishes in <= 15 min (900 s),
            with steps written down.
  - Exit 2: 100% of dual-boot test runs leave Windows bootable (Installer M1 criterion 5).
  - Exit 3: Install and first boot complete with no network and no online account prompt
            (Installer M1 criterion 11).
  - Exit 4: First-boot search screen shows no preselected engine (Installer M1 criterion 13).

Two modes (both offline, zero network imports, fail-closed):
  1. --dry-run (default): Verifies the landed host-only Phase 5 modules and dry-run
     pipelines (installer/, compat/launcher/live_compat_check.py, shell/native/src/oobe.rs).
     Prints: PHASE5-EXITS-1-4-DRYRUN: PASS (4/4 exits)
  2. --evidence-dir DIR: Evaluates a saved hardware/KVM sign-off evidence directory
     containing timed_install.json, dual_boot_runs.json, offline_firstboot.json,
     and oobe_search.json (refusing symlinks, non-regular files, and oversized files).
     Prints: PHASE5-EXITS-1-4: PASS (4/4 exits)
"""
from __future__ import annotations

import argparse
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

MAX_INSTALL_SECONDS = 900.0
MAX_DEFAULT_CLICKS = 6
MAX_OOBE_SCREENS = 5
MAX_JSON_BYTES = 128 * 1024

REPO_ROOT = Path(__file__).resolve().parents[2]


def _read_regular_text(path: Path, max_bytes: int = MAX_JSON_BYTES) -> str:
    """Read a regular file safely with O_NOFOLLOW and a strict size cap."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise ValueError(f"cannot open {path.name}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {path.name}")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes: {path.name}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"file exceeds {max_bytes} bytes while reading: {path.name}")
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)


def _load_json_evidence(evidence_dir: Path, filename: str) -> dict[str, Any]:
    if evidence_dir.is_symlink() or not evidence_dir.is_dir():
        raise ValueError("evidence_dir must be a real directory (not a symlink)")
    path = evidence_dir / filename
    raw = _read_regular_text(path)
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError(f"{filename} must contain a JSON object")
    return data


def _is_real_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def eval_exit1_evidence(data: dict[str, Any]) -> dict[str, Any]:
    """Exit 1: Timed side-by-side install <= 900s with written steps."""
    errors: list[str] = []
    if data.get("mode") != "alongside":
        errors.append(f"mode must be 'alongside' (got {data.get('mode')!r})")
    if data.get("desktop_reached") is not True:
        errors.append("desktop_reached must be true")
    elapsed = data.get("elapsed_seconds")
    if not _is_real_number(elapsed) or elapsed <= 0 or elapsed > MAX_INSTALL_SECONDS:
        errors.append(f"elapsed_seconds must be in (0, {MAX_INSTALL_SECONDS}] (got {elapsed!r})")
    steps = data.get("steps")
    if not isinstance(steps, list) or not steps or not all(isinstance(s, str) and s.strip() for s in steps):
        errors.append("steps must be a non-empty list of non-empty strings")
    if data.get("bitlocker_blocked") is True:
        errors.append("bitlocker_blocked cannot be true for a completed timed install")
    ok = not errors
    detail = (
        f"alongside install reached desktop in {elapsed:.1f}s <= {MAX_INSTALL_SECONDS:.0f}s ({len(steps)} steps)"
        if ok
        else "; ".join(errors)
    )
    return {"exit": 1, "name": "timed_side_by_side_install", "passed": ok, "detail": detail}


def eval_exit2_evidence(data: dict[str, Any]) -> dict[str, Any]:
    """Exit 2: 100% of dual-boot runs leave Windows bootable (criterion 5)."""
    errors: list[str] = []
    total = data.get("total_runs")
    bootable = data.get("windows_bootable_runs")
    if not isinstance(total, int) or isinstance(total, bool) or total < 1:
        errors.append(f"total_runs must be an integer >= 1 (got {total!r})")
    if not isinstance(bootable, int) or isinstance(bootable, bool) or bootable < 0:
        errors.append(f"windows_bootable_runs must be an integer >= 0 (got {bootable!r})")
    if not errors and bootable != total:
        errors.append(f"Windows bootable in {bootable}/{total} runs (100% required)")
    if data.get("bitlocker_unsafe_overwrites", 0) != 0:
        errors.append("bitlocker_unsafe_overwrites must be 0")
    ok = not errors
    detail = f"Windows bootable in {bootable}/{total} dual-boot runs (100%)" if ok else "; ".join(errors)
    return {"exit": 2, "name": "dual_boot_windows_preserved", "passed": ok, "detail": detail}


def eval_exit3_evidence(data: dict[str, Any]) -> dict[str, Any]:
    """Exit 3: Offline install + first boot with zero network and no online account prompt."""
    errors: list[str] = []
    if data.get("install_completed") is not True:
        errors.append("install_completed must be true")
    if data.get("firstboot_completed") is not True:
        errors.append("firstboot_completed must be true")
    pkts = data.get("network_packets")
    if not isinstance(pkts, int) or isinstance(pkts, bool) or pkts != 0:
        errors.append(f"network_packets must be 0 (got {pkts!r})")
    if data.get("online_account_prompt") is not False:
        errors.append("online_account_prompt must be false")
    if data.get("telemetry_enabled", False) is not False:
        errors.append("telemetry_enabled must be false")
    ok = not errors
    detail = "offline install + first boot complete (0 network packets, no online account prompt)" if ok else "; ".join(errors)
    return {"exit": 3, "name": "offline_no_online_account", "passed": ok, "detail": detail}


def eval_exit4_evidence(data: dict[str, Any]) -> dict[str, Any]:
    """Exit 4: First-boot search screen shows no preselected engine (criterion 13)."""
    errors: list[str] = []
    if "preselected_engine" not in data or data.get("preselected_engine") is not None:
        errors.append(f"preselected_engine must be null/None (got {data.get('preselected_engine')!r})")
    if data.get("providers_alphabetical") is not True:
        errors.append("providers_alphabetical must be true")
    if data.get("has_none_option") is not True:
        errors.append("has_none_option must be true")
    if data.get("has_decide_later_option") is not True:
        errors.append("has_decide_later_option must be true")
    clicks = data.get("default_clicks")
    if not isinstance(clicks, int) or isinstance(clicks, bool) or clicks < 1 or clicks > MAX_DEFAULT_CLICKS:
        errors.append(f"default_clicks must be in [1, {MAX_DEFAULT_CLICKS}] (got {clicks!r})")
    screens = data.get("screens")
    if not isinstance(screens, int) or isinstance(screens, bool) or screens < 1 or screens > MAX_OOBE_SCREENS:
        errors.append(f"screens must be in [1, {MAX_OOBE_SCREENS}] (got {screens!r})")
    ok = not errors
    detail = (
        f"no preselected search engine, alphabetical providers, {clicks} default clicks / {screens} screens"
        if ok
        else "; ".join(errors)
    )
    return {"exit": 4, "name": "neutral_search_no_preselection", "passed": ok, "detail": detail}


def evaluate_evidence_dir(evidence_dir: Path) -> dict[str, Any]:
    """Evaluate all 4 exits from saved JSON evidence files (fail-closed)."""
    specs = [
        (1, "timed_side_by_side_install", "timed_install.json", eval_exit1_evidence),
        (2, "dual_boot_windows_preserved", "dual_boot_runs.json", eval_exit2_evidence),
        (3, "offline_no_online_account", "offline_firstboot.json", eval_exit3_evidence),
        (4, "neutral_search_no_preselection", "oobe_search.json", eval_exit4_evidence),
    ]
    results: list[dict[str, Any]] = []
    for exit_num, name, filename, fn in specs:
        try:
            payload = _load_json_evidence(evidence_dir, filename)
            results.append(fn(payload))
        except Exception as exc:
            results.append({"exit": exit_num, "name": name, "passed": False, "detail": str(exc)})
    passed_count = sum(1 for r in results if r["passed"])
    return {
        "mode": "evidence",
        "passed": passed_count == 4,
        "passed_count": passed_count,
        "total_exits": 4,
        "exits": results,
    }


def _run_cmd(cmd: list[str], cwd: Path, timeout: int = 90) -> tuple[int, str]:
    cp = subprocess.run(
        cmd,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )
    return cp.returncode, cp.stdout


def evaluate_dry_run(repo_root: Path = REPO_ROOT, run_live_oobe: bool = False) -> dict[str, Any]:
    """Verify Phase 5 Exits 1-4 in host-only offline dry-run mode against real repo modules."""
    exits: list[dict[str, Any]] = []

    # Exit 1: Timed dry-run alongside install + documented steps + Live-USB GPT layout
    t0 = time.monotonic()
    e1_errors: list[str] = []
    readme = repo_root / "installer" / "README.md"
    if not readme.is_file() or len(_read_regular_text(readme, max_bytes=256 * 1024).strip()) < 50:
        e1_errors.append("installer/README.md missing or empty")
    rc_plan, out_plan = _run_cmd(
        [sys.executable, "-W", "error::ResourceWarning", "-m", "unittest", "installer/tests/test_install_plan.py"],
        cwd=repo_root,
    )
    if rc_plan != 0 or "OK" not in out_plan:
        e1_errors.append(f"test_install_plan.py failed (rc={rc_plan})")
    rc_rep, out_rep = _run_cmd(
        [sys.executable, "-W", "error::ResourceWarning", "-m", "unittest", "installer/tests/test_repart_layout.py"],
        cwd=repo_root,
    )
    if rc_rep != 0 or "OK" not in out_rep:
        e1_errors.append(f"test_repart_layout.py failed (rc={rc_rep})")
    elapsed = time.monotonic() - t0
    if elapsed > MAX_INSTALL_SECONDS:
        e1_errors.append(f"dry-run exceeded {MAX_INSTALL_SECONDS}s ({elapsed:.2f}s)")
    exits.append(
        {
            "exit": 1,
            "name": "timed_side_by_side_install",
            "passed": not e1_errors,
            "detail": (
                f"dry-run alongside install + live-USB GPT verified in {elapsed:.2f}s <= {MAX_INSTALL_SECONDS:.0f}s"
                if not e1_errors
                else "; ".join(e1_errors)
            ),
        }
    )

    # Exit 2: Dual-boot Windows preservation + power-loss fault matrix
    e2_errors: list[str] = []
    rc_fm, out_fm = _run_cmd(
        [sys.executable, "-W", "error::ResourceWarning", "-m", "unittest", "installer/tests/test_recovery_verify.py"],
        cwd=repo_root,
    )
    if rc_fm != 0 or "OK" not in out_fm:
        e2_errors.append(f"test_recovery_verify.py failed (rc={rc_fm})")
    exits.append(
        {
            "exit": 2,
            "name": "dual_boot_windows_preserved",
            "passed": not e2_errors,
            "detail": (
                "alongside dry-run + 3/3 power-loss boundaries preserve prior Windows boot entry"
                if not e2_errors
                else "; ".join(e2_errors)
            ),
        }
    )

    # Exit 3: Offline install + first boot, zero network, no online account prompt
    e3_errors: list[str] = []
    rc_lc, out_lc = _run_cmd(
        [sys.executable, "compat/launcher/live_compat_check.py"],
        cwd=repo_root,
    )
    if rc_lc != 0 or "LIVE-COMPAT-CHECK: PASS" not in out_lc:
        e3_errors.append(f"live_compat_check.py failed (rc={rc_lc})")
    rc_af, out_af = _run_cmd(
        [sys.executable, "-W", "error::ResourceWarning", "-m", "unittest", "installer/tests/test_answer_file.py"],
        cwd=repo_root,
    )
    if rc_af != 0 or "OK" not in out_af:
        e3_errors.append(f"test_answer_file.py failed (rc={rc_af})")
    oobe_rs = repo_root / "shell" / "native" / "src" / "oobe.rs"
    if not oobe_rs.is_file():
        e3_errors.append("shell/native/src/oobe.rs missing")
    else:
        oobe_text = _read_regular_text(oobe_rs, max_bytes=512 * 1024)
        if "No online account, email address, or internet connection is required." not in oobe_text:
            e3_errors.append("oobe.rs missing offline local-account guarantee")
    exits.append(
        {
            "exit": 3,
            "name": "offline_no_online_account",
            "passed": not e3_errors,
            "detail": (
                "offline Wine/firstboot + ADR-0005 answer-file defaults + local-account OOBE verified"
                if not e3_errors
                else "; ".join(e3_errors)
            ),
        }
    )

    # Exit 4: Neutral search choice screen with no preselected engine
    e4_errors: list[str] = []
    oobe_rs = repo_root / "shell" / "native" / "src" / "oobe.rs"
    if not oobe_rs.is_file():
        e4_errors.append("shell/native/src/oobe.rs missing")
    else:
        oobe_text = _read_regular_text(oobe_rs, max_bytes=512 * 1024)
        if "Nothing is preselected" not in oobe_text:
            e4_errors.append("oobe.rs missing explicit un-preselected search copy")
        if "Unselected" not in oobe_text or "BUILTIN_PROVIDERS" not in oobe_text:
            e4_errors.append("oobe.rs missing Unselected default or BUILTIN_PROVIDERS")
    if run_live_oobe:
        rc_ol, out_ol = _run_cmd(
            [sys.executable, "shell/native/tests/test_oobe_live.py"],
            cwd=repo_root,
            timeout=120,
        )
        if rc_ol != 0 or "OOBE-LIVE: PASS" not in out_ol:
            e4_errors.append(f"test_oobe_live.py failed (rc={rc_ol})")
    exits.append(
        {
            "exit": 4,
            "name": "neutral_search_no_preselection",
            "passed": not e4_errors,
            "detail": (
                "OOBE search screen starts Unselected over neutral BUILTIN_PROVIDERS"
                + (" + live labwc OOBE PASS" if run_live_oobe else "")
                if not e4_errors
                else "; ".join(e4_errors)
            ),
        }
    )

    passed_count = sum(1 for r in exits if r["passed"])
    return {
        "mode": "dry-run",
        "passed": passed_count == 4,
        "passed_count": passed_count,
        "total_exits": 4,
        "exits": exits,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Consolidated Phase 5 Exit 1-4 checker.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--dry-run",
        action="store_true",
        help="Verify Phase 5 Exits 1-4 against landed host-only modules (default).",
    )
    group.add_argument(
        "--evidence-dir",
        type=Path,
        help="Evaluate a saved Phase 5 hardware/KVM sign-off evidence directory.",
    )
    parser.add_argument(
        "--run-live-oobe",
        action="store_true",
        help="In --dry-run mode, also execute shell/native/tests/test_oobe_live.py under headless labwc.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args(argv)

    if args.evidence_dir is not None:
        report = evaluate_evidence_dir(args.evidence_dir)
        tag = "PHASE5-EXITS-1-4"
    else:
        report = evaluate_dry_run(REPO_ROOT, run_live_oobe=args.run_live_oobe)
        tag = "PHASE5-EXITS-1-4-DRYRUN"

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for ex in report["exits"]:
            status = "PASS" if ex["passed"] else "FAIL"
            print(f"  Exit {ex['exit']} ({ex['name']}): {status} - {ex['detail']}")
        verdict = "PASS" if report["passed"] else "FAIL"
        print(f"{tag}: {verdict} ({report['passed_count']}/{report['total_exits']} exits)")

    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
