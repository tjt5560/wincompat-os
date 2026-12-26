#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host driver and verdict judge for the DN-0005 real-installer gate fixture.

Usage:
    python3 compat/apps/gate_installer/installer_gate_test.py --stage-only DIR
    python3 compat/apps/gate_installer/installer_gate_test.py --verdict-only DIR
    QEMU_ACCEL=kvm python3 compat/apps/gate_installer/installer_gate_test.py --image IMAGE

Uses the already-pinned official installer from compat/apps/corpus.toml
(7zip-x64-installer-26.06 / 7z2606-x64.exe) and verifies its SHA-256 before
staging. Does not run QEMU unless --image is passed; exits 77 when --image is
omitted without --stage-only or --verdict-only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[3]
HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE)]
import guest_installer_gate as guest  # noqa: E402

CORPUS_TOML = ROOT / "compat/apps/corpus.toml"
INSTALLER_ID = "7zip-x64-installer-26.06"
DEFAULT_INSTALLER_CACHE = ROOT / "kernel/boot/work/apps/7z2606-x64.exe"
DEFAULT_RESULTS_DIR = ROOT / "testing/results/dn0005-installer-gate"
RUN_UEFI_QEMU = ROOT / "kernel/systemd-image/run-uefi-qemu.sh"
DATA_LAYOUT_CHECK = ROOT / "testing/smoke/data_partition_layout.py"

CHECK_RE = re.compile(r"INST-GATE: CHECK (\S+) (PASS|FAIL) - (.*)")
STEP_RE = re.compile(r"INST-GATE: STEP (.*)")
RESULT_RE = re.compile(r"INST-GATE: RESULT (\{.*\})")
SUMMARY_RE = re.compile(r"INST-GATE: SUMMARY (\{.*\})")



MAX_CORPUS_BYTES = 4 * 1024 * 1024
MAX_SERIAL_LOG_BYTES = 64 * 1024 * 1024


def _assert_safe_path(path: pathlib.Path | str, *, label: str = "path") -> pathlib.Path:
    return guest._assert_safe_path(path, label=label)


def _read_bounded_text(path: pathlib.Path, *, max_bytes: int, label: str = "file") -> str:
    return guest._read_bounded_text(path, max_bytes=max_bytes, label=label)


def _strict_json_loads(text: str) -> Any:
    return guest._strict_json_loads(text)


def _atomic_write_text(path: pathlib.Path, text: str, *, mode: int = 0o600) -> None:
    guest._atomic_write_text(path, text, mode=mode)


_scrub_user_path = guest._scrub_user_paths


def load_pinned_installer(
    corpus_path: pathlib.Path = CORPUS_TOML,
    app_id: str = INSTALLER_ID,
) -> dict[str, Any]:
    """Load the pinned installer entry from compat/apps/corpus.toml."""
    data = tomllib.loads(_read_bounded_text(corpus_path, max_bytes=MAX_CORPUS_BYTES, label="corpus.toml"))
    for app in data.get("app", []):
        if app.get("id") == app_id:
            if app.get("kind") != "installer":
                raise ValueError(f"{app_id} in {corpus_path} has kind={app.get('kind')!r}, expected 'installer'")
            for key in ("file", "sha256", "url", "version"):
                if not app.get(key):
                    raise ValueError(f"{app_id} in {corpus_path} is missing required field {key!r}")
            return dict(app)
    raise KeyError(f"installer {app_id!r} not found in {corpus_path}")


def sha256_file(path: pathlib.Path) -> str:
    """Hash a regular file without following symlinks or blocking on FIFOs."""
    return guest.sha256_file(path)


def stage_payload(
    stage_dir: pathlib.Path,
    *,
    installer_path: pathlib.Path = DEFAULT_INSTALLER_CACHE,
    corpus_path: pathlib.Path = CORPUS_TOML,
    deadline_s: float | None = None,
    delay_s: float = 2.0,
) -> dict[str, Any]:
    """Stage the verified --extra-units tree for guest injection."""
    stage_dir = _assert_safe_path(stage_dir, label="stage_dir")
    installer_path = _assert_safe_path(installer_path, label="installer_path")
    corpus_path = _assert_safe_path(corpus_path, label="corpus_path")
    if deadline_s is not None and (isinstance(deadline_s, bool) or not math.isfinite(deadline_s) or deadline_s <= 0):
        raise ValueError(f"deadline_s must be a finite number > 0: {deadline_s!r}")
    if isinstance(delay_s, bool) or not math.isfinite(delay_s) or delay_s < 0:
        raise ValueError(f"delay_s must be a finite number >= 0: {delay_s!r}")
    entry = load_pinned_installer(corpus_path=corpus_path)
    guest._safe_basename(entry["file"], label="installer file")
    if not installer_path.is_file():
        raise FileNotFoundError(
            f"pinned installer not cached at {installer_path}; run compat/apps/fetch-apps.sh first"
        )
    got_sha = sha256_file(installer_path)
    want_sha = entry["sha256"].lower()
    if got_sha != want_sha:
        raise ValueError(
            f"SHA-256 mismatch for {installer_path}: got {got_sha}, expected {want_sha}"
        )

    guest._ensure_dir_writable(stage_dir, label="stage-dir")
    sbin_dir = stage_dir / "usr/local/sbin"
    share_dir = stage_dir / "usr/local/share/wcos-installer-gate"
    unit_dir = stage_dir / "etc/systemd/system"
    wants_dir = unit_dir / "multi-user.target.wants"
    for d in (sbin_dir, share_dir, unit_dir, wants_dir):
        d.mkdir(mode=0o700, parents=True, exist_ok=True)

    guest_dst = sbin_dir / "wcos-installer-gate"
    shutil.copyfile(HERE / "guest_installer_gate.py", guest_dst)
    guest._safe_chmod(guest_dst, 0o755)

    inst_dst = share_dir / entry["file"]
    shutil.copyfile(installer_path, inst_dst)
    guest._safe_chmod(inst_dst, 0o644)

    expected = {
        "id": entry["id"],
        "name": entry.get("name", ""),
        "version": entry["version"],
        "file": entry["file"],
        "sha256": want_sha,
        "kind": entry["kind"],
        "arch": entry.get("arch", "x64"),
        "deadline_s": deadline_s,
        "delay_s": delay_s,
    }
    expected_dst = share_dir / "expected.json"
    _atomic_write_text(expected_dst, json.dumps(expected, indent=2, sort_keys=True, allow_nan=False) + "\n", mode=0o644)

    unit_text = (HERE / "wcos-installer-gate.service").read_text(encoding="utf-8")
    extra_args = []
    if deadline_s is not None:
        extra_args.append(f"--deadline {deadline_s}")
    if delay_s != 2.0:
        extra_args.append(f"--delay {delay_s}")
    if extra_args:
        unit_text = unit_text.replace(
            "--fixture-dir /usr/local/share/wcos-installer-gate",
            "--fixture-dir /usr/local/share/wcos-installer-gate " + " ".join(extra_args),
        )
    unit_dst = unit_dir / "wcos-installer-gate.service"
    _atomic_write_text(unit_dst, unit_text, mode=0o644)

    link = wants_dir / "wcos-installer-gate.service"
    if link.exists() or link.is_symlink():
        link.unlink()
    link.symlink_to("/etc/systemd/system/wcos-installer-gate.service")

    selftest_d = unit_dir / "wcos-selftest.service.d"
    selftest_d.mkdir(mode=0o700, parents=True, exist_ok=True)
    dropin = selftest_d / "10-after-installer-gate.conf"
    _atomic_write_text(dropin, "[Unit]\nAfter=wcos-installer-gate.service\n", mode=0o644)

    return expected


def judge_log(log_text: str) -> tuple[list[str], dict[str, Any]]:
    """Judge a guest serial/stdout log against DN-0005 real-installer criteria."""
    clean = log_text.replace("\r", "")
    checks: dict[str, tuple[str, str]] = {}
    steps: list[str] = []
    phases: dict[str, dict[str, Any]] = {}
    summary: dict[str, Any] | None = None
    problems: list[str] = []

    for line in clean.splitlines():
        m_step = STEP_RE.search(line)
        if m_step:
            steps.append(m_step.group(1).strip())
        m = CHECK_RE.search(line)
        if m:
            checks[m.group(1)] = (m.group(2), m.group(3))
        m_res = RESULT_RE.search(line)
        if m_res:
            try:
                rec = _strict_json_loads(m_res.group(1))
                if isinstance(rec, dict) and "phase" in rec:
                    phases[rec["phase"]] = rec
            except (json.JSONDecodeError, ValueError):
                problems.append(f"malformed RESULT JSON: {m_res.group(1)[:80]}")
        m_sum = SUMMARY_RE.search(line)
        if m_sum:
            try:
                summary = _strict_json_loads(m_sum.group(1))
            except (json.JSONDecodeError, ValueError):
                problems.append("malformed SUMMARY JSON")

    for req in guest.REQUIRED_CHECKS:
        if req not in checks:
            problems.append(f"missing required check {req}")
        elif checks[req][0] != "PASS":
            problems.append(f"check {req} failed: {checks[req][1]}")

    for name, (status, detail) in checks.items():
        if name not in guest.REQUIRED_CHECKS and status != "PASS":
            problems.append(f"extra check {name} failed: {detail}")

    for phase in guest.REQUIRED_PHASES:
        if phase not in phases:
            problems.append(f"missing phase result for {phase}")

    for phase in ("baseline", "gate-on"):
        rec = phases.get(phase)
        if rec:
            if rec.get("install_rc") != 0:
                problems.append(f"{phase} installer exited {rec.get('install_rc')}")
            if not rec.get("verify", {}).get("roundtrip_ok"):
                problems.append(f"{phase} installed 7z.exe roundtrip did not pass")

    deny_rec = phases.get("gate-deny")
    if deny_rec:
        reasons = [r for r in deny_rec.get("deny_reasons", []) if r in guest.DENY_REASONS]
        if not reasons:
            problems.append("gate-deny recorded no valid denial reason (malicious/deadline_passed/scanner_down)")

    if summary is None:
        problems.append("missing INST-GATE: SUMMARY line")
    elif not summary.get("all_ok"):
        problems.append("guest summary reported all_ok=false")

    report = {
        "checks": {k: {"status": v[0], "detail": v[1]} for k, v in checks.items()},
        "steps": steps,
        "phases": phases,
        "summary": summary,
        "problems": problems,
        "passed": len(problems) == 0,
    }
    return problems, report


def check_dn0006_image(
    image: pathlib.Path,
    *,
    checker: pathlib.Path = DATA_LAYOUT_CHECK,
) -> tuple[bool, str]:
    """Verify that image has a valid DN-0006 WCOS_DATA=1 layout before booting QEMU."""
    try:
        image = _assert_safe_path(image, label="image")
    except ValueError as exc:
        return False, str(exc)
    if not image.is_file():
        return False, f"image not found: {image}"
    if not checker.is_file():
        return False, f"DN-0006 layout checker not found: {checker}"
    proc = subprocess.run(
        [sys.executable, str(checker), "--image", str(image)],
        capture_output=True,
        text=True,
        check=False,
    )
    out = (proc.stdout + proc.stderr).strip()
    if proc.returncode != 0:
        return False, f"image failed DN-0006 layout preflight (rc={proc.returncode}): {out or 'no output'}"
    return True, out


def build_qemu_invocation(
    image: pathlib.Path,
    stage_dir: pathlib.Path,
    serial_log: pathlib.Path,
    timeout_s: int,
    *,
    runner: pathlib.Path = RUN_UEFI_QEMU,
    base_env: dict[str, str] | None = None,
) -> tuple[list[str], dict[str, str]]:
    """Build the run-uefi-qemu.sh command line and environment."""
    cmd = [
        str(runner),
        "--extra-units",
        str(stage_dir),
        str(image),
    ]
    env = dict(os.environ if base_env is None else base_env)
    env["QEMU_LOG"] = str(serial_log)
    env["QEMU_TIMEOUT"] = str(timeout_s)
    return cmd, env


def run_guest(
    image: pathlib.Path,
    out_dir: pathlib.Path,
    *,
    installer_path: pathlib.Path = DEFAULT_INSTALLER_CACHE,
    deadline_s: float | None = None,
    delay_s: float = 2.0,
    timeout_s: int = 900,
    require_data_image: bool = True,
) -> int:
    if not image.is_file():
        print(f"error: image not found: {guest._scrub_user_paths(image)}", file=sys.stderr)
        return 2
    try:
        st_img = os.lstat(str(image))
    except OSError as exc:
        print(f"error: {guest._scrub_user_paths(exc)}", file=sys.stderr)
        return 2
    if not stat.S_ISREG(st_img.st_mode) or (st_img.st_mode & 0o444) == 0:
        print(f"error: image is not a readable regular file: {guest._scrub_user_paths(image)}", file=sys.stderr)
        return 2
    if not RUN_UEFI_QEMU.is_file():
        print(f"error: QEMU runner not found: {guest._scrub_user_paths(RUN_UEFI_QEMU)}", file=sys.stderr)
        return 1
    if require_data_image:
        ok, detail = check_dn0006_image(image)
        if not ok:
            print(f"error: {guest._scrub_user_paths(detail)}", file=sys.stderr)
            return 1

    try:
        guest._ensure_dir_writable(out_dir, label="out-dir")
    except (OSError, ValueError) as exc:
        print(f"error: {guest._scrub_user_paths(exc)}", file=sys.stderr)
        return 2
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    serial_log = out_dir / "serial.log"
    with tempfile.TemporaryDirectory(prefix="wcos-dn0005-inst-") as tmp:
        stage_dir = pathlib.Path(tmp) / "extra-units"
        stage_payload(
            stage_dir,
            installer_path=installer_path,
            deadline_s=deadline_s,
            delay_s=delay_s,
        )
        cmd, env = build_qemu_invocation(image, stage_dir, serial_log, timeout_s)
        proc = subprocess.run(cmd, env=env, check=False)
        if proc.returncode != 0:
            print(f"warning: run-uefi-qemu.sh exited {proc.returncode}", file=sys.stderr)

    if not serial_log.is_file():
        print(f"FAIL: no serial log produced at {guest._scrub_user_paths(serial_log)}", file=sys.stderr)
        return 1
    problems, report = judge_log(_read_bounded_text(serial_log, max_bytes=MAX_SERIAL_LOG_BYTES, label="serial.log"))
    _atomic_write_text(out_dir / "verdict.json", json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n", mode=0o600)
    if problems:
        for p in problems:
            print(f"FAIL: {p}", file=sys.stderr)
        return 1
    print(f"PASS: DN-0005 real-installer gate test passed ({guest._scrub_user_paths(out_dir)})")
    return 0


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="DN-0005 real-installer scan-on-open gate host driver")
    ap.add_argument("--image", type=str, default=None, help="Path to WCOS_DATA=1 guest image")
    ap.add_argument("--installer", type=str, default=str(DEFAULT_INSTALLER_CACHE))
    ap.add_argument("--out-dir", type=str, default=str(DEFAULT_RESULTS_DIR))
    ap.add_argument("--stage-only", type=str, default=None, help="Stage verified payload into DIR and exit")
    ap.add_argument("--verdict-only", type=str, default=None, help="Judge saved serial.log inside DIR")
    ap.add_argument("--deadline", type=float, default=None, help="Optional gate open deadline override in seconds")
    ap.add_argument("--delay", type=float, default=2.0, help="Simulated slow-scan delay in seconds")
    ap.add_argument("--timeout", type=int, default=900, help="QEMU boot timeout in seconds")
    ap.add_argument(
        "--allow-non-data-image",
        action="store_true",
        help="Skip the host DN-0006 WCOS_DATA=1 layout preflight before launching QEMU",
    )
    args = ap.parse_args(argv)

    if args.deadline is not None and (not math.isfinite(args.deadline) or args.deadline <= 0):
        print("error: --deadline must be a finite number > 0", file=sys.stderr)
        return 2
    if not math.isfinite(args.delay) or args.delay < 0:
        print("error: --delay must be a finite number >= 0", file=sys.stderr)
        return 2
    if args.timeout <= 0 or args.timeout > 86400:
        print("error: --timeout must be in 1..86400", file=sys.stderr)
        return 2
    try:
        if args.image is not None:
            args.image = _assert_safe_path(args.image, label="--image")
        args.installer = _assert_safe_path(args.installer, label="--installer")
        args.out_dir = _assert_safe_path(args.out_dir, label="--out-dir")
        if args.stage_only is not None:
            args.stage_only = _assert_safe_path(args.stage_only, label="--stage-only")
        if args.verdict_only is not None:
            args.verdict_only = _assert_safe_path(args.verdict_only, label="--verdict-only")
    except (OSError, ValueError) as exc:
        print(f"error: {guest._scrub_user_paths(exc)}", file=sys.stderr)
        return 2

    if args.stage_only is not None:
        try:
            guest._ensure_dir_writable(args.stage_only, label="--stage-only")
            meta = stage_payload(
                args.stage_only,
                installer_path=args.installer,
                deadline_s=args.deadline,
                delay_s=args.delay,
            )
        except (OSError, ValueError, KeyError) as exc:
            print(f"error: {guest._scrub_user_paths(exc)}", file=sys.stderr)
            return 2
        print(f"STAGED: {meta['id']} ({meta['file']} sha256={meta['sha256'][:12]}) -> {guest._scrub_user_paths(args.stage_only)}")
        return 0

    if args.verdict_only is not None:
        try:
            st_v = os.lstat(str(args.verdict_only))
            if not stat.S_ISDIR(st_v.st_mode):
                raise ValueError(f"--verdict-only: not a directory {guest._scrub_user_paths(args.verdict_only)}")
            if (st_v.st_mode & 0o444) == 0 or not os.access(str(args.verdict_only), os.R_OK | os.X_OK):
                raise PermissionError(f"--verdict-only: directory is unreadable {guest._scrub_user_paths(args.verdict_only)}")
        except (OSError, ValueError) as exc:
            print(f"error: {guest._scrub_user_paths(exc)}", file=sys.stderr)
            return 2
        log_path = args.verdict_only / "serial.log"
        if not os.path.lexists(str(log_path)):
            print(f"FAIL: missing {guest._scrub_user_paths(log_path)}", file=sys.stderr)
            return 1
        try:
            log_text = _read_bounded_text(log_path, max_bytes=MAX_SERIAL_LOG_BYTES, label="serial.log")
            problems, report = judge_log(log_text)
            _atomic_write_text(
                args.verdict_only / "verdict.json",
                json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n",
                mode=0o600,
            )
        except (OSError, ValueError) as exc:
            print(f"error: {guest._scrub_user_paths(exc)}", file=sys.stderr)
            return 2
        if problems:
            for p in problems:
                print(f"FAIL: {p}", file=sys.stderr)
            return 1
        print(f"PASS: verdict OK for {guest._scrub_user_paths(args.verdict_only)}")
        return 0

    if args.image is None:
        print("SKIP: pass --image IMAGE to run the DN-0005 real-installer guest test (exit 77)")
        return 77

    try:
        return run_guest(
            args.image,
            args.out_dir,
            installer_path=args.installer,
            deadline_s=args.deadline,
            delay_s=args.delay,
            timeout_s=args.timeout,
            require_data_image=not args.allow_non_data_image,
        )
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {guest._scrub_user_paths(exc)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
