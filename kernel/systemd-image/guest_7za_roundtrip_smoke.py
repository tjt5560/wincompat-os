#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Opt-in guest smoke test: the pinned 7-Zip round trip inside a disposable WCOS guest.

Stages the compat bundle (compat/peloader/guest_7za_roundtrip) into a git-ignored work
directory, boots the image once through run-uefi-qemu.sh --extra-units (throwaway overlay,
the image is never written), and checks the serial log.

Exit codes: 0 pass, 1 fail, 77 skip (with a "SKIP:" line). It skips unless every one of
these holds, so plain smoke runs never start a heavy job by accident:
  WCOS_GUEST_7ZA=1                 opt-in; the caller holds the heavy-job slot
  WCOS_7ZA_GUEST_IMAGE=<image>     a built desktop or systemd guest image
  the pinned 7za.exe is staged     (the compat verifier reports it missing otherwise)
  no other QEMU guest is running   (one heavy job at a time)

Offline mode for tests:  guest_7za_roundtrip_smoke.py --check-log SERIAL.log
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
VERIFIER = REPO / "compat/peloader/guest_7za_roundtrip/verify_7za_roundtrip.py"
RUNNER = REPO / "kernel/systemd-image/run-uefi-qemu.sh"
WORK = REPO / "kernel/systemd-image/work"
SERIAL = WORK / "serial.log"
SKIP = 77
STEPS = (
    "bundle-integrity", "app-pin",
    "zip-create", "zip-list", "zip-test", "zip-extract", "zip-cmp",
    "7z-create", "7z-list", "7z-test", "7z-extract", "7z-cmp",
)
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def check_log(text: str) -> list[str]:
    """Return problems found in a guest serial log (empty when the run passed)."""
    text = ANSI.sub("", text)
    problems = []
    for step in STEPS:
        if not re.search(rf"7ZA-ROUNDTRIP: PASS {re.escape(step)}(?:\s|$)", text):
            problems.append(f"missing PASS {step}")
    for m in re.finditer(r"7ZA-ROUNDTRIP: (?:FAIL|RESULT FAIL)[^\r\n]*", text):
        problems.append(m.group(0).strip())
    if "7ZA-ROUNDTRIP: RESULT GUEST PASS" not in text:
        problems.append("missing RESULT GUEST PASS")
    if "WCOS-SELFTEST: failed-units=[]" not in text:
        problems.append("failed units or no selftest line")
    if "WCOS-SYSTEMD-OK" not in text:
        problems.append("missing WCOS-SYSTEMD-OK")
    return problems


def roundtrip_lines(text: str) -> list[str]:
    out = []
    for line in ANSI.sub("", text).splitlines():
        i = line.find("7ZA-ROUNDTRIP:")
        if i >= 0:
            out.append(line[i:].rstrip())
    return out


def qemu_running() -> bool:
    res = subprocess.run(["pgrep", "-f", "qemu-system-"], capture_output=True, text=True, check=False)
    return res.returncode == 0 and bool(res.stdout.strip())


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def skip(reason: str) -> int:
    print(f"SKIP: {reason}")
    return SKIP


def preflight(env: dict[str, str]) -> tuple[int | None, Path | None]:
    if env.get("WCOS_GUEST_7ZA", "") != "1":
        return skip("opt-in guest test; set WCOS_GUEST_7ZA=1 while holding the heavy-job slot"), None
    raw = env.get("WCOS_7ZA_GUEST_IMAGE", "").strip()
    if not raw:
        return skip("WCOS_7ZA_GUEST_IMAGE is not set"), None
    image = Path(raw)
    if not image.is_absolute():
        image = REPO / image
    if image.is_symlink() or not image.is_file():
        return skip("guest image missing or not a regular file"), None
    if qemu_running():
        return skip("another QEMU guest is running (heavy-job slot busy)"), None
    return None, image


def run(env: dict[str, str]) -> int:
    code, image = preflight(env)
    if code is not None:
        return code
    assert image is not None
    WORK.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="7za-guest-", dir=WORK) as td:
        extra = Path(td) / "extra"
        st = subprocess.run([sys.executable, "-B", str(VERIFIER), "--stage", str(extra)],
                            capture_output=True, text=True, check=False)
        if st.returncode != 0:
            msg = (st.stdout + st.stderr).strip().splitlines()
            last = msg[-1] if msg else "stage failed"
            if "not staged on this host" in last:
                return skip("pinned 7za.exe is not staged on this host")
            print(f"7ZA-GUEST: FAIL stage: {last}")
            return 1
        before = sha256(image)
        timeout = env.get("WCOS_7ZA_QEMU_TIMEOUT", "2700")
        run_env = dict(os.environ, QEMU_TIMEOUT=timeout)
        res = subprocess.run(["bash", str(RUNNER), "--extra-units", str(extra), str(image)],
                             env=run_env, capture_output=True, text=True, check=False)
        text = SERIAL.read_text(encoding="utf-8", errors="replace") if SERIAL.is_file() else ""
        logdir = env.get("WCOS_7ZA_GUEST_LOGDIR", "").strip()
        if logdir and text:
            Path(logdir).mkdir(parents=True, exist_ok=True)
            shutil.copyfile(SERIAL, Path(logdir) / "serial.log")
        after = sha256(image)
    for line in roundtrip_lines(text):
        print(line)
    problems = check_log(text)
    if res.returncode != 0:
        problems.append(f"runner exit {res.returncode}")
    if before != after:
        problems.append("guest image changed")
    if problems:
        for p in problems:
            print(f"7ZA-GUEST: FAIL {p}")
        return 1
    print("7ZA-GUEST: PASS runner_exit=0 image unchanged")
    return 0


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check-log", metavar="SERIAL", help="check an existing serial log only")
    args = ap.parse_args(argv)
    if args.check_log:
        text = Path(args.check_log).read_text(encoding="utf-8", errors="replace")
        problems = check_log(text)
        for p in problems:
            print(f"7ZA-GUEST: FAIL {p}")
        if not problems:
            print("7ZA-GUEST: PASS log")
        return 1 if problems else 0
    return run(dict(os.environ))


if __name__ == "__main__":
    sys.exit(main())
