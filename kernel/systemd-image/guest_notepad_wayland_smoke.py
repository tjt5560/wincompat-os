#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Opt-in guest smoke test: Wine's built-in notepad under headless labwc with Wine's Wayland driver.

Stages kernel/systemd-image/guest_notepad_wayland (guest script, unit, and the virtual-keyboard
typing helper built from compat/apps/wayland_host/wcos_vkbd_type.c) as a root overlay, boots
the image once through run-uefi-qemu.sh --extra-units (throwaway overlay, the image is never
written), checks the serial log and recovers the in-guest grim screenshot from it.

Exit codes: 0 pass, 1 fail, 77 skip (with a "SKIP:" line). It skips unless every one of these
holds, so plain smoke runs never start a heavy job by accident:
  WCOS_GUEST_NOTEPAD=1               opt-in; the caller holds the heavy-job slot
  WCOS_NOTEPAD_GUEST_IMAGE=<image>   a built desktop guest image (WCOS_WINE=1 WCOS_DESKTOP=1)
  the typing helper builds here      (gcc, wayland-client and xkbcommon headers)
  no other QEMU guest is running     (one heavy job at a time)

Other modes:
  --stage DIR        write the root overlay into a new DIR (exit 77 if it can't be built here)
  --check-log SERIAL [--png-out FILE]   check an existing serial log only
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HERE = REPO / "kernel/systemd-image/guest_notepad_wayland"
VKBD_SRC = REPO / "compat/apps/wayland_host/wcos_vkbd_type.c"
RUNNER = REPO / "kernel/systemd-image/run-uefi-qemu.sh"
WORK = REPO / "kernel/systemd-image/work"
SERIAL = WORK / "serial.log"
GUEST_DIR = Path("usr/local/lib/wcos-notepad-wayland")
SCRIPT = "notepad_wayland_guest.py"
UNIT = "wcos-notepad-wayland-test.service"
VKBD = "wcos-vkbd-type"
SKIP = 77
TAG = "NOTEPAD-WAYLAND:"
STEPS = ("tools", "compositor", "prefix", "notepad-started", "window-drawn", "typed", "saved")
ANSI = re.compile(r"\x1b\[[0-9;]*m")


class StageSkip(Exception):
    pass


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def clean(text: str) -> list[str]:
    out = []
    for line in ANSI.sub("", text).splitlines():
        for marker in (TAG, "NPB64 "):
            i = line.find(marker)
            if i >= 0:
                out.append(line[i:].rstrip())
                break
    return out


def screenshot(text: str) -> tuple[bytes | None, str]:
    """Return (png bytes, problem) recovered from the serial log."""
    lines = clean(text)
    try:
        b = lines.index(f"{TAG} BEGIN-PNG")
        e = lines.index(f"{TAG} END-PNG", b)
    except ValueError:
        return None, "no screenshot block"
    chunks = [ln[len("NPB64 "):] for ln in lines[b + 1:e] if ln.startswith("NPB64 ")]
    try:
        data = base64.b64decode("".join(chunks), validate=True)
    except ValueError:
        return None, "screenshot block is not valid base64"
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return None, "screenshot is not a PNG"
    m = re.search(rf"{re.escape(TAG)} SCREENSHOT sha256=([0-9a-f]{{64}}) bytes=(\d+)", "\n".join(lines))
    if not m or m.group(1) != sha256_bytes(data) or int(m.group(2)) != len(data):
        return None, "screenshot hash or size does not match"
    return data, ""


def check_log(text: str) -> list[str]:
    """Return problems found in a guest serial log (empty when the run passed)."""
    joined = "\n".join(clean(text))
    plain = ANSI.sub("", text)
    problems = []
    for step in STEPS:
        if not re.search(rf"{re.escape(TAG)} PASS {re.escape(step)}(?:\s|$)", joined):
            problems.append(f"missing PASS {step}")
    if not re.search(rf"{re.escape(TAG)} PASS notepad-started winewayland\.so loaded", joined):
        problems.append("Wayland driver not confirmed")
    for m in re.finditer(rf"{re.escape(TAG)} (?:FAIL|RESULT FAIL)[^\n]*", joined):
        problems.append(m.group(0).strip())
    _, why = screenshot(text)
    if why:
        problems.append(why)
    if f"{TAG} RESULT GUEST PASS" not in joined:
        problems.append("missing RESULT GUEST PASS")
    if "WCOS-SELFTEST: failed-units=[]" not in plain:
        problems.append("failed units or no selftest line")
    if "WCOS-SYSTEMD-OK" not in plain:
        problems.append("missing WCOS-SYSTEMD-OK")
    return problems


def build_vkbd(out: Path) -> None:
    gcc = shutil.which("gcc")
    if gcc is None or not VKBD_SRC.is_file():
        raise StageSkip("gcc or the typing helper source is missing on this host")
    r = subprocess.run([gcc, "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", str(VKBD_SRC), "-o", str(out),
                        "-lwayland-client", "-lxkbcommon"], capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise StageSkip("typing helper does not build here (wayland-client/xkbcommon headers?)")


def stage(dest: Path) -> None:
    if dest.exists() or dest.is_symlink():
        raise ValueError(f"stage destination already exists: {dest.name}")
    lib = dest / GUEST_DIR
    sysd = dest / "etc/systemd/system"
    wants = sysd / "multi-user.target.wants"
    lib.mkdir(parents=True)
    wants.mkdir(parents=True)
    for d in [dest, *(p for p in dest.rglob("*") if p.is_dir())]:
        os.chmod(d, 0o755)
    try:
        build_vkbd(lib / VKBD)
    except StageSkip:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    shutil.copyfile(HERE / SCRIPT, lib / SCRIPT)
    os.chmod(lib / VKBD, 0o755)
    os.chmod(lib / SCRIPT, 0o755)
    manifest = {n: sha256(lib / n) for n in (SCRIPT, VKBD)}
    (lib / "manifest.json").write_text(json.dumps({"schema": 1, "files": manifest}, indent=2, sort_keys=True) + "\n",
                                       encoding="utf-8")
    os.chmod(lib / "manifest.json", 0o644)
    shutil.copyfile(HERE / UNIT, sysd / UNIT)
    os.chmod(sysd / UNIT, 0o644)
    os.symlink(f"/etc/systemd/system/{UNIT}", wants / UNIT)


def qemu_running() -> bool:
    res = subprocess.run(["pgrep", "-f", "qemu-system-"], capture_output=True, text=True, check=False)
    return res.returncode == 0 and bool(res.stdout.strip())


def skip(reason: str) -> int:
    print(f"SKIP: {reason}")
    return SKIP


def preflight(env: dict[str, str]) -> tuple[int | None, Path | None]:
    if env.get("WCOS_GUEST_NOTEPAD", "") != "1":
        return skip("opt-in guest test; set WCOS_GUEST_NOTEPAD=1 while holding the heavy-job slot"), None
    raw = env.get("WCOS_NOTEPAD_GUEST_IMAGE", "").strip()
    if not raw:
        return skip("WCOS_NOTEPAD_GUEST_IMAGE is not set"), None
    image = Path(raw)
    if not image.is_absolute():
        image = REPO / image
    if image.is_symlink() or not image.is_file():
        return skip("guest image missing or not a regular file"), None
    if qemu_running():
        return skip("another QEMU guest is running (heavy-job slot busy)"), None
    return None, image


def report(text: str, png_out: str) -> int:
    for line in clean(text):
        if not line.startswith("NPB64 "):
            print(line)
    problems = check_log(text)
    data, _ = screenshot(text)
    if data is not None and png_out:
        Path(png_out).parent.mkdir(parents=True, exist_ok=True)
        Path(png_out).write_bytes(data)
    for p in problems:
        print(f"NOTEPAD-GUEST: FAIL {p}")
    return 1 if problems else 0


def run(env: dict[str, str], png_out: str) -> int:
    code, image = preflight(env)
    if code is not None:
        return code
    assert image is not None
    WORK.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="notepad-guest-", dir=WORK) as td:
        extra = Path(td) / "extra"
        try:
            stage(extra)
        except StageSkip as e:
            return skip(str(e))
        before = sha256(image)
        run_env = dict(os.environ, QEMU_TIMEOUT=env.get("WCOS_NOTEPAD_QEMU_TIMEOUT", "3000"))
        res = subprocess.run(["bash", str(RUNNER), "--extra-units", str(extra), str(image)],
                             env=run_env, capture_output=True, text=True, check=False)
        text = SERIAL.read_text(encoding="utf-8", errors="replace") if SERIAL.is_file() else ""
        logdir = env.get("WCOS_NOTEPAD_GUEST_LOGDIR", "").strip()
        if logdir and text:
            Path(logdir).mkdir(parents=True, exist_ok=True)
            shutil.copyfile(SERIAL, Path(logdir) / "serial.log")
            if not png_out:
                png_out = str(Path(logdir) / "notepad-guest.png")
        after = sha256(image)
    rc = report(text, png_out)
    if res.returncode != 0:
        print(f"NOTEPAD-GUEST: FAIL runner exit {res.returncode}")
        rc = 1
    if before != after:
        print("NOTEPAD-GUEST: FAIL guest image changed")
        rc = 1
    if rc == 0:
        print("NOTEPAD-GUEST: PASS runner_exit=0 image unchanged")
    return rc


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--check-log", metavar="SERIAL", help="check an existing serial log only")
    g.add_argument("--stage", metavar="DIR", help="write the guest root overlay into a new directory")
    ap.add_argument("--png-out", default="", help="write the recovered guest screenshot here")
    args = ap.parse_args(argv)
    if args.stage:
        try:
            stage(Path(args.stage))
        except StageSkip as e:
            return skip(str(e))
        except ValueError as e:
            print(f"NOTEPAD-GUEST: FAIL stage: {e}")
            return 1
        print(f"STAGED {Path(args.stage).name}")
        return 0
    if args.check_log:
        text = Path(args.check_log).read_text(encoding="utf-8", errors="replace")
        rc = report(text, args.png_out)
        if rc == 0:
            print("NOTEPAD-GUEST: PASS log")
        return rc
    return run(dict(os.environ), args.png_out)


if __name__ == "__main__":
    sys.exit(main())
