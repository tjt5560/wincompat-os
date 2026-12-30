#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Opt-in guest smoke, host side: pinned Notepad2 x64 under headless labwc with Wine's Wayland driver.

Builds on the Wine notepad guest path (kernel/systemd-image/guest_notepad_wayland). This tool
never boots anything itself; testing/guest/run_guest_smokes.py stages every registered smoke
into one --extra-units tree, boots the guest image once, and then calls --check-log.

  --stage DIR                        write the root overlay into a new DIR: the guest script, the
                                     unit (enabled), the typing helper built from
                                     compat/apps/wayland_host/wcos_vkbd_type.c, and Notepad2.exe
                                     plus its License.txt taken from the pinned zip after both
                                     SHA-256 pins match. Exit 77 (with a "SKIP:" line) when the
                                     pinned zip is not cached here or the helper cannot be built.
  --check-log SERIAL [--png-out F]   exit 0 only when the serial log shows every step passing,
                                     a valid screenshot, RESULT GUEST PASS and no failed units.
Exit codes: 0 pass, 1 fail, 77 skip.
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
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
HERE = REPO / "compat/apps/guest_notepad2_wayland"
VKBD_SRC = REPO / "compat/apps/wayland_host/wcos_vkbd_type.c"
ZIP = REPO / "kernel/boot/work/app-cache/notepad2_4.2.25_x64.zip"
ZIP_SHA256 = "37a62f7e891335a1e671f444cefe761fcd814a2fa1a3141fe2501d8433d8920b"
EXE_SHA256 = "c6086336a827a9852ee5cf6f46ffb7b1fccf82f194132a0c8a217d1240654f9f"
GUEST_DIR = Path("usr/local/lib/wcos-notepad2-wayland")
SCRIPT = "notepad2_wayland_guest.py"
UNIT = "wcos-notepad2-wayland-test.service"
VKBD = "wcos-vkbd-type"
SKIP = 77
TAG = "NOTEPAD2-WAYLAND:"
B64 = "NPB64 "
STEPS = ("tools", "compositor", "prefix", "notepad-started", "window-drawn", "typed", "saved")
ANSI = re.compile(r"\x1b\[[0-9;]*m")


class StageSkip(Exception):
    pass


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def clean(text: str) -> list[str]:
    """Our tagged lines only, from the first tag on (console prefixes and colours dropped)."""
    out = []
    in_png = False
    for line in ANSI.sub("", text).splitlines():
        i = line.find(TAG)
        if i >= 0:
            ln = line[i:].rstrip()
            out.append(ln)
            if ln == f"{TAG} BEGIN-PNG":
                in_png = True
            elif ln == f"{TAG} END-PNG":
                in_png = False
            continue
        j = line.find(B64)
        if in_png and j >= 0:
            out.append(line[j:].rstrip())
    return out


def screenshot(text: str) -> tuple[bytes | None, str]:
    lines = clean(text)
    try:
        b = lines.index(f"{TAG} BEGIN-PNG")
        e = lines.index(f"{TAG} END-PNG", b)
    except ValueError:
        return None, "no screenshot block"
    chunks = [ln[len(B64):] for ln in lines[b + 1:e] if ln.startswith(B64)]
    try:
        data = base64.b64decode("".join(chunks), validate=True)
    except ValueError:
        return None, "screenshot block is not valid base64"
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return None, "screenshot is not a PNG"
    m = re.search(rf"{re.escape(TAG)} SCREENSHOT sha256=([0-9a-f]{{64}}) bytes=(\d+)", "\n".join(lines))
    if not m or m.group(1) != hashlib.sha256(data).hexdigest() or int(m.group(2)) != len(data):
        return None, "screenshot hash or size does not match"
    return data, ""


def check_log(text: str) -> list[str]:
    """Problems found in a guest serial log; empty when the Notepad2 smoke passed."""
    joined = "\n".join(clean(text))
    plain = ANSI.sub("", text)
    problems = []
    for step in STEPS:
        if not re.search(rf"^{re.escape(TAG)} PASS {re.escape(step)}(?:\s|$)", joined, re.M):
            problems.append(f"missing PASS {step}")
    if not re.search(rf"^{re.escape(TAG)} PASS tools .*Notepad2\.exe-pin-ok$", joined, re.M):
        problems.append("Notepad2.exe pin not confirmed")
    if not re.search(rf"^{re.escape(TAG)} PASS notepad-started winewayland\.so loaded", joined, re.M):
        problems.append("Wayland driver not confirmed")
    for m in re.finditer(rf"^{re.escape(TAG)} (?:FAIL|RESULT FAIL)[^\n]*", joined, re.M):
        problems.append(m.group(0).strip())
    _, why = screenshot(text)
    if why:
        problems.append(why)
    if not re.search(rf"^{re.escape(TAG)} RESULT GUEST PASS$", joined, re.M):
        problems.append("missing RESULT GUEST PASS")
    if "WCOS-SELFTEST: failed-units=[]" not in plain:
        problems.append("failed units or no selftest line")
    if "WCOS-SYSTEMD-OK" not in plain:
        problems.append("missing WCOS-SYSTEMD-OK")
    return problems


def pinned_members() -> dict[str, bytes]:
    if not ZIP.is_file() or ZIP.is_symlink():
        raise StageSkip("pinned Notepad2 zip is not cached on this host")
    if sha256(ZIP) != ZIP_SHA256:
        raise StageSkip("cached Notepad2 zip does not match its SHA-256 pin")
    with zipfile.ZipFile(ZIP) as z:
        exe = z.read("Notepad2.exe")
        lic = z.read("License.txt")
    if hashlib.sha256(exe).hexdigest() != EXE_SHA256:
        raise ValueError("Notepad2.exe inside the pinned zip does not match its pin")
    return {"Notepad2.exe": exe, "License.txt": lic}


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
    members = pinned_members()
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
    os.chmod(lib / VKBD, 0o755)
    shutil.copyfile(HERE / SCRIPT, lib / SCRIPT)
    os.chmod(lib / SCRIPT, 0o755)
    for name, data in members.items():
        (lib / name).write_bytes(data)
        os.chmod(lib / name, 0o644)
    files = {n: sha256(lib / n) for n in (SCRIPT, VKBD, *members)}
    (lib / "manifest.json").write_text(json.dumps({"schema": 1, "files": files}, indent=2, sort_keys=True) + "\n",
                                       encoding="utf-8")
    os.chmod(lib / "manifest.json", 0o644)
    shutil.copyfile(HERE / UNIT, sysd / UNIT)
    os.chmod(sysd / UNIT, 0o644)
    os.symlink(f"/etc/systemd/system/{UNIT}", wants / UNIT)


def report(text: str, png_out: str) -> int:
    for line in clean(text):
        if not line.startswith(B64):
            print(line)
    problems = check_log(text)
    data, _ = screenshot(text)
    if data is not None and png_out:
        Path(png_out).parent.mkdir(parents=True, exist_ok=True)
        Path(png_out).write_bytes(data)
    for p in problems:
        print(f"NOTEPAD2-GUEST: FAIL {p}")
    return 1 if problems else 0


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--check-log", metavar="SERIAL", help="check an existing guest serial log")
    g.add_argument("--stage", metavar="DIR", help="write the guest root overlay into a new directory")
    ap.add_argument("--png-out", default="", help="write the recovered guest screenshot here")
    args = ap.parse_args(argv)
    if args.stage:
        try:
            stage(Path(args.stage))
        except StageSkip as e:
            print(f"SKIP: {e}")
            return SKIP
        except (ValueError, OSError) as e:
            print(f"NOTEPAD2-GUEST: FAIL stage: {e}")
            return 1
        print(f"STAGED {Path(args.stage).name}")
        return 0
    try:
        text = Path(args.check_log).read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        print(f"NOTEPAD2-GUEST: FAIL cannot read serial log: {e.strerror}")
        return 1
    rc = report(text, args.png_out)
    if rc == 0:
        print("NOTEPAD2-GUEST: PASS log")
    return rc


if __name__ == "__main__":
    sys.exit(main())
