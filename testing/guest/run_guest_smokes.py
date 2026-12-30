#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Opt-in guest smoke runner: boot one image once and check every registered guest smoke.

Reads testing/guest/guest_smokes.toml, stages every smoke's guest files into one --extra-units
tree, boots the image once through kernel/systemd-image/run-uefi-qemu.sh (throwaway overlay),
then runs each smoke's log check against the serial log, in registry order.

Safety:
  - opt-in: does nothing (exit 77) unless WCOS_GUEST_SMOKES=1
  - heavy-job slot: refuses (exit 3) if any WORKBOARD row mentions the heavy-job slot or another
    QEMU guest is running; otherwise adds a Testing claim row for the slot and removes it at the end
  - the image SHA-256 is taken before and after the boot; a change fails the run
Output: <out>/summary.json (schema wcos.testing.guest_smokes.v1, integers and strings only), plus
serial.log and per-smoke check output, in a git-ignored directory (default testing/results/).
Exit codes: 0 all passed, 1 a smoke or the boot failed, 2 usage, 3 slot busy, 77 not opted in.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from datetime import datetime
from pathlib import Path
from typing import Callable

REPO = Path(__file__).resolve().parents[2]
REGISTRY = REPO / "testing/guest/guest_smokes.toml"
WORKBOARD = REPO / "docs/WORKBOARD.md"
BOOT = ["bash", "kernel/systemd-image/run-uefi-qemu.sh", "--extra-units", "{extra}", "{image}"]
SERIAL = REPO / "kernel/systemd-image/work/serial.log"
SCHEMA = "wcos.testing.guest_smokes.v1"
SLOT_WORDS = "heavy-job slot"
OWNER = "Testing"
SKIP = 77


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_registry(path: Path) -> list[dict]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    smokes = data.get("smoke", [])
    names = set()
    for s in smokes:
        for key in ("name", "stage", "check"):
            if key not in s:
                raise ValueError(f"registry entry missing {key!r}: {s!r}")
        if s["name"] in names:
            raise ValueError(f"duplicate smoke {s['name']!r}")
        names.add(s["name"])
        if "{stage}" not in s["stage"] or "{serial}" not in s["check"]:
            raise ValueError(f"{s['name']}: stage needs {{stage}} and check needs {{serial}}")
    if not smokes:
        raise ValueError("no smokes registered")
    return smokes


def slot_holder(text: str) -> str | None:
    """Owner of a WORKBOARD row that mentions the heavy-job slot, if any."""
    for line in text.splitlines():
        if line.startswith("| ") and SLOT_WORDS in line.lower() and not line.startswith("| Owner"):
            return line.split("|")[1].strip()
    return None


def claim_row(image_name: str) -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    return (f"| {OWNER} | HEAVY-JOB SLOT (QEMU), one guest boot | "
            f"Opt-in guest smokes on {image_name} (testing/guest/run_guest_smokes.py) | {now} ET |")


def add_claim(board: Path, row: str) -> None:
    text = board.read_text(encoding="utf-8")
    i = text.index("## Default ownership")
    board.write_text(text[:i].rstrip("\n") + "\n" + row + "\n\n" + text[i:], encoding="utf-8")


def remove_claim(board: Path, row: str) -> None:
    lines = board.read_text(encoding="utf-8").split("\n")
    board.write_text("\n".join(l for l in lines if l != row), encoding="utf-8")


def qemu_running() -> bool:
    res = subprocess.run(["pgrep", "-f", "qemu-system-"], capture_output=True, text=True, check=False)
    return res.returncode == 0 and bool(res.stdout.strip())


def _fill(argv: list[str], **kw: str) -> list[str]:
    out = []
    for a in argv:
        for k, v in kw.items():
            a = a.replace("{" + k + "}", v)
        out.append(sys.executable if a == "python3" else a)
    return out


def _ms(t0: float) -> int:
    return int((time.monotonic() - t0) * 1000)


def merge_tree(src: Path, dst: Path) -> list[str]:
    """Copy src into dst (symlinks as links); return paths another smoke already staged."""
    clashes = []
    for p in sorted(src.rglob("*")):
        rel = p.relative_to(src)
        target = dst / rel
        if p.is_symlink():
            # systemd .wants/ links point at guest paths: copy the link itself, never follow it on the host
            link = os.readlink(p)
            if target.exists() or target.is_symlink():
                clashes.append(str(rel))
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(link, target)
        elif p.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        elif target.exists():
            clashes.append(str(rel))
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, target)
    return clashes


def run(image: Path, out: Path, registry: Path, board: Path, boot: list[str], serial: Path,
        timeout: int, qemu_check: Callable[[], bool]) -> int:
    smokes = load_registry(registry)
    holder = slot_holder(board.read_text(encoding="utf-8"))
    if holder is not None:
        print(f"GUEST-SMOKES: REFUSED heavy-job slot is held by {holder}")
        return 3
    if qemu_check():
        print("GUEST-SMOKES: REFUSED another QEMU guest is running")
        return 3
    row = claim_row(image.name)
    add_claim(board, row)
    try:
        return _run_claimed(image, out, smokes, boot, serial, timeout)
    finally:
        remove_claim(board, row)


def _run_claimed(image: Path, out: Path, smokes: list[dict], boot: list[str], serial: Path,
                 timeout: int) -> int:
    out.mkdir(parents=True, exist_ok=True)
    summary: dict = {"schema": SCHEMA, "image": image.name, "smokes": [], "network_io": 0}
    results = summary["smokes"]
    problems: list[str] = []
    before = sha256(image)
    summary["image_sha256_before"] = before
    with tempfile.TemporaryDirectory(prefix="guest-smokes-") as td:
        extra = Path(td) / "extra"
        extra.mkdir()
        staged = []
        for s in smokes:
            sdir = Path(td) / "stage" / s["name"]  # the stage command creates it (must not exist yet)
            sdir.parent.mkdir(parents=True, exist_ok=True)
            t0 = time.monotonic()
            res = subprocess.run(_fill(s["stage"], stage=str(sdir)), cwd=REPO, capture_output=True,
                                 text=True, timeout=600, check=False)
            entry = {"name": s["name"], "stage_exit": res.returncode, "stage_ms": _ms(t0),
                     "check_exit": -1, "check_ms": 0, "status": "fail"}
            results.append(entry)
            (out / f"{s['name']}.stage.txt").write_text(res.stdout + res.stderr, encoding="utf-8")
            if res.returncode == SKIP:
                entry["status"] = "skip"
                continue
            if res.returncode != 0:
                problems.append(f"{s['name']}: stage exit {res.returncode}")
                continue
            if not sdir.is_dir() or sdir.is_symlink():
                problems.append(f"{s['name']}: stage exit 0 but no stage directory")
                continue
            clashes = merge_tree(sdir, extra)
            if clashes:
                problems.append(f"{s['name']}: staged files clash with an earlier smoke: {clashes[:5]}")
                entry["status"] = "fail"
                continue
            staged.append(entry)
        if problems or not staged:
            summary["boot_exit"] = -1
            summary["boot_ms"] = 0
            if not staged and not problems:
                problems.append("no smoke could be staged")
        else:
            if serial.exists():
                serial.unlink()
            t0 = time.monotonic()
            try:
                res = subprocess.run(_fill(boot, extra=str(extra), image=str(image)), cwd=REPO,
                                     capture_output=True, text=True, timeout=timeout, check=False)
                boot_exit = res.returncode
                (out / "boot.txt").write_text(res.stdout + res.stderr, encoding="utf-8")
            except subprocess.TimeoutExpired:
                boot_exit = 124
            summary["boot_exit"] = boot_exit
            summary["boot_ms"] = _ms(t0)
            if boot_exit != 0:
                problems.append(f"boot exit {boot_exit}")
            log = out / "serial.log"
            if serial.is_file():
                shutil.copyfile(serial, log)
            else:
                log.write_text("", encoding="utf-8")
                problems.append("no serial log")
            for entry, s in ((e, next(x for x in smokes if x["name"] == e["name"])) for e in staged):
                t0 = time.monotonic()
                res = subprocess.run(_fill(s["check"], serial=str(log)), cwd=REPO, capture_output=True,
                                     text=True, timeout=300, check=False)
                entry["check_exit"] = res.returncode
                entry["check_ms"] = _ms(t0)
                (out / f"{s['name']}.check.txt").write_text(res.stdout + res.stderr, encoding="utf-8")
                entry["status"] = "pass" if res.returncode == 0 else "fail"
                if res.returncode != 0:
                    problems.append(f"{s['name']}: check exit {res.returncode}")
    after = sha256(image)
    summary["image_sha256_after"] = after
    summary["image_unchanged"] = int(before == after)
    if before != after:
        problems.append("guest image changed")
    summary["passed"] = sum(e["status"] == "pass" for e in results)
    summary["failed"] = sum(e["status"] == "fail" for e in results)
    summary["skipped"] = sum(e["status"] == "skip" for e in results)
    summary["result"] = "fail" if problems or summary["failed"] else "pass"
    summary["problems"] = problems
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False) + "\n",
                                      encoding="utf-8")
    for e in results:
        print(f"{e['status'].upper():5} {e['name']}  stage_exit={e['stage_exit']} check_exit={e['check_exit']}")
    for p in problems:
        print(f"GUEST-SMOKES: FAIL {p}")
    print(f"GUEST-SMOKES: {summary['result'].upper()} passed={summary['passed']} failed={summary['failed']} "
          f"skipped={summary['skipped']} image_unchanged={summary['image_unchanged']}")
    return 0 if summary["result"] == "pass" else 1


def main(argv: list[str] | None = None, qemu_check: Callable[[], bool] = qemu_running,
         env: dict[str, str] | None = None) -> int:
    os.umask(0o077)
    env = dict(os.environ) if env is None else env
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--image", required=True, help="guest image to boot (never written)")
    ap.add_argument("--out", help="output dir (default testing/results/guest-smokes-<time>)")
    ap.add_argument("--registry", default=str(REGISTRY))
    ap.add_argument("--workboard", default=str(WORKBOARD))
    ap.add_argument("--boot-cmd", help="JSON argv with {extra} and {image} (tests use a fake runner)")
    ap.add_argument("--serial", default=str(SERIAL), help="serial log the boot command writes")
    ap.add_argument("--timeout", type=int, default=3600, help="boot timeout in seconds")
    a = ap.parse_args(argv)
    if env.get("WCOS_GUEST_SMOKES", "") != "1":
        print("SKIP: opt-in guest smokes; set WCOS_GUEST_SMOKES=1 (the runner takes the heavy-job slot)")
        return SKIP
    image = Path(a.image)
    if not image.is_absolute():
        image = REPO / image
    if image.is_symlink() or not image.is_file():
        print("GUEST-SMOKES: usage: --image is missing or not a regular file")
        return 2
    boot = json.loads(a.boot_cmd) if a.boot_cmd else BOOT
    if not (isinstance(boot, list) and all(isinstance(x, str) for x in boot)):
        print("GUEST-SMOKES: usage: --boot-cmd must be a JSON list of strings")
        return 2
    out = Path(a.out) if a.out else REPO / "testing/results" / f"guest-smokes-{datetime.now():%Y%m%d-%H%M%S}"
    try:
        return run(image, out, Path(a.registry), Path(a.workboard), boot, Path(a.serial), a.timeout, qemu_check)
    except ValueError as e:
        print(f"GUEST-SMOKES: usage: {e}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
