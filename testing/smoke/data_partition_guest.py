#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""DN-0006 guest test scaffold for WCOS_DATA=1 images (tests 1-8 + all 6 Testing additions + team conditions).

    python3 testing/smoke/data_partition_guest.py --list
    python3 testing/smoke/data_partition_guest.py --verdict-only DIR
    python3 testing/smoke/data_partition_guest.py --image IMAGE

Not run on an image yet: awaits Kernel's first WCOS_DATA=1 build. The verdict logic and guest helpers are covered
by testing/ci/test_data_partition.py. Exit 0 pass, 1 fail, 77 skipped.
"""
import argparse
import json
import os
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import desktop_screenshot as shot  # noqa: E402

CHECK_RE = re.compile(r"DATA-GUEST: CHECK ([a-z0-9_-]+) (PASS|FAIL) - ([^\r\n]*)")

# Required DN-0006 guest cases (tests 1-8 + 6 Testing additions + Shell/Compat conditions).
REQUIRED_CASES = (
    "mounts",                   # Test 1: /var/wcos-data + 3 bind mounts on one ext4 dev, nosuid,nodev, no noexec
    "unwritable-root-before",   # Test 2 + Testing #5: no writable system dir for wcos-app/wcos-user before mount
    "unwritable-root-after",    # Test 2: no writable system dir for wcos-app/wcos-user after mount
    "persist-reboot-rollback",  # Test 3: file persists across reboot and A/B slot rollback
    "missing-partition",        # Test 4 + Shell + Testing #4: boot-check OK, WCOS-DATA: ERROR, app refused, empty / dirs, screenshot
    "damaged-partition",        # Testing #2 + Shell + Testing #4: corrupted ext4 -> same as Test 4, screenshot, data NOT wiped
    "late-mount-130s",          # Testing #3: partition appears at 130 s (within 300 s wait) -> desktop and apps start by themselves
    "power-loss",               # Test 5: synced file on app-data partition survives hard power-cut
    "apps-first-start",         # Test 6: Notepad++ and 7zr start; first-start time recorded vs baseline
    "grow-8gib",                # Test 7: 8 GiB disk grows on 1st start keeping files, 2nd start no-op, power-cut mid-grow recovers
    "full-by-size",             # Test 8 + Compat + Shell + Testing #1: full bytes -> boot blessed, scanner/update run, desktop opens,
                                #   app write & Wine copy fail cleanly, permanent delete frees space, next start + update work
    "full-by-inodes",           # Test 8 + Shell: full inodes -> boot blessed, scanner/update run, desktop opens, permanent delete works
    "power-cut-wine-copy",      # Test 8 + Compat: power cut mid Wine starter copy -> next start recovers cleanly
    "corpus-24-apps",           # Testing #6: all 24 pinned apps pass on WCOS_DATA=1 before default flip
)

# Security's two conditions; optional until the DN-0005 scan gate exists and is enabled.
OPTIONAL_GATE_CASES = (
    "gate-three-paths",         # Open through /home, /var/lib/wcos-app, /var/tmp reaches the scan gate
    "gate-late-mount",          # No open missed when the data partition mounts late
)

SCREENSHOT_CASES = ("missing-partition", "damaged-partition")


def is_blank_ppm(data):
    """True if every pixel in a P6 PPM image is identical (a blank/single-colour screen)."""
    _w, _h, rgb = shot.read_ppm(data)
    if len(rgb) < 3:
        return True
    first = rgb[:3]
    return rgb == first * (len(rgb) // 3)


def judge(log, pictures=None, host_facts=None, require_gate=False):
    """Judge a completed DN-0006 guest run directory. Returns a list of problems."""
    pictures = pictures or {}
    host_facts = host_facts or {}
    log = log.replace("\r", "")
    seen = {}
    for name, status, detail in CHECK_RE.findall(log):
        seen.setdefault(name, []).append((status, detail))

    problems = []
    expected = REQUIRED_CASES + (OPTIONAL_GATE_CASES if require_gate else ())
    for name in expected:
        got = seen.pop(name, [])
        if len(got) != 1:
            problems.append(f"case {name}: {'did not run' if not got else 'ran more than once'}")
        elif got[0][0] != "PASS":
            problems.append(f"case {name}: {got[0][1]}")
    for name in OPTIONAL_GATE_CASES:
        got = seen.pop(name, [])
        if got and (len(got) != 1 or got[0][0] != "PASS"):
            problems.append(f"optional gate case {name}: {got}")
    for unknown in sorted(seen):
        problems.append(f"unknown case: {unknown}")

    if not re.search(r"WCOS-SYSTEMD-OK\s*$", log, re.M) or "WCOS-SYSTEMD-FAIL" in log:
        problems.append("the image's own self-test did not pass")
    if "WCOS-DATA: ERROR" not in log:
        problems.append("missing/damaged partition cases did not log WCOS-DATA: ERROR")

    # Shell condition: plain-text error screen must be visible (non-blank screenshot) on missing & damaged cases.
    for case in SCREENSHOT_CASES:
        pic = pictures.get(case)
        if not pic:
            problems.append(f"{case}: missing screenshot of the plain-text error message")
        else:
            try:
                if is_blank_ppm(pic):
                    problems.append(f"{case}: screenshot is blank (plain-text error message not shown)")
            except ValueError as e:
                problems.append(f"{case}: invalid screenshot: {e}")

    # Testing #2 + Shell: damaged partition must not be wiped or auto-reformatted (raw SHA-256 unchanged).
    dmg_before = host_facts.get("damaged_sha256_before")
    dmg_after = host_facts.get("damaged_sha256_after")
    if not dmg_before or not dmg_after:
        problems.append("damaged-partition: raw partition SHA-256 before/after boot not recorded")
    elif dmg_before != dmg_after:
        problems.append("damaged-partition: partition bytes changed during boot (auto-fsck or reformat?)")

    return problems


def verdict(out, require_gate=False):
    out = pathlib.Path(out)
    log = (out / "serial.log").read_text(errors="replace") if (out / "serial.log").is_file() else ""
    facts = json.loads((out / "facts.json").read_text()) if (out / "facts.json").is_file() else {}
    pics = {c: (out / f"{c}.ppm").read_bytes() for c in SCREENSHOT_CASES if (out / f"{c}.ppm").is_file()}
    problems = judge(log, pics, facts, require_gate=require_gate)
    for p in problems:
        print(f"  problem: {p}")
    print(f"DATA-PARTITION-GUEST: {'FAIL' if problems else 'PASS'}")
    return 1 if problems else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="DN-0006 guest test scaffold for WCOS_DATA=1 images.")
    ap.add_argument("--list", action="store_true", help="list required and optional guest test cases")
    ap.add_argument("--image", type=pathlib.Path, default=os.environ.get("WCOS_DATA_IMAGE"))
    ap.add_argument("--verdict-only", type=pathlib.Path, metavar="DIR")
    ap.add_argument("--require-gate", action="store_true")
    args = ap.parse_args(argv)
    if args.list:
        for name in REQUIRED_CASES:
            print(f"required: {name}")
        for name in OPTIONAL_GATE_CASES:
            print(f"optional-gate: {name}")
        return 0
    if args.verdict_only:
        return verdict(args.verdict_only, require_gate=args.require_gate)
    if not args.image:
        print("SKIP: no WCOS_DATA=1 image given (set --image or WCOS_DATA_IMAGE)")
        return 77
    print("SKIP: DN-0006 QEMU guest driver awaits Kernel's WCOS_DATA=1 image and mount service")
    return 77


if __name__ == "__main__":
    sys.exit(main())
