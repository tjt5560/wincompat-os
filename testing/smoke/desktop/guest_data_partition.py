#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""Guest-side helpers for DN-0006 (app data partition) checks.

Run inside a WCOS_DATA=1 guest (or imported by host unit tests with synthetic mountinfo/paths).
Each check prints:
    DATA-GUEST: CHECK <name> PASS|FAIL - <detail>
"""
import os
import pathlib
import sys

DATA_ROOT = "/var/wcos-data"
BIND_PATHS = ("/home", "/var/lib/wcos-app", "/var/tmp")
ALL_DATA_PATHS = (DATA_ROOT, *BIND_PATHS)


def parse_mountinfo(text):
    """Parse /proc/self/mountinfo into {mount_point: dict}."""
    mounts = {}
    for line in text.splitlines():
        if " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        lfields = left.split()
        rfields = right.split()
        if len(lfields) < 6 or len(rfields) < 3:
            continue
        mp = lfields[4].replace("\\040", " ")
        mounts[mp] = {
            "dev": lfields[2],
            "root": lfields[3],
            "mount_point": mp,
            "opts": set(lfields[5].split(",")),
            "fstype": rfields[0],
            "source": rfields[1],
            "super_opts": set(rfields[2].split(",")),
        }
    return mounts


def check_mounts(mountinfo_text):
    """DN-0006 test 1: /var/wcos-data and all three bind mounts share one ext4 dev, distinct from /, nosuid+nodev, no noexec."""
    mounts = parse_mountinfo(mountinfo_text)
    problems = []
    if "/" not in mounts:
        return ["missing / in mountinfo"]
    root_dev = mounts["/"]["dev"]
    data_devs = set()
    for p in ALL_DATA_PATHS:
        m = mounts.get(p)
        if not m:
            problems.append(f"{p} is not mounted")
            continue
        if m["dev"] == root_dev:
            problems.append(f"{p} is on the system partition ({root_dev})")
        if m["fstype"] != "ext4":
            problems.append(f"{p} fstype is {m['fstype']!r}, expected 'ext4'")
        all_opts = m["opts"] | m["super_opts"]
        for req in ("nosuid", "nodev"):
            if req not in all_opts:
                problems.append(f"{p} missing required mount option {req}")
        if "noexec" in all_opts:
            problems.append(f"{p} has forbidden mount option noexec")
        data_devs.add(m["dev"])
    if len(data_devs) > 1:
        problems.append(f"app-data paths span multiple filesystems: {sorted(data_devs)}")
    return problems


def check_unwritable_paths(root_dir, uid, gid, skip_prefixes=()):
    """DN-0006 test 2 (+ Testing addition 5): verify no directory under root_dir on the same device is writable by uid/gid."""
    root_dir = pathlib.Path(root_dir)
    root_dev = root_dir.stat().st_dev
    writable = []
    for cur, dirs, _files in os.walk(root_dir, followlinks=False):
        cur_p = pathlib.Path(cur)
        if any(cur == s or cur.startswith(s + "/") for s in skip_prefixes):
            dirs[:] = []
            continue
        try:
            st = cur_p.lstat()
        except OSError:
            dirs[:] = []
            continue
        if st.st_dev != root_dev:
            dirs[:] = []
            continue
        mode = st.st_mode
        can_write = (
            (st.st_uid == uid and bool(mode & 0o200))
            or (st.st_gid == gid and bool(mode & 0o020))
            or bool(mode & 0o002)
        )
        if can_write:
            writable.append(f"{cur} (mode={oct(mode & 0o7777)} uid={st.st_uid} gid={st.st_gid})")
    return [f"writable system dir for uid={uid}: {w}" for w in writable[:20]]


def check_empty_mountpoints(paths):
    """DN-0006 Testing addition 4: when the data partition is missing/damaged, nothing was written under the 3 paths on /."""
    problems = []
    for p in paths:
        path = pathlib.Path(p)
        if not path.exists():
            continue
        entries = [e.name for e in path.iterdir()]
        if entries:
            problems.append(f"{p} on system partition is not empty: {entries[:5]}")
    return problems


def report(name, problems, detail="as expected"):
    line = ("; ".join(problems) or detail).replace("\n", " ").replace("\r", " ")
    print(f"DATA-GUEST: CHECK {name} {'FAIL' if problems else 'PASS'} - {line}", flush=True)
    return not problems


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "mounts":
        bad = check_mounts(pathlib.Path("/proc/self/mountinfo").read_text())
        sys.exit(0 if report("mounts", bad) else 1)
    print("usage: guest_data_partition.py mounts", file=sys.stderr)
    sys.exit(2)
