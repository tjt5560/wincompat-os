#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""Guest-side helpers for DN-0006 (app data partition) checks.

Run inside a WCOS_DATA=1 guest (or imported by host unit tests with synthetic mountinfo/paths).
Each check prints:
    DATA-GUEST: CHECK <name> PASS|FAIL - <detail>
"""
import errno
import os
import pathlib
import subprocess
import shutil
import sys
import tempfile

DATA_ROOT = "/var/wcos-data"
BIND_PATHS = ("/home", "/var/lib/wcos-app", "/var/tmp")
ALL_DATA_PATHS = (DATA_ROOT, *BIND_PATHS)
DEFAULT_SENTINEL = "/var/wcos-data/home/wcos-persist-sentinel.txt"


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


def check_missing_or_damaged(mountinfo_text, empty_paths=BIND_PATHS, log_text=""):
    """DN-0006 test 4 + Testing #2/#4: data partition unmounted, root mountpoints empty, WCOS-DATA: ERROR logged."""
    mounts = parse_mountinfo(mountinfo_text)
    problems = []
    if DATA_ROOT in mounts:
        problems.append(f"{DATA_ROOT} should not be mounted when partition is missing/damaged")
    root_dev = mounts.get("/", {}).get("dev")
    for bp in BIND_PATHS:
        m = mounts.get(bp)
        if m and root_dev and m["dev"] != root_dev:
            problems.append(f"{bp} is mounted on {m['dev']} instead of staying unmounted")
    problems.extend(check_empty_mountpoints(empty_paths))
    if log_text and "WCOS-DATA: ERROR" not in log_text:
        problems.append("journal/log missing WCOS-DATA: ERROR")
    return problems


def write_persist_sentinel(path, token):
    """Write and fsync a sentinel file on the app-data partition (for reboot, rollback, and power-loss checks)."""
    p = pathlib.Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        os.write(fd, (token + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    dir_fd = os.open(p.parent, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def check_persist_sentinel(path, expected_token):
    """DN-0006 test 3 / test 5: verify synced sentinel survived reboot, A/B rollback, or power-cut."""
    p = pathlib.Path(path)
    if not p.is_file():
        return [f"sentinel missing: {p}"]
    got = p.read_text(encoding="utf-8", errors="replace").strip()
    if got != expected_token:
        return [f"sentinel mismatch: got {got!r}, expected {expected_token!r}"]
    return []



def run_persist_reboot(sentinel_path, token, reboot_fn=None):
    """Two-boot persistence check for QEMU_REBOOT=1: boot 1 writes sentinel + reboots, boot 2 verifies."""
    p = pathlib.Path(sentinel_path)
    if p.exists():
        bad = check_persist_sentinel(p, token)
        return 0 if report("persist-reboot-rollback", bad) else 1
    write_persist_sentinel(p, token)
    print(f"DATA-GUEST: STEP persist-write done ({p}), rebooting", flush=True)
    if reboot_fn is not None:
        reboot_fn()
    else:
        subprocess.run(["systemctl", "reboot"], check=True)
    return 0

def check_grow(data_root=DATA_ROOT, min_mib=4096, sentinel_path=None, expected_token=None, statvfs_fn=os.statvfs):
    """DN-0006 test 7: verify /var/wcos-data grew past min_mib while preserving existing files."""
    problems = []
    try:
        st = statvfs_fn(data_root)
    except OSError as e:
        return [f"statvfs({data_root}) failed: {e}"]
    total_mib = (st.f_frsize * st.f_blocks) / (1024 * 1024)
    if total_mib < min_mib:
        problems.append(f"{data_root} size {total_mib:.1f} MiB < expected >= {min_mib} MiB after grow")
    if sentinel_path and expected_token is not None:
        problems.extend(check_persist_sentinel(sentinel_path, expected_token))
    return problems


def check_grow_noop(size_before_bytes, size_after_bytes):
    """DN-0006 test 7 (second boot): verify grow is a no-op when no trailing space remains."""
    if size_before_bytes != size_after_bytes:
        return [f"second-boot size changed ({size_before_bytes} -> {size_after_bytes})"]
    return []


def check_full_by_size(data_root=DATA_ROOT, chunk_bytes=1024 * 1024, max_chunks=2048, write_fn=None):
    """DN-0006 test 8 (bytes): fill data_root to ENOSPC, verify clean failure, permanently delete, verify recovery."""
    problems = []
    td = pathlib.Path(tempfile.mkdtemp(prefix="wcos-fill-bytes-", dir=data_root))
    hit_enospc = False
    chunk = b"\x5a" * chunk_bytes
    try:
        for i in range(max_chunks):
            target = td / f"blob-{i:04d}.bin"
            try:
                if write_fn is not None:
                    write_fn(target, chunk)
                else:
                    with open(target, "wb") as f:
                        f.write(chunk)
                        f.flush()
            except OSError as e:
                if e.errno == errno.ENOSPC:
                    hit_enospc = True
                    break
                problems.append(f"unexpected write error before ENOSPC: {e}")
                break
        if not hit_enospc and not problems:
            problems.append(f"did not hit ENOSPC within {max_chunks} chunks")
        # Permanent delete must free space so a follow-up write succeeds.
        shutil.rmtree(td, ignore_errors=False)
        td.mkdir(parents=True, exist_ok=True)
        probe = td / "recovered.txt"
        try:
            probe.write_text("ok\n", encoding="utf-8")
        except OSError as e:
            problems.append(f"write after permanent delete failed: {e}")
    finally:
        shutil.rmtree(td, ignore_errors=True)
    return problems


def check_full_by_inodes(data_root=DATA_ROOT, max_files=250000, create_fn=None):
    """DN-0006 test 8 (inodes): exhaust inodes to ENOSPC, verify clean failure, permanently delete, verify recovery."""
    problems = []
    td = pathlib.Path(tempfile.mkdtemp(prefix="wcos-fill-inodes-", dir=data_root))
    hit_enospc = False
    try:
        for i in range(max_files):
            target = td / f"f-{i:06d}"
            try:
                if create_fn is not None:
                    create_fn(target)
                else:
                    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    os.close(fd)
            except OSError as e:
                if e.errno == errno.ENOSPC:
                    hit_enospc = True
                    break
                problems.append(f"unexpected inode error before ENOSPC: {e}")
                break
        if not hit_enospc and not problems:
            problems.append(f"did not hit ENOSPC within {max_files} files")
        shutil.rmtree(td, ignore_errors=False)
        td.mkdir(parents=True, exist_ok=True)
        probe = td / "recovered.txt"
        try:
            probe.write_text("ok\n", encoding="utf-8")
        except OSError as e:
            problems.append(f"inode creation after permanent delete failed: {e}")
    finally:
        shutil.rmtree(td, ignore_errors=True)
    return problems


def report(name, problems, detail="as expected"):
    line = ("; ".join(problems) or detail).replace("\n", " ").replace("\r", " ")
    print(f"DATA-GUEST: CHECK {name} {'FAIL' if problems else 'PASS'} - {line}", flush=True)
    return not problems


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print(
            "usage: guest_data_partition.py "
            "<mounts|persist-write TOKEN|persist-check TOKEN|persist-reboot TOKEN|missing-partition|damaged-partition|grow|full-by-size|full-by-inodes>",
            file=sys.stderr,
        )
        return 2
    cmd = args[0]
    if cmd == "mounts":
        bad = check_mounts(pathlib.Path("/proc/self/mountinfo").read_text())
        return 0 if report("mounts", bad) else 1
    if cmd == "persist-write" and len(args) == 2:
        write_persist_sentinel(DEFAULT_SENTINEL, args[1])
        return 0
    if cmd == "persist-check" and len(args) == 2:
        bad = check_persist_sentinel(DEFAULT_SENTINEL, args[1])
        return 0 if report("persist-reboot-rollback", bad) else 1
    if cmd == "persist-reboot" and len(args) == 2:
        return run_persist_reboot(DEFAULT_SENTINEL, args[1])
    if cmd in ("missing-partition", "damaged-partition"):
        bad = check_missing_or_damaged(pathlib.Path("/proc/self/mountinfo").read_text())
        return 0 if report(cmd, bad) else 1
    if cmd == "grow":
        token = args[1] if len(args) > 1 else None
        bad = check_grow(
            DATA_ROOT,
            min_mib=4096,
            sentinel_path=DEFAULT_SENTINEL if token else None,
            expected_token=token,
        )
        return 0 if report("grow-8gib", bad) else 1
    if cmd == "full-by-size":
        bad = check_full_by_size(DATA_ROOT)
        return 0 if report("full-by-size", bad) else 1
    if cmd == "full-by-inodes":
        bad = check_full_by_inodes(DATA_ROOT)
        return 0 if report("full-by-inodes", bad) else 1
    print(f"unknown subcommand: {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
