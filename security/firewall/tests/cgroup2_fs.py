"""Host-side check used by the firewall tests: is the cgroup root really a cgroup2 (unified) mount?

nft resolves 'socket cgroupv2 level N "<path>"' against the cgroup2 hierarchy when it checks a ruleset.
On a host where /sys/fs/cgroup is not a cgroup2 mount (for example a cgroup v1 or hybrid layout, where
the directories exist but belong to v1 controllers or a tmpfs), nft fails with
"Could not process rule: No such file or directory" even though the directories are there. The tests
that map fictional cgroup paths onto real directories therefore skip, with a reason, unless the root
is cgroup2. Nothing is skipped on a proper cgroup2 host.

WCOS_TEST_CGROUP_ROOT overrides the root. It exists only so the skip path can be tested; it is not
used by the product.
"""
import ctypes
import os

CGROUP2_SUPER_MAGIC = 0x63677270
DEFAULT_ROOT = "/sys/fs/cgroup"


def cgroup_root() -> str:
    return os.environ.get("WCOS_TEST_CGROUP_ROOT") or DEFAULT_ROOT


def _unescape(s: str) -> str:
    for a, b in (("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")):
        s = s.replace(a, b)
    return s


def mount_fstype(path: str, mounts: str = "/proc/self/mounts"):
    """Filesystem type of the mount that contains path (longest matching mount point), or None."""
    path = os.path.realpath(path)
    best, fstype = None, None
    try:
        with open(mounts, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return None
    for line in lines:
        parts = line.split()
        if len(parts) < 3:
            continue
        mp = _unescape(parts[1]).rstrip("/") or "/"
        if path == mp or mp == "/" or path.startswith(mp + "/"):
            if best is None or len(mp) >= len(best):
                best, fstype = mp, parts[2]
    return fstype


def statfs_magic(path: str):
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        buf = ctypes.create_string_buffer(256)
        if libc.statfs(os.fsencode(path), buf) != 0:
            return None
        return ctypes.c_long.from_buffer(buf).value & 0xFFFFFFFFFFFFFFFF
    except (OSError, AttributeError, ValueError):
        return None


def cgroup2_problem(root: str | None = None):
    """None if root is a cgroup2 filesystem, else a short reason why it is not."""
    root = root or cgroup_root()
    if not os.path.isdir(root):
        return f"{root} is not a directory"
    fstype = mount_fstype(root)
    magic = statfs_magic(root)
    if fstype == "cgroup2" or magic == CGROUP2_SUPER_MAGIC:
        return None
    seen = fstype or (f"statfs magic 0x{magic:x}" if magic is not None else "unknown")
    return (f"{root} is not a cgroup2 filesystem (found {seen}); nft cannot resolve "
            f"'socket cgroupv2' paths there")


if __name__ == "__main__":
    import sys
    why = cgroup2_problem(sys.argv[1] if len(sys.argv) > 1 else None)
    if why:
        print(why)
        sys.exit(1)
    print(f"{sys.argv[1] if len(sys.argv) > 1 else cgroup_root()} is cgroup2")
