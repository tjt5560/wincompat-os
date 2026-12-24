# SPDX-License-Identifier: MPL-2.0
"""Host-side checks used by the firewall tests before the nft 'socket cgroupv2' checks.

Two questions:
  1. Is the cgroup root really a cgroup2 (unified) mount?  (cgroup2_problem)
  2. Can this host's nft + kernel actually compile a 'socket cgroupv2' rule for a directory that
     exists?  (probe)

The test PC rerun (WSL2 kernel 6.18, nft 1.1.3) showed that 1. is not enough: /sys/fs/cgroup was
cgroup2fs, the named directories existed, and nft still failed with
"Could not process rule: No such file or directory". On the box, a path that nft cannot find in
userspace gives a different message, "cgroupv2 path fails: No such file or directory", so the PC
error most likely comes back from the kernel (for example a kernel without the nft socket
expression). Kernel later confirmed it on the test PC: CONFIG_NFT_SOCKET is not set there.

probe() therefore compiles, with 'nft -c' (nothing is installed):
  - a control rule   'meta l4proto tcp accept'
  - a level-1 probe  'socket cgroupv2 level 1 "<a level-1 directory found under the root>"'
  - a level-2 probe  'socket cgroupv2 level 2 "<a level-2 directory found under the root>"'
  - literal probes   'socket cgroupv2 level N "<path>"' for each (level, path) the real checks use
and decides:
  - control fails                                          -> "run": do not skip; nft itself is broken
  - the probe for every level the rules use fails          -> "skip": host nft/kernel cannot compile it
  - the probe for a level passes, but a literal path of that level
    does not compile (or does not exist)                   -> "fail": path or namespace problem, diagnostic
  - otherwise                                              -> "run": the real checks run and judge themselves

Test-only environment variables (not used by the product):
  WCOS_TEST_CGROUP_ROOT        use another directory as the cgroup root
  WCOS_TEST_NFT_PROBE_FAIL=1   make the dynamic probe fail (skip path)
  WCOS_TEST_NFT_PROBE_FAIL=control   make the control rule fail too (must not skip)
  WCOS_TEST_NFT_LITERAL_FAIL=1 make the literal-path probes fail (must fail, not skip)
  WCOS_TEST_NFT_PROBE_PASS=1   treat the level-1/level-2 probes as passing, so the literal-path
                               logic is exercised even on a host without nft socket support
                               (WCOS_TEST_NFT_PROBE_FAIL still wins)

CLI for shell tests:
  cgroup2_fs.py ROOT                  exit 0 if ROOT is cgroup2, else 1 and a reason
  cgroup2_fs.py --probe NFT [RULESET ...]
        prints one line: "skip\t<reason>", "fail\t<reason>", or "run\t[diagnostic]"
        exit status 0 always (the caller reads the line). On "fail" the diagnostic is included;
        'diag' as ROOT argument of --diag prints the diagnostic alone.
  cgroup2_fs.py --diag [PATH ...]     print the diagnostic line
"""
import ctypes
import os
import re
import shutil
import subprocess
import sys

CGROUP2_SUPER_MAGIC = 0x63677270
DEFAULT_ROOT = "/sys/fs/cgroup"
NAME_RE = re.compile(r"[A-Za-z0-9_.@-]+")
RULE_RE = re.compile(r'socket cgroupv2 level (\d+) "([^"]*)"')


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


# ----------------------------------------------------------------------------- functional probe

def level1_dirs(root: str | None = None):
    root = root or cgroup_root()
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return []
    return [n for n in names if os.path.isdir(os.path.join(root, n)) and NAME_RE.fullmatch(n)]


def level2_dirs(root: str | None = None):
    return level_dirs(2, root)


def level_dirs(level: int, root: str | None = None, limit: int | None = None):
    """Sorted relative cgroup directories at the given depth (>= 1) under root."""
    root = root or cgroup_root()
    if level < 1:
        return []
    if level == 1:
        dirs = level1_dirs(root)
        return dirs[:limit] if limit is not None else dirs
    cur = level1_dirs(root)
    for depth in range(2, level + 1):
        nxt = []
        for rel in cur:
            full = os.path.join(root, rel)
            try:
                kids = sorted(os.listdir(full))
            except OSError:
                continue
            for k in kids:
                if NAME_RE.fullmatch(k) and os.path.isdir(os.path.join(full, k)):
                    nxt.append(rel + "/" + k)
                    if depth == level and limit is not None and len(nxt) >= limit:
                        return nxt
        cur = nxt
        if not cur:
            return []
    return cur


def literal_paths(rulesets):
    """[(level, path)] of every 'socket cgroupv2' match in the given ruleset files, in order, unique."""
    out = []
    for f in rulesets:
        try:
            with open(f, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        for lvl, path in RULE_RE.findall(text):
            if (int(lvl), path) not in out:
                out.append((int(lvl), path))
    return out


def _nft_check(nft: str, rule: str):
    script = "table inet wcos_probe {\n\tchain c {\n\t\t" + rule + "\n\t}\n}\n"
    cmd = [nft, "-c", "-f", "-"]
    if shutil.which("unshare"):
        cmd = ["unshare", "-rn"] + cmd
    try:
        r = subprocess.run(cmd, input=script, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, f"could not run nft: {e}"
    return r.returncode, (r.stderr or r.stdout).strip()


def _first_error(text: str) -> str:
    for line in text.splitlines():
        if "Error" in line:
            return line.strip()
    return (text.splitlines() or ["no error text"])[0].strip()


def diagnostic(paths=(), root: str | None = None) -> str:
    """One line: /proc/self/cgroup, cgroup namespace, level-1 entries, and whether each path exists."""
    root = root or cgroup_root()
    try:
        with open("/proc/self/cgroup") as _f:
            proc = " | ".join(l.strip() for l in _f if l.strip())
    except OSError:
        proc = "unreadable"
    try:
        ns = os.readlink("/proc/self/ns/cgroup")
    except OSError:
        ns = "unknown"
    l1 = level1_dirs(root)
    shown = " ".join(l1[:40]) + (" ..." if len(l1) > 40 else "")
    parts = [f"nft-cgroup diag: /proc/self/cgroup: {proc}", f"cgroup ns: {ns}",
             f"{root} level-1 ({len(l1)} dirs): {shown}"]
    if paths:
        ex = []
        for p in paths:
            path = p[1] if isinstance(p, tuple) else p
            ex.append(f"{path}={'yes' if os.path.isdir(os.path.join(root, path)) else 'no'}")
        parts.append("paths exist: " + ", ".join(ex))
    parts.append(f"{root} fstype: {mount_fstype(root)}")
    return "; ".join(parts)


NFT_SOCKET_NOTE = ("likely cause: the host kernel lacks the nft socket expression "
                   "(CONFIG_NFT_SOCKET); on the test PC that was confirmed")


def probe(nft: str, literals=(), root: str | None = None):
    """Return (decision, text): decision is 'skip', 'fail' or 'run'. See the module docstring.
    literals: [(level, path)] used by the real checks; if empty, levels 1 and 2 are probed."""
    root = root or cgroup_root()
    force = os.environ.get("WCOS_TEST_NFT_PROBE_FAIL", "")
    rc_ctl, err_ctl = _nft_check(nft, "meta l4proto tcp accept")
    if force == "control":
        rc_ctl, err_ctl = 1, "Error: forced control failure (WCOS_TEST_NFT_PROBE_FAIL=control)"
    if rc_ctl != 0:
        return "run", ("nft cannot compile the control rule 'meta l4proto tcp accept' (" + _first_error(err_ctl)
                       + "); not skipping; " + diagnostic(literals, root))
    literals = list(literals)
    levels = sorted({lvl for lvl, _ in literals}) or [1, 2]
    level_ok, level_err, unprobed = {}, {}, []
    for lvl in levels:
        candidates = level_dirs(lvl, root, limit=1)
        if not candidates:
            unprobed.append(lvl)
            level_ok[lvl] = True          # cannot probe this level: let the real checks judge
            continue
        path = candidates[0]
        rc, err = _nft_check(nft, f'socket cgroupv2 level {lvl} "{path}" accept')
        if os.environ.get("WCOS_TEST_NFT_PROBE_PASS") == "1" and force not in ("1", "dynamic", f"level{lvl}"):
            rc, err = 0, ""          # test-only: pretend this host compiles 'socket cgroupv2'
        if force in ("1", "dynamic", f"level{lvl}"):
            rc, err = 1, (f'/dev/stdin:3:3-25: Error: Could not process rule: No such file or directory '
                          f'(forced by WCOS_TEST_NFT_PROBE_FAIL)')
        level_ok[lvl] = rc == 0
        level_err[lvl] = (path, _first_error(err))
    probed = [lvl for lvl in levels if lvl not in unprobed]
    probed_failed = [lvl for lvl in probed if not level_ok[lvl]]
    if probed_failed and len(probed_failed) == len(probed):
        errs = "; ".join(f'level {lvl} "{level_err[lvl][0]}": {level_err[lvl][1]}' for lvl in probed_failed)
        return "skip", (f"host nft/kernel cannot compile 'socket cgroupv2' (probe: {errs}); {NFT_SOCKET_NOTE}; "
                        + diagnostic([(l, level_err[l][0]) for l in probed_failed] + literals, root))
    bad = []
    for lvl, path in literals:
        if not level_ok.get(lvl, True):
            continue      # that level's own probe failed: the host cannot compile it, not a path problem
        if not os.path.isdir(os.path.join(root, path)):
            bad.append(f'level {lvl} "{path}": path does not exist under {root}')
            continue
        rc, err = _nft_check(nft, f'socket cgroupv2 level {lvl} "{path}" accept')
        if os.environ.get("WCOS_TEST_NFT_LITERAL_FAIL") == "1":
            rc, err = 1, "Error: forced literal failure (WCOS_TEST_NFT_LITERAL_FAIL)"
        if rc != 0:
            bad.append(f'level {lvl} "{path}": {_first_error(err)}')
    if bad:
        return "fail", ("the dynamic 'socket cgroupv2' probe passed, but a path used by the real rules does not "
                        "compile (" + "; ".join(bad) + "); path or cgroup namespace problem; "
                        + diagnostic(literals, root))
    return "run", ""


def main(argv):
    if argv and argv[0] == "--diag":
        print(diagnostic(argv[1:]))
        return 0
    if argv and argv[0] == "--probe":
        nft = argv[1]
        decision, text = probe(nft, literal_paths(argv[2:]))
        print(decision + "\t" + text)
        return 0
    why = cgroup2_problem(argv[0] if argv else None)
    if why:
        print(why)
        return 1
    print(f"{argv[0] if argv else cgroup_root()} is cgroup2")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
