#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS smoke-test runner (Testing M1 seed).

Runs the [[test]] entries of suite.toml, prints a table, and writes
testing/results/<run-id>/{summary.json,junit.xml,<test>.log}.

  smoke.py [--tags fast,slow|all] [--exclude-tags TAG,...] [--only NAME_SUBSTRING] [--suite FILE]
           [--results-dir DIR] [--list] [--runner NAME] [--require-non-root]
           --import-log PATH --entry NAME --exit-code N [--import-log PATH --entry NAME --exit-code N ...]
           [--runner minipc-whpx|minipc-tcg] [--machine-host NAME]

  --list         print the selected tests (name, tags, timeout, requires, whether a missing
                 tool would make it SKIP) and exit 0 without running anything or writing results.
  --tags all     select every test regardless of tags.
  --results-dir  where run directories go (default: <repo>/testing/results).
  --runner NAME  label for the machine/runner this run happened on (e.g. box, minipc-whpx).
                 Default: $WCOS_RUNNER, else "box" on Linux and the host OS name elsewhere.
                 1-40 chars of [A-Za-z0-9._-], starting with a letter or digit. It is recorded in
                 summary.json/junit.xml and becomes part of the run directory name:
                 <YYYYmmdd-HHMMSS>-<runner>-<4 hex>. $WCOS_QEMU_ACCEL (e.g. whpx, tcg, kvm) is
                 recorded as machine.qemu_accel; default "tcg" on Linux, "unknown" elsewhere.
                 If it is unset, $QEMU_ACCEL is used instead (source "QEMU_ACCEL"). If both are
                 set and differ, the label follows QEMU_ACCEL (coordinator ruling), a warning goes
                 to stderr and summary.json records machine.qemu_accel_conflict.
                 Each boot test (tag "boot", or a name starting with "boot.") also gets a per-test
                 "accel" field in summary.json, parsed from its own output: the accel= value on its
                 "booting ... accel=..." / "WCOS-RUN: ... accel=..." lines ("mixed" if they differ,
                 "unknown" if there is none). summary.json also has a top-level
                 "accel_mixed_tests" list naming every test whose accel is "mixed" (empty if none),
                 and the console summary then prints a warning line naming those tests.

Import mode (mini PC results): evaluates logs produced elsewhere (e.g. kernel/minipc/run-wcos.ps1 on
the test mini PC, copied back to the box) against a suite entry's expect_exit, expect_stdout and
skip_exit_code, exactly as if the entry's cmd had printed the log. Nothing is executed and
'requires' is ignored. Each --import-log is paired, in order, with one --entry (exact suite entry
name) and one --exit-code (the exit code the run reported on that machine). The log's last
non-empty line must be the machine-readable trailer
  WCOS-RUN: test=<boot|wine> accel=<whpx|tcg> exit=<N> secs=<NN>
(key=value pairs, extra keys tolerated, CRLF tolerated). Its secs is the duration and its accel
becomes machine.qemu_accel (qemu_accel_source "log"). The import FAILS if the trailer is missing,
if its exit= differs from --exit-code, or if the trailer is malformed. If the runner label ends in
an accelerator that differs from the log's accel (minipc-whpx vs accel=tcg), a warning is recorded
but the result is not changed. The results folder is the normal <ts>-<runner>-<hex> with
summary.json (schema 3, "mode": "import", per-result source_log, source_log_sha256, copied_log and
warnings), junit.xml and a copy of each log. --machine-host NAME sets machine.hostname for imports
(default: the runner label); machine.source is "import". An import updates the
<results-dir>/latest-import symlink, never <results-dir>/latest (which tracks local runs). --tags/--only/--list cannot be combined
with import mode.

Skip: besides a missing tool in `requires`, a test that exits with the skip exit code (default 77,
the automake convention; per-entry `skip_exit_code = N`, or `skip_exit_code = false` to disable) is
recorded as "skip", with the reason taken from the first output line starting with "SKIP:" (else
"exit N (skip exit code)"). An entry whose expect_exit equals its skip exit code is not skipped.

Expected failure: an entry may set expected_failure = "reason" (non-empty string) or
expected_failure = true to track a known quirk. If such a test would fail or time out it is
recorded as "xfail" (the underlying reason is kept); if it would pass it is recorded as "xpass"
(unexpected pass: the marker can probably be removed); if it would skip it stays "skip". Neither
xfail nor xpass fails the suite, unless --strict-xpass is given (then xpass exits 1). Import mode
applies the same rule to the judged log.

Statuses: pass | fail | skip | timeout | xfail | xpass.  A timeout is its own status (exit recorded as 124, the
GNU timeout convention, never null) and counts as a failure for the process exit code; the whole
process tree of the test is killed so no orphans (e.g. a QEMU) keep running.

Exit code: 0 if no test failed or timed out (skips, xfails and xpasses are allowed), 1 otherwise
(also 1 on xpass with --strict-xpass).

Run ids are <YYYYmmdd-HHMMSS>-<runner>-<4 hex>, created with an exclusive mkdir, so concurrent runs in the
same second never collide. summary.json (schema 3) records what is needed to reproduce a run: git
SHA + dirty flag, runner host/ID, suite hash, sha256 of the kernel/rootfs images the executed tests
referenced, the exact command to re-run it, the runner label and a machine block (hostname,
platform, OS, CPU model, QEMU accelerator) so mini PC and shared-box timings stay distinguishable.
Schema 3 only adds fields; every schema 2 key keeps its name and meaning. A test may name extra images explicitly with
images = ["kernel/boot/work/rootfs-x.ext4"] in suite.toml (optional; old suites need no change).
Every local run also records build_artifacts: sha256, size and mtime of the standard bzImage, initramfs
and rootfs (or "missing"), whether or not a test used them. Per result, booted_images lists every
'<kernel|initrd|rootfs> <path> sha256 <sha>' line found in the captured output (booted_initrd keeps
only the initrd lines, unchanged).
"""
import argparse, datetime, hashlib, json, math, os, pathlib, platform, re, secrets, shutil, signal
import socket, stat, subprocess, sys, tempfile, time, tomllib
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parents[2]
TIMEOUT_EXIT = 124
SKIP_EXIT = 77  # automake convention; override per entry with skip_exit_code

MAX_SUITE_BYTES = 16 * 1024 * 1024
MAX_IMPORT_LOG_BYTES = 64 * 1024 * 1024
MAX_CACHE_BYTES = 4 * 1024 * 1024
MAX_TIMEOUT_SECS = 86400
_VIRTUAL_FS_ROOTS = ("/dev", "/proc", "/sys")
_USR_MERGE_SYMLINKS = frozenset({"/bin", "/sbin", "/lib", "/lib64"})
_TEST_NAME_BAD_RE = re.compile(r"[/\\\x00-\x1f\x7f]")

_PII_PATH_RE = re.compile(
    r"""(?:[/\\]root(?:[/\\][^/\\\s'"\):]+)?(?![A-Za-z0-9_-])|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'"\):]+|[A-Za-z]:[/\\]+Users[/\\]+[^/\\\s'"\):]+)""",
    re.IGNORECASE,
)


def _scrub_pii(text: str) -> str:
    s = str(text)
    if "%" not in s and "&" not in s:
        return _PII_PATH_RE.sub("/<user-dir>", s)
    chars = list(s)
    starts = list(range(len(s)))
    ends = [i + 1 for i in range(len(s))]
    for _ in range(4):
        dec: list[str] = []
        nstarts: list[int] = []
        nends: list[int] = []
        i = 0
        n = len(chars)
        changed = False
        while i < n:
            if chars[i] == "%":
                if i + 5 < n and chars[i + 1] in ("u", "U"):
                    h4 = "".join(chars[i + 2 : i + 6])
                    if all(c in "0123456789abcdefABCDEF" for c in h4):
                        val = int(h4, 16)
                        if 0x20 <= val <= 0x7E:
                            dec.append(chr(val))
                            nstarts.append(starts[i])
                            nends.append(ends[i + 5])
                            i += 6
                            changed = True
                            continue
                if i + 2 < n:
                    h = chars[i + 1] + chars[i + 2]
                    if h[0] in "0123456789abcdefABCDEF" and h[1] in "0123456789abcdefABCDEF":
                        val = int(h, 16)
                        if 0x20 <= val <= 0x7E:
                            dec.append(chr(val))
                            nstarts.append(starts[i])
                            nends.append(ends[i + 2])
                            i += 3
                            changed = True
                            continue
            elif chars[i] == "&":
                semi = -1
                limit = min(n, i + 10)
                for j in range(i + 1, limit):
                    if chars[j] == ";":
                        semi = j
                        break
                    if chars[j] in ("&", " ", "\t", "\n", "\r"):
                        break
                if semi > i + 1:
                    ent = "".join(chars[i + 1 : semi])
                    ent_l = ent.lower()
                    rep = ""
                    if ent_l == "bsol":
                        rep = "\\"
                    elif ent_l == "sol":
                        rep = "/"
                    elif ent_l.startswith("#x") and len(ent_l) > 2 and all(c in "0123456789abcdef" for c in ent_l[2:]):
                        val = int(ent_l[2:], 16)
                        if 0x20 <= val <= 0x7E:
                            rep = chr(val)
                    elif ent_l.startswith("#") and len(ent_l) > 1 and ent_l[1:].isdigit():
                        val = int(ent_l[1:], 10)
                        if 0x20 <= val <= 0x7E:
                            rep = chr(val)
                    if rep:
                        dec.append(rep)
                        nstarts.append(starts[i])
                        nends.append(ends[semi])
                        i = semi + 1
                        changed = True
                        continue
            dec.append(chars[i])
            nstarts.append(starts[i])
            nends.append(ends[i])
            i += 1
        chars, starts, ends = dec, nstarts, nends
        if not changed:
            break
    decoded = "".join(chars)
    out: list[str] = []
    last = 0
    for m in _PII_PATH_RE.finditer(decoded):
        if m.start() == m.end():
            continue
        os_ = starts[m.start()]
        oe = ends[m.end() - 1]
        out.append(s[last:os_])
        out.append("/<user-dir>")
        last = oe
    out.append(s[last:])
    return "".join(out)


def _is_virtual_fs_path(raw: str) -> bool:
    collapsed = "/" + raw.lstrip("/") if raw.startswith("/") else raw
    norm = os.path.normpath(collapsed)
    return any(norm == r or norm.startswith(r + "/") for r in _VIRTUAL_FS_ROOTS)


def _assert_safe_path(path, *, label="path", allow_missing=False, expect_dir=False, expect_file=False):
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{label}: empty path")
    if "\x00" in raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError(f"{label}: control character in path")
    p = pathlib.Path(raw)
    if ".." in p.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: parent traversal ('..') is forbidden: {_scrub_pii(repr(raw))}")
    if _is_virtual_fs_path(raw):
        raise ValueError(f"{label}: virtual filesystem path is forbidden: {raw!r}")
    abs_p = p if p.is_absolute() else (pathlib.Path.cwd() / p)
    cur = pathlib.Path(abs_p.anchor) if abs_p.anchor else pathlib.Path("/")
    for part in abs_p.parts[1:-1]:
        cur = cur / part
        try:
            anc_st = os.lstat(cur)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: non-directory ancestor is forbidden: {_scrub_pii(str(cur))}") from exc
        if stat.S_ISLNK(anc_st.st_mode):
            if str(cur) in _USR_MERGE_SYMLINKS:
                continue
            raise ValueError(f"{label}: symlinked ancestor is forbidden: {_scrub_pii(str(cur))}")
        if stat.S_ISFIFO(anc_st.st_mode) or stat.S_ISSOCK(anc_st.st_mode) or stat.S_ISBLK(anc_st.st_mode) or stat.S_ISCHR(anc_st.st_mode):
            raise ValueError(f"{label}: special-file ancestor is forbidden: {_scrub_pii(str(cur))}")
        if not stat.S_ISDIR(anc_st.st_mode):
            raise ValueError(f"{label}: non-directory ancestor is forbidden: {_scrub_pii(str(cur))}")
    try:
        st = os.lstat(abs_p)
    except FileNotFoundError:
        if allow_missing:
            resolved = os.path.realpath(str(abs_p))
            if _is_virtual_fs_path(resolved):
                raise ValueError(f"{label}: resolved virtual filesystem path is forbidden: {_scrub_pii(repr(resolved))}")
            return abs_p
        raise ValueError(f"{label}: path does not exist: {_scrub_pii(repr(raw))}")
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: non-directory ancestor is forbidden: {_scrub_pii(repr(raw))}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"{label}: symlink is forbidden: {_scrub_pii(repr(raw))}")
    if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
        raise ValueError(f"{label}: special file is forbidden: {_scrub_pii(repr(raw))}")
    resolved = os.path.realpath(str(abs_p))
    if _is_virtual_fs_path(resolved):
        raise ValueError(f"{label}: resolved virtual filesystem path is forbidden: {resolved!r}")
    if expect_dir and not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{label}: expected a directory: {raw!r}")
    if expect_file and not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label}: expected a regular file: {raw!r}")
    return abs_p


def _read_regular_bytes(path, max_bytes: int, *, label="file") -> bytes:
    p = _assert_safe_path(path, label=label, expect_file=True)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(str(p), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: not a regular file: {_scrub_pii(str(p))}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"{label}: file has no read permission bits: {_scrub_pii(str(p))}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: exceeds {max_bytes} byte limit: {p}")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label}: exceeds {max_bytes} byte limit: {p}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _assert_writable_dir(path, *, label="directory") -> pathlib.Path:
    p = _assert_safe_path(path, label=label, allow_missing=True, expect_dir=True)
    target = p
    while not target.exists() and target != target.parent:
        target = target.parent
    try:
        st = os.lstat(target)
    except OSError as exc:
        raise ValueError(f"{label}: inaccessible directory ({_scrub_pii(str(target))})") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{label}: not a directory ({_scrub_pii(str(target))})")
    if (stat.S_IMODE(st.st_mode) & 0o222) == 0 or not os.access(target, os.W_OK):
        raise PermissionError(f"{label}: read-only directory ({_scrub_pii(str(target))})")
    try:
        vfs = os.statvfs(target)
    except OSError:
        vfs = None
    if vfs is not None and hasattr(os, "ST_RDONLY"):
        fl = getattr(vfs, "f_flag", None)
        if isinstance(fl, int) and (fl & os.ST_RDONLY):
            raise PermissionError(f"{label}: read-only filesystem ({_scrub_pii(str(target))})")
    return p


def _write_bytes_atomic_0600(path: pathlib.Path, data: bytes) -> None:
    parent = path.parent
    _assert_writable_dir(parent, label="output directory")
    parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(parent))
    try:
        try:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        except OSError:
            pass
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _write_json_atomic_0600(path: pathlib.Path, obj, *, indent=None) -> None:
    text = json.dumps(obj, indent=indent, allow_nan=False)
    _write_bytes_atomic_0600(path, text.encode("utf-8"))


def skip_exit_code(t):
    """The exit code that means SKIP for this entry, or None if disabled."""
    v = t.get("skip_exit_code", SKIP_EXIT)
    if v is False or v is None:
        return None
    if not isinstance(v, int) or isinstance(v, bool) or not 0 < v < 256:
        raise ValueError(f"{t['name']}: skip_exit_code must be an exit code 1-255 or false, got {v!r}")
    return v


def skip_reason(out, code):
    for line in out.splitlines():
        if line.lstrip().startswith("SKIP:"):
            return line.strip()
    return f"exit {code} (skip exit code)"


def expected_failure(t):
    """The expected_failure reason for this entry, or None if it is a normal test.

    expected_failure = "reason" (non-empty) or true marks the entry; omitted, false or "" means a
    normal test. Any other type or a blank string is a suite error."""
    if "expected_failure" not in t:
        return None
    v = t["expected_failure"]
    if v is False:
        return None
    if v is True:
        return "expected failure"
    if isinstance(v, str):
        if v == "":
            return None
        if v.strip():
            return v.strip()
    raise ValueError(f"{t['name']}: expected_failure must be a non-empty reason string, true, false "
                     f"or omitted, got {v!r}")


def apply_expected_failure(t, res):
    """Turn a judged result into xfail/xpass when the entry sets expected_failure."""
    ef = expected_failure(t)
    if ef is None:
        return res
    res["expected_failure"] = ef
    if res["status"] in ("fail", "timeout"):
        res["underlying_status"] = res["status"]
        res["status"] = "xfail"
        res["reason"] = f"XFAIL ({ef}): {res['reason']}" if res["reason"] else f"XFAIL ({ef})"
    elif res["status"] == "pass":
        res["underlying_status"] = "pass"
        res["status"] = "xpass"
        res["reason"] = (f"XPASS: unexpected pass, expected failure ({ef}) no longer fails; "
                         "remove the expected_failure marker")
    return res  # skip stays skip: the test did not run


RUNNER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,39}")


def runner_label(cli=None, env=None):
    """--runner, else $WCOS_RUNNER, else "box" on Linux / the OS name elsewhere. Validated."""
    env = os.environ if env is None else env
    if cli is not None:
        label, src = cli, "--runner"
    elif env.get("WCOS_RUNNER", "").strip():
        label, src = env["WCOS_RUNNER"], "$WCOS_RUNNER"
    else:
        label, src = ("box" if sys.platform.startswith("linux") else (sys.platform or "unknown")), "default"
    label = label.strip().lower()
    if not RUNNER_RE.fullmatch(label):
        raise ValueError(f"{src}: invalid runner label {label!r} (1-40 chars of [A-Za-z0-9._-], "
                         "starting with a letter or digit)")
    return label


def cpu_model():
    """CPU model string, cheaply; None if it cannot be found."""
    try:
        for line in pathlib.Path("/proc/cpuinfo").read_text(errors="replace").splitlines():
            k, _, v = line.partition(":")
            if k.strip().lower() in ("model name", "hardware", "cpu model") and v.strip():
                return v.strip()
    except OSError:
        pass
    if sys.platform == "win32":
        v = os.environ.get("PROCESSOR_IDENTIFIER")
        if v:
            return v
    try:
        p = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True,
                           timeout=5)
        if p.returncode == 0 and p.stdout.strip():
            return p.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return platform.processor() or None


def user_privs(uid=None, euid=None):
    """Return (uid, euid, non_root). On platforms without getuid/geteuid, all three are None."""
    if uid is None and hasattr(os, "getuid"):
        uid = os.getuid()
    if euid is None and hasattr(os, "geteuid"):
        euid = os.geteuid()
    if uid is None or euid is None:
        return uid, euid, None
    return uid, euid, (uid != 0 and euid != 0)


def machine_info(label, env=None):
    """Where the run happened: enough to keep mini PC (WHPX) and box (TCG) timings apart."""
    env = os.environ if env is None else env
    accel, source, conflict = resolve_accel(env)
    uid, euid, non_root = user_privs()
    info = {"runner": label,
            "hostname": socket.gethostname(),
            "platform": platform.platform(),
            "os": platform.system(),
            "os_release": platform.release(),
            "arch": platform.machine(),
            "cpu_model": cpu_model(),
            "cpus": os.cpu_count(),
            "uid": uid,
            "euid": euid,
            "non_root": non_root,
            "qemu_accel": accel,
            "qemu_accel_source": source}
    if conflict:
        info["qemu_accel_conflict"] = conflict
    return info


def resolve_accel(env):
    """Label for machine.qemu_accel: (accel, source, conflict or None).

    Order: $WCOS_QEMU_ACCEL (the explicit label), else $QEMU_ACCEL, else the default ("tcg" on
    Linux, "unknown" elsewhere). smoke.py does not pass accel to the child tests; they inherit the
    environment. The kernel UEFI scripts (kernel/systemd-image/run-uefi-qemu.sh) boot with
    QEMU_ACCEL (default tcg) and never read WCOS_QEMU_ACCEL; kernel/boot/run-qemu.sh and
    wine-boot-test.sh pick kvm when /dev/kvm is writable, else tcg, and read neither variable.
    So when both are set and disagree, the label follows QEMU_ACCEL, the value the UEFI scripts
    boot with (coordinator ruling; this reverses the earlier accel-label fix, which chose WCOS_QEMU_ACCEL), and the
    disagreement is recorded as a conflict (and warned about on stderr)."""
    wcos = env.get("WCOS_QEMU_ACCEL", "").strip().lower()
    qemu = env.get("QEMU_ACCEL", "").strip().lower()
    default = "tcg" if sys.platform.startswith("linux") else "unknown"
    conflict = None
    if wcos and qemu and wcos != qemu:
        conflict = {"WCOS_QEMU_ACCEL": wcos, "QEMU_ACCEL": qemu, "labelled": qemu,
                    "note": "kernel UEFI scripts (run-uefi-qemu.sh) boot with QEMU_ACCEL="
                            f"{qemu}; the label follows QEMU_ACCEL={qemu}"}
    if conflict:
        return qemu, "QEMU_ACCEL", conflict
    if wcos:
        return wcos, "WCOS_QEMU_ACCEL", conflict
    if qemu:
        return qemu, "QEMU_ACCEL", conflict
    return default, "default", conflict


IMAGE_RE = re.compile(r"kernel/boot/work/[A-Za-z0-9_./+-]+")
IMAGE_NAME = re.compile(r"(^bzImage|^vmlinuz|^Image|\.ext4$|\.img$|\.qcow2$|\.iso$|^initramfs.*\.cpio(\.gz)?$)")
# Scripts that build/consume an image without naming it on the command line.
# Keys match a whole script name (so "boot-test.sh" does not match "wine-boot-test.sh").
IMPLICIT_IMAGES = {"boot-test.sh": ["kernel/boot/work/initramfs.cpio.gz"],
                   "wine-boot-test.sh": ["kernel/boot/work/rootfs-wine.ext4"]}
# Build artifacts recorded in every local run (Testing M1 criterion 7), whether or not a test used them.
BUILD_ARTIFACTS = {"bzImage": "kernel/boot/work/bzImage-wcos",
                   "initramfs": "kernel/boot/work/initramfs.cpio.gz",
                   "rootfs": "kernel/boot/work/rootfs-wine.ext4"}


def script_used(cmd, script):
    return re.search(r"(^|[\s/;&|(])" + re.escape(script) + r"(\s|$)", cmd) is not None


def descendants(pid):
    """All live descendants of pid, from /proc (no psutil needed)."""
    kids = {}
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                stat = pathlib.Path(f"/proc/{d}/stat").read_text()
                ppid = int(stat.rsplit(")", 1)[1].split()[1])
                kids.setdefault(ppid, []).append(int(d))
            except (OSError, ValueError, IndexError):
                pass
    out, todo = [], [pid]
    while todo:
        for c in kids.get(todo.pop(), []):
            out.append(c)
            todo.append(c)
    return out


def kill_tree(p):
    pids = descendants(p.pid)  # collected first: grandchildren may sit in their own process group
    for sig_target in [lambda s: os.killpg(p.pid, s)] + [(lambda s, k=k: os.kill(k, s)) for k in pids]:
        try:
            sig_target(signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


def evaluate(t, out, code, timed_out=False, limit=None):
    """Judge a test's output and exit code: (status, reason). Shared by local runs and imports."""
    sc = skip_exit_code(t)
    if not timed_out and sc is not None and code == sc and t.get("expect_exit", 0) != sc:
        return "skip", skip_reason(out, code)
    problems = []
    if timed_out:
        problems.append(f"timeout after {limit}s")
    elif code != t.get("expect_exit", 0):
        problems.append(f"exit {code} != {t.get('expect_exit', 0)}")
    for s in t.get("expect_stdout", []):
        if s not in out:
            problems.append(f"missing output {s!r}")
    for s in t.get("forbid_stdout", []):
        if s in out:
            problems.append(f"forbidden output {s!r}")
    return ("timeout" if timed_out else ("fail" if problems else "pass")), "; ".join(problems)


ACCEL_LINE_RE = re.compile(r"(?:^|[\s,(])accel=([A-Za-z0-9_-]+)")


def is_boot_test(t):
    """A boot test: tagged "boot", or named boot.* ."""
    return "boot" in t.get("tags", []) or str(t.get("name", "")).startswith("boot.")


def parse_test_accel(out):
    """Accelerator a boot test reported in its own output, or "unknown".

    Reads accel=<value> from lines that announce the boot ("booting ... accel=tcg", "(UEFI, accel=kvm, ...)")
    or end a mini PC run ("WCOS-RUN: test=boot accel=kvm ..."). Values are lower-cased; "auto" (an unresolved
    request such as "accel=auto -> kvm") is ignored. Several different values give "mixed"."""
    vals = []
    for line in out.replace("\r", "").split("\n"):
        if "booting" not in line and "WCOS-RUN:" not in line:
            continue
        for v in ACCEL_LINE_RE.findall(line):
            v = v.lower()
            if v != "auto" and v not in vals:
                vals.append(v)
    if not vals:
        return "unknown"
    return vals[0] if len(vals) == 1 else "mixed"


def run_test(t, outdir):
    name = t["name"]
    base = {"name": name, "cmd": t["cmd"], "tags": t.get("tags", [])}
    missing = [r for r in t.get("requires", []) if not shutil.which(r)]
    if missing:
        return apply_expected_failure(t, add_test_accel(
            t, {**base, "status": "skip", "reason": "missing " + ", ".join(missing), "seconds": 0.0}, ""))
    limit = t.get("timeout", 120)
    start = time.monotonic()
    p = subprocess.Popen(["bash", "-c", t["cmd"]], cwd=ROOT, stdin=subprocess.DEVNULL, text=True,
                         errors="replace", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         start_new_session=True)
    timed_out = False
    try:
        try:
            so, se = p.communicate(timeout=limit)
        except subprocess.TimeoutExpired:
            timed_out = True
            kill_tree(p)
            try:
                so, se = p.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                so, se = "", ""
    finally:
        for stream in (p.stdout, p.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        if p.poll() is None:
            try:
                p.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
    out, code = (so or "") + (se or ""), p.returncode
    if timed_out:
        out += f"\n[smoke] TIMEOUT after {limit}s (process tree killed)"
        code = TIMEOUT_EXIT
    secs = round(time.monotonic() - start, 2)
    _write_bytes_atomic_0600(outdir / f"{name}.log", out.encode("utf-8"))
    status, reason = evaluate(t, out, code, timed_out, limit)
    res = {**base, "status": status, "reason": reason, "seconds": secs, "exit": code}
    booted = booted_initrd(out)
    if booted:
        res["booted_initrd"] = booted
    allb = booted_images(out)
    if allb:
        res["booted_images"] = allb
    return apply_expected_failure(t, add_test_accel(t, res, out))


def add_test_accel(t, res, out):
    """Give a boot test its per-test accel field (from its output; "unknown" if missing or not run)."""
    if is_boot_test(t):
        res["accel"] = parse_test_accel(out or "")
    return res


INITRD_RE = re.compile(r"^initrd (\S+) sha256 ([0-9a-f]{64})\s*$", re.M)
BOOTED_RE = re.compile(r"^(kernel|initrd|rootfs) (\S+) sha256 ([0-9a-f]{64})\s*$", re.M)


def booted_images(out):
    """Every image a boot actually used, from '<kernel|initrd|rootfs> <path> sha256 <sha>' lines in the
    captured output. Superset of booted_initrd; only lines present in the output count."""
    return [{"kind": m.group(1), "path": m.group(2), "sha256": m.group(3)}
            for m in BOOTED_RE.finditer(out.replace("\r", ""))]


def booted_initrd(out):
    """Initrds a boot actually used, from the 'initrd <path> sha256 <sha>' lines run-qemu.sh writes
    into the boot log just before QEMU starts. Only lines present in the captured output count."""
    return [{"path": m.group(1), "sha256": m.group(2)} for m in INITRD_RE.finditer(out.replace("\r", ""))]


# ------------------------------------------------------------------ import mode (logs from another machine)
WCOS_RUN_PREFIX = "WCOS-RUN:"
KV_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_.-]*)=(\S*)")
LABEL_ACCELS = ("whpx", "tcg", "kvm")


def parse_wcos_run(text):
    """Parse the WCOS-RUN trailer. Returns (fields, error). fields is None when there is no trailer."""
    lines = [l.strip() for l in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    lines = [l for l in lines if l]
    if not lines or not lines[-1].startswith(WCOS_RUN_PREFIX):
        return None, "no WCOS-RUN line"
    body = lines[-1][len(WCOS_RUN_PREFIX):]
    fields = {}
    for tok in body.split():
        m = KV_RE.fullmatch(tok)
        if not m:
            return fields, f"malformed WCOS-RUN line: bad token {tok!r}"
        fields[m.group(1)] = m.group(2)
    missing = [k for k in ("test", "accel", "exit", "secs") if not fields.get(k)]
    if missing:
        return fields, "malformed WCOS-RUN line: missing " + ", ".join(missing)
    try:
        fields["exit"] = int(fields["exit"])
    except ValueError:
        return fields, f"malformed WCOS-RUN line: exit={fields['exit']!r} is not an integer"
    if not (0 <= fields["exit"] <= 255):
        return fields, f"malformed WCOS-RUN line: exit={fields['exit']!r} out of range 0..255"
    try:
        fields["secs"] = float(fields["secs"])
    except ValueError:
        return fields, f"malformed WCOS-RUN line: secs={fields['secs']!r} is not a number"
    if not math.isfinite(fields["secs"]) or fields["secs"] < 0:
        return fields, f"malformed WCOS-RUN line: secs={fields['secs']!r} must be finite and >= 0"
    fields["accel"] = fields["accel"].lower()
    return fields, None


def label_accel(label):
    """Accelerator named by the runner label's suffix (minipc-whpx -> whpx), or None."""
    for a in LABEL_ACCELS:
        if label == a or label.endswith("-" + a) or label.endswith("_" + a) or label.endswith("." + a):
            return a
    return None



WINE_CHECK_RE = re.compile(r"WCOS-WINE: CHECK (\S+) (PASS|FAIL|SKIP)(?=\s|$)")
WINE_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def wine_per_app(log_path):
    """Per-check outcomes of a boot.qemu.wine-7zip log: {"source": <file>, "checks": {name: PASS|FAIL|SKIP}}.

    Read by trend_report.py --phase2-check (which falls back to the log for older runs). If a check is
    printed more than once, FAIL wins over SKIP wins over PASS. None if the log has no CHECK lines."""
    try:
        text = _read_regular_bytes(log_path, MAX_IMPORT_LOG_BYTES, label="wine log").decode("utf-8", "replace")
    except (OSError, ValueError):
        return None
    rank = {"PASS": 0, "SKIP": 1, "FAIL": 2}
    checks = {}
    for line in WINE_ANSI_RE.sub("", text.replace("\r", "")).split("\n"):
        m = WINE_CHECK_RE.search(line)
        if m and (m.group(1) not in checks or rank[m.group(2)] > rank[checks[m.group(1)]]):
            checks[m.group(1)] = m.group(2)
    return {"source": pathlib.Path(log_path).name, "checks": checks} if checks else None


def add_wine_per_app(results, outdir):
    for r in results:
        if r.get("name") != "boot.qemu.wine-7zip" or r.get("status") == "skip":
            continue
        pa = wine_per_app(outdir / (r.get("copied_log") or "boot.qemu.wine-7zip.log"))
        if pa:
            r["per_app"] = pa

def import_one(t, log_path, exit_code, label, outdir, used_names):
    name = t["name"]
    base = {"name": name, "cmd": t["cmd"], "tags": t.get("tags", [])}
    src = pathlib.Path(log_path)
    res = {**base, "source_log": str(src), "warnings": []}
    try:
        data = _read_regular_bytes(src, MAX_IMPORT_LOG_BYTES, label="--import-log")
    except (OSError, ValueError) as e:
        msg = e.strerror if isinstance(e, OSError) and e.strerror else str(e)
        return apply_expected_failure(t, add_test_accel(
            t, {**res, "status": "fail", "reason": f"cannot read log {src}: {msg}",
                "seconds": 0.0,
                "exit": exit_code, "source_log_sha256": None, "copied_log": None, "wcos_run": None}, ""))
    sha = hashlib.sha256(data).hexdigest()
    stem = re.sub(r"[^A-Za-z0-9._-]", "_", name)
    copy_name, k = f"{stem}.log", 2
    while copy_name in used_names:
        copy_name, k = f"{stem}.{k}.log", k + 1
    used_names.add(copy_name)
    _write_bytes_atomic_0600(outdir / copy_name, data)  # byte-for-byte copy, CRLF kept
    text = data.decode("utf-8", "replace")
    out = text.replace("\r\n", "\n")  # CRLF -> LF, as a text-mode capture would see it
    res.update(source_log_sha256=sha, copied_log=copy_name)
    fields, err = parse_wcos_run(text)
    res["wcos_run"] = fields
    problems, warnings = [], []
    secs = 0.0
    if err:
        problems.append(err)
    if fields and "secs" in fields and isinstance(fields["secs"], float):
        secs = round(fields["secs"], 2)
    if fields and isinstance(fields.get("exit"), int) and fields["exit"] != exit_code:
        problems.append(f"exit code mismatch: --exit-code {exit_code} but WCOS-RUN exit={fields['exit']}")
    if fields and fields.get("accel"):
        la = label_accel(label)
        if la and la != fields["accel"]:
            warnings.append(f"runner label {label!r} says accel {la} but WCOS-RUN accel={fields['accel']}")
        if fields.get("test") and fields["test"] not in ("boot", "wine"):
            warnings.append(f"unexpected WCOS-RUN test={fields['test']}")
    status, reason = evaluate(t, out, exit_code)
    if problems:
        status = "fail"
        reason = "; ".join(problems + ([reason] if reason else []))
    res.update(status=status, reason=reason, seconds=secs, exit=exit_code, warnings=warnings)
    booted = booted_initrd(out)
    if booted:
        res["booted_initrd"] = booted
    allb = booted_images(out)
    if allb:
        res["booted_images"] = allb
    return apply_expected_failure(t, add_test_accel(t, res, out))


def write_junit(results, path, meta, strict_xpass=False):
    n = lambda s: str(sum(r["status"] == s for r in results))
    # xfail is reported as <skipped type="xfail"> and counted in the suite's skipped attribute, so
    # dashboards do not treat a tracked expected failure as red. xpass stays a plain passing testcase
    # (with an XPASS system-out) unless --strict-xpass, when it becomes <failure type="xpass">.
    suite = ET.Element("testsuite", name="wcos-smoke", tests=str(len(results)),
                       failures=str(sum(r["status"] == "fail" for r in results)
                                    + (sum(r["status"] == "xpass" for r in results) if strict_xpass else 0)),
                       errors=n("timeout"),
                       skipped=str(sum(r["status"] in ("skip", "xfail") for r in results)),
                       timestamp=meta["started"],
                       time=str(round(sum(r["seconds"] for r in results), 2)))
    props = ET.SubElement(suite, "properties")
    for k in ("git_full", "dirty", "runner_id", "run_id", "runner_label", "mode"):
        if k in meta:
            ET.SubElement(props, "property", name=k, value=str(meta[k]))
    m = meta["machine"]
    for k in ("hostname", "os", "platform", "cpu_model", "qemu_accel"):
        ET.SubElement(props, "property", name=f"machine.{k}", value="" if m[k] is None else str(m[k]))
    for k in ("xfail", "xpass"):
        ET.SubElement(props, "property", name=k, value=n(k))
    for r in results:
        tc = ET.SubElement(suite, "testcase", classname="smoke", name=r["name"], time=str(r["seconds"]))
        if r["status"] == "fail":
            ET.SubElement(tc, "failure", message=r["reason"])
        elif r["status"] == "timeout":
            ET.SubElement(tc, "error", type="timeout", message=r["reason"])
        elif r["status"] == "skip":
            ET.SubElement(tc, "skipped", message=r["reason"])
        elif r["status"] == "xfail":
            ET.SubElement(tc, "skipped", type="xfail", message=r["reason"])
        elif r["status"] == "xpass" and strict_xpass:
            ET.SubElement(tc, "failure", type="xpass", message=r["reason"])
        notes = (["WARNING: " + w for w in r["warnings"]] if r.get("warnings") else [])
        if r["status"] == "xpass":
            notes.append(r["reason"])
        if notes:
            so = ET.SubElement(tc, "system-out")
            so.text = "\n".join(notes)
    _write_bytes_atomic_0600(pathlib.Path(path), ET.tostring(suite, encoding="utf-8", xml_declaration=True))


def git(*args):
    p = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else ""


def dirty_paths():
    """Paths from `git status --porcelain -z`. Not run through git(), whose .strip() would eat the
    leading space of a first line like " M path" and make the [3:] slice cut off its first character.
    -z also leaves paths with spaces or non-ASCII bytes unquoted. For renames/copies the entry is
    "XY NEW\0OLD\0"; both paths are listed."""
    p = subprocess.run(["git", "status", "--porcelain", "-z"], cwd=ROOT, capture_output=True)
    if p.returncode != 0:
        return []
    fields = p.stdout.decode("utf-8", "surrogateescape").split("\0")
    files, i = [], 0
    while i < len(fields):
        entry = fields[i]
        i += 1
        if len(entry) < 4:
            continue
        files.append(entry[3:])
        if entry[0] in "RC" or entry[1] in "RC":
            if i < len(fields) and fields[i]:
                files.append(fields[i])
            i += 1
    return files


def git_state():
    """SHA + dirty flag. Dirty = tracked changes or untracked (non-ignored) files in the tree."""
    files = dirty_paths()
    diff = subprocess.run(["git", "diff", "HEAD"], cwd=ROOT, capture_output=True).stdout
    return {"git": git("rev-parse", "--short", "HEAD"), "git_full": git("rev-parse", "HEAD"),
            "branch": git("branch", "--show-current"), "dirty": bool(files), "dirty_files": files[:50],
            "dirty_file_count": len(files),
            # hash of tracked-file changes only; untracked files are listed but not hashed
            "dirty_diff_sha256": hashlib.sha256(diff).hexdigest() if diff else None}


def runner_info():
    host = socket.gethostname()
    try:
        mid = hashlib.sha256(pathlib.Path("/etc/machine-id").read_bytes()).hexdigest()[:8]
    except OSError:
        mid = hashlib.sha256(host.encode()).hexdigest()[:8]
    return {"runner_host": host, "runner_id": os.environ.get("WCOS_RUNNER_ID") or f"{host}-{mid}",
            "runner": {"os": platform.platform(), "python": platform.python_version(),
                       "cpus": os.cpu_count(), "kvm": os.access("/dev/kvm", os.W_OK)}}


def sha256_file(path, cache, cache_file):
    st = path.stat()
    key = f"{path}|{st.st_size}|{int(st.st_mtime)}"
    if key in cache:
        return cache[key]
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8 << 20), b""):
            h.update(chunk)
    cache[key] = h.hexdigest()
    try:
        _write_json_atomic_0600(cache_file, cache)
    except (OSError, ValueError):
        pass
    return cache[key]


def image_hashes(executed, results_root):
    """sha256 of kernel/rootfs/initramfs images referenced by the tests that actually ran.
    Hashed after the run, so an initramfs rebuilt by the test is the one recorded."""
    refs = {}
    for t in executed:
        for m in IMAGE_RE.findall(t["cmd"]):
            refs.setdefault(m.rstrip(".,;)"), t["name"])
        for key, extra in IMPLICIT_IMAGES.items():
            if script_used(t["cmd"], key):
                for m in extra:
                    refs.setdefault(m, t["name"])
        for m in t.get("images", []):
            refs.setdefault(m, t["name"])
    cache_file = results_root / ".image-hash-cache.json"
    try:
        cache = json.loads(_read_regular_bytes(cache_file, MAX_CACHE_BYTES, label="image hash cache").decode("utf-8"))
    except (OSError, ValueError):
        cache = {}
    out = {}
    for rel in sorted(refs):
        p = ROOT / rel
        if p.is_file() and (IMAGE_NAME.search(p.name) or rel in {i for t in executed for i in t.get("images", [])}):
            real = p.resolve()
            out[rel] = {"sha256": sha256_file(real, cache, cache_file), "bytes": real.stat().st_size,
                        "resolved": str(real.relative_to(ROOT)) if real.is_relative_to(ROOT) else str(real),
                        "used_by": refs[rel]}
    return out


def build_artifacts(results_root):
    """sha256 of the standard bzImage, initramfs and rootfs, recorded in every local run, so any run
    can be tied to the exact images on disk when it finished. Missing files are recorded as missing.
    The hash cache (keyed by path, size, mtime) lives in the default results dir, so throw-away
    --results-dir runs do not re-hash a multi-GB rootfs."""
    shared = ROOT / "testing" / "results"
    cache_file = (shared if shared.is_dir() else results_root) / ".image-hash-cache.json"
    try:
        cache = json.loads(_read_regular_bytes(cache_file, MAX_CACHE_BYTES, label="image hash cache").decode("utf-8"))
    except (OSError, ValueError):
        cache = {}
    out = {}
    for kind, rel_path in BUILD_ARTIFACTS.items():
        p = ROOT / rel_path
        if not p.is_file():
            out[kind] = {"path": rel_path, "status": "missing"}
            continue
        real = p.resolve()
        st = real.stat()
        out[kind] = {"path": rel_path, "status": "present", "sha256": sha256_file(real, cache, cache_file),
                     "bytes": st.st_size,
                     "mtime": datetime.datetime.fromtimestamp(st.st_mtime).astimezone().isoformat(timespec="seconds")}
    return out


def select(suite_path, tags, only, exclude=frozenset()):
    raw_suite = _read_regular_bytes(suite_path, MAX_SUITE_BYTES, label="--suite")
    doc = tomllib.loads(raw_suite.decode("utf-8"))
    tests = doc.get("test", [])
    seen = set()
    for t in tests:
        for req in ("name", "cmd"):
            if req not in t:
                sys.exit(f"smoke: {suite_path}: a [[test]] is missing '{req}': {t}")
        tname = t["name"]
        if not isinstance(tname, str) or not tname.strip() or ".." in tname or _TEST_NAME_BAD_RE.search(tname):
            sys.exit(f"smoke: {suite_path}: unsafe test name {tname!r}")
        if tname in seen:
            sys.exit(f"smoke: {suite_path}: duplicate test name {tname!r}")
        seen.add(tname)
        if "timeout" in t:
            to = t["timeout"]
            if isinstance(to, bool) or not isinstance(to, (int, float)) or not math.isfinite(to) or not (1 <= to <= MAX_TIMEOUT_SECS):
                sys.exit(f"smoke: {suite_path}: {tname}: timeout must be in 1..{MAX_TIMEOUT_SECS}, got {to!r}")
        try:
            skip_exit_code(t)
            expected_failure(t)
        except ValueError as e:
            sys.exit(f"smoke: {suite_path}: {e}")
    want = None if "all" in tags else set(tags)
    return tests, [t for t in tests if (want is None or want & set(t.get("tags", []))) and only in t["name"]
            and not (exclude & set(t.get("tags", [])))]


def list_tests(all_tests, selected):
    sel = {t["name"] for t in selected}
    print(f"{'NAME':<36} {'TAGS':<26} {'TIMEOUT':>7}  NOTES")
    for t in selected:
        missing = [r for r in t.get("requires", []) if not shutil.which(r)]
        notes = ("would SKIP: missing " + ", ".join(missing)) if missing else ""
        if t.get("requires"):
            notes = (notes + "; " if notes else "") + "requires " + ",".join(t["requires"])
        ef = expected_failure(t)
        if ef is not None:
            notes = (notes + "; " if notes else "") + "expected failure: " + ef
        print(f"{t['name']:<36} {','.join(t.get('tags', [])):<26} {str(t.get('timeout', 120)) + 's':>7}  {notes}")
    print(f"smoke: {len(sel)} of {len(all_tests)} tests selected")


def new_run_dir(root, label="box"):
    _assert_writable_dir(root, label="results dir")
    root.mkdir(parents=True, exist_ok=True)
    while True:
        run_id = f"{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}-{label}-{secrets.token_hex(2)}"
        try:
            (root / run_id).mkdir(mode=0o700)  # exclusive: raises if it exists
            try:
                os.chmod(root / run_id, 0o700)
            except OSError:
                pass
            return run_id, root / run_id
        except FileExistsError:
            continue


def set_latest(root, run_id, link="latest"):
    """Point <root>/<link> at run_id. "latest" tracks local runs; imports use "latest-import", so an
    imported mini PC run never replaces the newest run made on this machine."""
    tmp = root / f".{link}-{os.getpid()}"
    if tmp.is_symlink() or tmp.exists():
        tmp.unlink()
    tmp.symlink_to(run_id)
    os.replace(tmp, root / link)  # atomic: readers never see a missing/half-updated link


def main():
    os.umask(0o077)
    ap = argparse.ArgumentParser()
    ap.add_argument("--tags", default="fast")
    ap.add_argument("--exclude-tags", default="", metavar="TAG,...",
                    help="drop tests that have any of these tags, after --tags selection "
                         "(e.g. --tags compat --exclude-tags needs-image, used by CI build-test)")
    ap.add_argument("--only", default="")
    ap.add_argument("--suite", default=str(ROOT / "testing/smoke/suite.toml"))
    ap.add_argument("--results-dir", default=str(ROOT / "testing/results"))
    ap.add_argument("--list", action="store_true", help="list selected tests and exit")
    ap.add_argument("--runner", default=None, metavar="NAME",
                    help="runner/machine label (default: $WCOS_RUNNER, else 'box' on Linux)")
    ap.add_argument("--require-non-root", action="store_true",
                    help="refuse to run as uid 0 or euid 0 (exit 2 before creating a run directory)")
    ap.add_argument("--strict-xpass", action="store_true",
                    help="exit 1 if a test marked expected_failure passes (XPASS); by default XPASS only warns")
    ap.add_argument("--import-log", action="append", default=[], metavar="PATH",
                    help="import mode: log produced on another machine (repeatable)")
    ap.add_argument("--entry", action="append", default=[], metavar="NAME",
                    help="import mode: exact suite entry name the log is judged against (repeatable)")
    ap.add_argument("--exit-code", action="append", default=[], type=int, metavar="N",
                    help="import mode: exit code the run reported on that machine (repeatable)")
    ap.add_argument("--machine-host", default=None, metavar="NAME",
                    help="import mode: machine.hostname of the machine that produced the logs "
                         "(default: the runner label)")
    a = ap.parse_args()
    importing = bool(a.import_log or a.entry or a.exit_code)
    if importing:
        if not (len(a.import_log) == len(a.entry) == len(a.exit_code)) or not a.import_log:
            ap.error("import mode needs the same number of --import-log, --entry and --exit-code "
                     f"(got {len(a.import_log)}, {len(a.entry)}, {len(a.exit_code)})")
        if a.list or a.only or a.require_non_root or a.strict_xpass or a.tags != "fast" and "--tags" in " ".join(sys.argv[1:]):
            ap.error("--tags/--only/--list/--require-non-root/--strict-xpass cannot be combined with import mode")
    elif a.machine_host is not None:
        ap.error("--machine-host is only valid with --import-log")
    if a.machine_host is not None:
        mh = a.machine_host
        if not mh.strip() or len(mh) > 255 or any(ord(ch) < 32 or ord(ch) == 127 for ch in mh):
            ap.error(f"invalid --machine-host: {mh!r}")
    for ec in a.exit_code:
        if not (0 <= ec <= 255):
            ap.error(f"--exit-code must be in 0..255, got {ec}")
    try:
        label = runner_label(a.runner)
        _assert_safe_path(a.suite, label="--suite", expect_file=True)
        _assert_safe_path(a.results_dir, label="--results-dir", allow_missing=True, expect_dir=True)
        for lp in a.import_log:
            _assert_safe_path(lp, label="--import-log", allow_missing=True, expect_file=True)
    except ValueError as e:
        ap.error(_scrub_pii(str(e)))  # exit 2
    tags = set(a.tags.split(","))
    exclude = {t for t in a.exclude_tags.split(",") if t}
    try:
        all_tests, tests = select(a.suite, tags, a.only, exclude)
    except (OSError, ValueError) as e:
        ap.error(_scrub_pii(str(e)))
    if a.list:
        list_tests(all_tests, tests)
        return 0
    if a.require_non_root:
        uid, euid, non_root = user_privs()
        if non_root is not True:
            print(f"smoke: refusing to run as root (uid={uid}, euid={euid}) with --require-non-root",
                  file=sys.stderr)
            return 2
    if a.only and not tests and not importing:
        print(f"smoke: ERROR: --only {a.only!r} matched 0 tests in {_scrub_pii(str(a.suite))}", file=sys.stderr)
        return 2
    results_root = pathlib.Path(a.results_dir).resolve()
    try:
        _assert_writable_dir(results_root, label="--results-dir")
        run_id, outdir = new_run_dir(results_root, label)
    except (OSError, ValueError) as e:
        print(f"smoke: ERROR: cannot create results directory under {_scrub_pii(str(results_root))}: {_scrub_pii(str(e))}", file=sys.stderr)
        return 2
    started = datetime.datetime.now().astimezone()
    results, warnings = [], []
    if importing:
        by_name = {t["name"]: t for t in all_tests}
        for e in a.entry:
            if e not in by_name:
                shutil.rmtree(outdir)
                sys.exit(f"smoke: --entry {e!r} is not a suite entry in {_scrub_pii(str(a.suite))}")
        tests = [by_name[e] for e in a.entry]
        used = set()
        for t, lp, ec in zip(tests, a.import_log, a.exit_code):
            r = import_one(t, lp, ec, label, outdir, used)
            results.append(r)
            print(f"{r['status'].upper():5} {r['name']:<36} {r['seconds']:7.2f}s  {r['reason']}", flush=True)
            for w in r["warnings"]:
                print(f"WARN  {r['name']}: {w}", flush=True)
                warnings.append(f"{r['name']}: {w}")
        executed = []  # images live on the machine that ran the test; nothing hashed here
    else:
        for t in tests:
            r = run_test(t, outdir)
            results.append(r)
            print(f"{r['status'].upper():5} {r['name']:<36} {r['seconds']:7.2f}s  {r['reason']}", flush=True)
        executed = [t for t, r in zip(tests, results) if r["status"] != "skip"]
    counts = {s: sum(r["status"] == s for r in results)
              for s in ("pass", "fail", "skip", "timeout", "xfail", "xpass")}
    meta = {"run_id": run_id, "started": started.isoformat(timespec="seconds"), **git_state(), **runner_info(),
            "runner_label": label, "machine": machine_info(label), "mode": "import" if importing else "run"}
    if importing:
        m = meta["machine"]
        accels = sorted({r["wcos_run"]["accel"] for r in results
                         if r.get("wcos_run") and r["wcos_run"].get("accel")})
        m.pop("qemu_accel_conflict", None)  # import mode labels from the logs' WCOS-RUN accel
        m.update(source="import", hostname=a.machine_host or label, platform=None, os=None, os_release=None,
                 arch=None, cpu_model=None, cpus=None, uid=None, euid=None, non_root=None,
                 imported_on=socket.gethostname(),
                 qemu_accel=accels[0] if len(accels) == 1 else ("unknown" if not accels else "mixed"),
                 qemu_accel_source="log" if accels else "none")
    else:
        meta["machine"]["source"] = "local"
        conflict = meta["machine"].get("qemu_accel_conflict")
        if conflict:
            msg = (f"smoke: WARNING: WCOS_QEMU_ACCEL={conflict['WCOS_QEMU_ACCEL']} and "
                   f"QEMU_ACCEL={conflict['QEMU_ACCEL']} disagree; labelling accel "
                   f"{conflict['labelled']} from QEMU_ACCEL, because the kernel UEFI scripts "
                   f"(run-uefi-qemu.sh) boot with QEMU_ACCEL={conflict['QEMU_ACCEL']}")
            print(msg, file=sys.stderr, flush=True)
            warnings.append(msg)
    suite_bytes = _read_regular_bytes(a.suite, MAX_SUITE_BYTES, label="--suite")
    rel = lambda p: os.path.relpath(p, ROOT) if str(p).startswith(str(ROOT)) else str(p)
    if importing:
        rerun = ["python3", "testing/smoke/smoke.py"]
        for lp, e, ec in zip(a.import_log, a.entry, a.exit_code):
            rerun += ["--import-log", lp, "--entry", e, "--exit-code", str(ec)]
        rerun += ["--runner", label] + (["--machine-host", a.machine_host] if a.machine_host else [])
    else:
        rerun = ["python3", "testing/smoke/smoke.py", "--tags", a.tags] + (["--only", a.only] if a.only else []) \
            + ["--runner", label] + (["--require-non-root"] if a.require_non_root else []) \
        + ([] if pathlib.Path(a.suite).resolve() == ROOT / "testing/smoke/suite.toml" else ["--suite", rel(a.suite)])
    summary = {"schema": 3, "tags": sorted({tg for t in tests for tg in t.get("tags", [])}) if importing
               else sorted(tags), "only": a.only, **meta,
               "finished": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
               "suite": rel(pathlib.Path(a.suite).resolve()), "suite_sha256": hashlib.sha256(suite_bytes).hexdigest(),
               "images": image_hashes(executed, results_root),
               "build_artifacts": {} if importing else build_artifacts(results_root), "rerun": " ".join(rerun),
               "counts": counts, "results": results,
               "accel_mixed_tests": [r["name"] for r in results if r.get("accel") == "mixed"]}
    if importing:
        summary["warnings"] = warnings
        summary["imports"] = [{"entry": r["name"], "source_log": r["source_log"],
                               "source_log_sha256": r["source_log_sha256"], "copied_log": r["copied_log"],
                               "exit_code_arg": r["exit"], "wcos_run": r["wcos_run"]} for r in results]
    add_wine_per_app(results, outdir)
    _write_json_atomic_0600(outdir / "summary.json", summary, indent=2)
    write_junit(results, outdir / "junit.xml", meta, strict_xpass=a.strict_xpass)
    set_latest(results_root, run_id, "latest-import" if importing else "latest")
    c = counts
    extra = f", {c['timeout']} timed out" if c["timeout"] else ""
    # unchanged line when no entry uses expected_failure; xfail/xpass counts only appear when non-zero
    extra += f", {c['xfail']} xfail" if c["xfail"] else ""
    extra += f", {c['xpass']} xpass" if c["xpass"] else ""
    print(f"smoke: {c['pass']} passed, {c['fail']} failed, {c['skip']} skipped{extra}  -> {rel(outdir)}"
          f"  [runner {label}, accel {meta['machine']['qemu_accel']}]")
    xp = [r["name"] for r in results if r["status"] == "xpass"]
    if xp:
        print("smoke: " + ("ERROR" if a.strict_xpass else "WARNING")
              + ": XPASS (marked expected_failure but passed; check whether the marker can be removed): "
              + ", ".join(xp))
    if summary["accel_mixed_tests"]:
        print("smoke: WARNING: mixed accel (more than one accel= value in one test's output) in: "
              + ", ".join(summary["accel_mixed_tests"]))
    return 1 if (c["fail"] or c["timeout"] or (a.strict_xpass and c["xpass"])) else 0


if __name__ == "__main__":
    sys.exit(main())
