#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Measurement harness for the ADR-0003 toolkit spike (shell/spike/RUBRIC.md section 5).

Starts labwc with the wlroots headless backend in a private XDG_RUNTIME_DIR, with its own
D-Bus session and AT-SPI bus, runs each prototype, takes grim screenshots and writes raw JSON
to the git-ignored shell/spike/results/<run-id>/.

    python3 shell/spike/harness/spike_harness.py --candidates gtk,qt --startup-runs 20
    python3 shell/spike/harness/spike_harness.py --score shell/spike/results/<run-id>

Only the Python standard library is used (plus dbus/pyatspi for the AT-SPI check, optional).
"""
from __future__ import annotations

import argparse
import datetime
import errno
import glob
import json
import math
import os
import re
import secrets
import shutil
import signal
import stat
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SPIKE = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import scoring  # noqa: E402

BINARIES = {
    "gtk": os.path.join(SPIKE, "gtk", "spike-gtk"),
    "qt": os.environ.get("WCOS_SPIKE_QT_BIN", os.path.join(SPIKE, "qt", "spike-build", "spike-qt")),
    # Rust rewrite of the GTK 4 prototype (ADR-0003 follow-up, step 1). Not a rubric candidate.
}
CLOCK_MONO = time.CLOCK_MONOTONIC
MAX_PATH_BYTES = 4096
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_LOG_BYTES = 16 * 1024 * 1024
MAX_STARTUP_RUNS = 200
MAX_REPEATS = 50
MAX_IDLE_SECONDS = 3600.0
MAX_SCROLL_SECONDS = 300.0
MAX_SEARCH_SCRIPT_BYTES = 256
_VIRTUAL_FS_PREFIXES = ("/dev", "/proc", "/sys")


_PII_PATH_RE = re.compile(r"(?:[A-Za-z]:\\Users\\[^\\\s'\":,)]+|[/\\]root(?:[/\\][^\s'\":,;)\]]*|(?![A-Za-z0-9_-]))|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'\":,)]+)", re.IGNORECASE)


def _scrub_pii(text: str) -> str:
    raw = str(text)
    if "%" not in raw and "&" not in raw:
        return _PII_PATH_RE.sub("<user-path>", raw)
    cur = raw
    orig_starts = list(range(len(raw) + 1))
    for _ in range(4):
        if "%" not in cur and "&" not in cur:
            break
        decoded_chars = []
        step_starts = []
        changed = False
        i = 0
        n = len(cur)
        while i < n:
            if cur[i] == "%" and i + 5 < n:
                u6 = cur[i : i + 6].lower()
                if u6 == "%u005c":
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
                if u6 == "%u002f":
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
            if cur[i] == "&":
                e5 = cur[i : i + 5].lower()
                if e5 == "&#92;":
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 5
                    changed = True
                    continue
                if e5 in ("&#47;", "&sol;"):
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 5
                    changed = True
                    continue
                e6 = cur[i : i + 6].lower()
                if e6 in ("&#x5c;", "&bsol;"):
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
                if e6 == "&#x2f;":
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
            if i + 2 < n and cur[i] == "%":
                hex_pair = cur[i + 1 : i + 3]
                if all(ch in "0123456789abcdefABCDEF" for ch in hex_pair):
                    byte_val = int(hex_pair, 16)
                    if 0x20 <= byte_val < 0x7F:
                        decoded_chars.append(chr(byte_val))
                        step_starts.append(i)
                        i += 3
                        changed = True
                        continue
            decoded_chars.append(cur[i])
            step_starts.append(i)
            i += 1
        if not changed:
            break
        step_starts.append(n)
        cur = "".join(decoded_chars)
        orig_starts = [orig_starts[idx] for idx in step_starts]
    matches = list(_PII_PATH_RE.finditer(cur))
    if not matches:
        return raw
    out = []
    cursor = 0
    for m in matches:
        o_start = orig_starts[m.start()]
        o_end = orig_starts[m.end()]
        if o_start < cursor:
            continue
        out.append(raw[cursor:o_start])
        out.append("<user-path>")
        cursor = o_end
    out.append(raw[cursor:])
    return "".join(out)


def _assert_writable_dir(path: str, label: str = "output directory") -> None:
    """Fail closed before creating dirs/temp files if target or nearest existing parent is read-only."""
    probe = os.path.abspath(path)
    while True:
        try:
            st = os.lstat(probe)
            break
        except NotADirectoryError as exc:
            raise ValueError(f"{label} traverses a non-directory path: {_scrub_pii(path)}") from exc
        except FileNotFoundError:
            parent = os.path.dirname(probe)
            if parent == probe:
                raise PermissionError(f"{label} parent does not exist: {_scrub_pii(path)}")
            probe = parent
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{label} is not a writable directory: {_scrub_pii(path)}")
    if (stat.S_IMODE(st.st_mode) & 0o222) == 0:
        raise PermissionError(f"{label} is read-only: {_scrub_pii(path)}")
    if hasattr(os, "statvfs"):
        try:
            vfs = os.statvfs(probe)
            st_rdonly = getattr(os, "ST_RDONLY", 1)
            if bool(getattr(vfs, "f_flag", 0) & st_rdonly):
                raise PermissionError(f"{label} filesystem is read-only: {_scrub_pii(path)}")
        except OSError:
            pass


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS, errno.EINVAL):
            raise

def _best_effort_chmod(path: str, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS, errno.EINVAL):
            raise



def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _is_virtual_fs_path(path: str) -> bool:
    norm = os.path.normpath(path)
    return any(norm == pfx or norm.startswith(pfx + "/") for pfx in _VIRTUAL_FS_PREFIXES)


def _has_symlink_component(path: str) -> bool:
    norm = os.path.normpath(path)
    if norm in ("", "."):
        return False
    cur = "/" if norm.startswith("/") else ""
    parts = [seg for seg in norm.split("/") if seg]
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part) if cur else part
        try:
            st = os.lstat(cur)
        except NotADirectoryError:
            return True
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode):
            return True
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            return True
    return False


def _validate_safe_path(raw: str, label: str, *, expect_dir: bool | None = None) -> str:
    if not isinstance(raw, str) or not raw or not raw.strip():
        raise ValueError(f"{label} must not be empty")
    if len(raw.encode("utf-8", errors="surrogateescape")) > MAX_PATH_BYTES:
        raise ValueError(f"{label} exceeds {MAX_PATH_BYTES} bytes")
    if _has_control_chars(raw):
        raise ValueError(f"{label} contains forbidden control characters")
    if ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label} must not contain '..' traversal")
    if _is_virtual_fs_path(raw):
        raise ValueError(f"{label} must not target /dev, /proc, or /sys")
    if _has_symlink_component(raw):
        raise ValueError(f"{label} must not be or traverse a symlink")
    try:
        st = os.lstat(raw)
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{label} traverses a non-directory path") from exc
    if st is not None:
        if expect_dir is True and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"{label} exists and is not a directory")
        if expect_dir is False and not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} exists and is not a regular file")
    return raw


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_non_finite(token: str) -> None:
    raise ValueError(f"non-finite JSON constant not allowed: {token!r}")


def _strict_json_loads(raw_text: str):
    return json.loads(
        raw_text,
        object_pairs_hook=_no_duplicate_keys,
        parse_constant=_reject_non_finite,
    )


def _read_regular_text(path: str, max_bytes: int = MAX_JSON_BYTES) -> str:
    safe_path = _validate_safe_path(path, "file path", expect_dir=False)
    flags = os.O_RDONLY
    for attr in ("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC", "O_NOCTTY"):
        flags |= getattr(os, attr, 0)
    fd = os.open(safe_path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {_scrub_pii(safe_path)}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"unreadable file: {_scrub_pii(safe_path)}")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes: {_scrub_pii(safe_path)}")
        chunks = []
        total = 0
        with os.fdopen(fd, "rb", closefd=False) as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"file exceeds {max_bytes} bytes: {_scrub_pii(safe_path)}")
                chunks.append(chunk)
        return b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)


def _write_json_atomic(path: str, obj) -> None:
    safe_path = _validate_safe_path(path, "output JSON path", expect_dir=False)
    parent = os.path.dirname(safe_path) or "."
    _validate_safe_path(parent, "output parent directory", expect_dir=True)
    _assert_writable_dir(parent, "output parent directory")
    os.makedirs(parent, mode=0o700, exist_ok=True)
    payload = (json.dumps(obj, indent=1, allow_nan=False) + "\n").encode("utf-8")
    tmp = os.path.join(parent, f".{os.path.basename(safe_path)}.tmp.{os.getpid()}.{secrets.token_hex(6)}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    for attr in ("O_NOFOLLOW", "O_CLOEXEC", "O_NOCTTY"):
        flags |= getattr(os, attr, 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write")
            written += n
        _best_effort_fchmod(fd, 0o600)
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(tmp, safe_path)


def now_ns() -> int:
    return time.clock_gettime_ns(CLOCK_MONO)


def loadavg() -> float:
    return os.getloadavg()[0]


def heavy_jobs() -> list:
    """Other heavy jobs on the box (QEMU guests, kernel/image builds, test suites)."""
    out = []
    try:
        ps = subprocess.run(["ps", "-eo", "pid,args"], capture_output=True, text=True, timeout=15).stdout
    except (OSError, subprocess.SubprocessError):
        return out
    for line in ps.splitlines()[1:]:
        if re.search(r"qemu-system|make (smoke-all|test-ci|kernel|check)|cargo (build|test|check|clippy)|"
                    r"smoke\.py|(^|[\/ ])(rustc|cc1|cc1plus)( |$)|(^|[\/ ])(cc|gcc|clang|cmake|ninja)( |$)", line) \
                and "spike_harness" not in line:
            out.append(line.strip()[:160])
    return out


class Session:
    """Headless labwc + dbus session in a temporary runtime dir."""

    def __init__(self, scale: float = 1.0, size=(1280, 800)):
        self.scale = scale
        self.size = size
        self.procs = []
        self.tmp = tempfile.mkdtemp(prefix="wcos-spike-")
        _best_effort_chmod(self.tmp, 0o700)

    def __enter__(self):
        self.dbus = None
        env = dict(os.environ)
        # Own session bus so AT-SPI registration is isolated from the host.
        try:
            p = subprocess.run(["dbus-daemon", "--session", "--fork", "--print-address=1",
                                "--print-pid=1"], capture_output=True, text=True, timeout=10)
            addr, pid = p.stdout.split()
            self.dbus = (addr, int(pid))
            env["DBUS_SESSION_BUS_ADDRESS"] = addr
        except Exception as e:  # noqa: BLE001
            print("dbus session not started:", _scrub_pii(e), file=sys.stderr)
        env.update({"XDG_RUNTIME_DIR": self.tmp, "WLR_BACKENDS": "headless",
                    "WLR_LIBINPUT_NO_DEVICES": "1", "WLR_RENDERER": "pixman"})
        env.pop("WAYLAND_DISPLAY", None)
        env.pop("DISPLAY", None)
        cfg = os.path.join(self.tmp, "labwc")
        os.makedirs(cfg, mode=0o700, exist_ok=True)
        self.labwc_log = open(os.path.join(self.tmp, "labwc.log"), "w")
        self.labwc = subprocess.Popen(["labwc", "-C", cfg], env=env, stdout=self.labwc_log,
                                      stderr=subprocess.STDOUT)
        self.env = env
        deadline = time.time() + 10
        sock = None
        while time.time() < deadline:
            socks = [s for s in glob.glob(os.path.join(self.tmp, "wayland-*")) if not s.endswith(".lock")]
            if socks:
                sock = os.path.basename(socks[0])
                break
            time.sleep(0.05)
        if not sock:
            raise RuntimeError("labwc did not create a Wayland socket")
        env["WAYLAND_DISPLAY"] = sock
        time.sleep(0.3)
        w, h = self.size
        subprocess.run(["wlr-randr", "--output", "HEADLESS-1", "--custom-mode", f"{w}x{h}@60Hz"],
                       env=env, capture_output=True, timeout=15)
        if self.scale != 1.0:
            subprocess.run(["wlr-randr", "--output", "HEADLESS-1", "--scale", str(self.scale)],
                           env=env, capture_output=True, timeout=15)
        time.sleep(0.3)
        # AT-SPI bus
        launcher = "/usr/libexec/at-spi-bus-launcher"
        if os.path.exists(launcher) and self.dbus:
            self.atspi = subprocess.Popen([launcher, "--launch-immediately"], env=env,
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.5)
        else:
            self.atspi = None
        return self

    def __exit__(self, *a):
        for p in (getattr(self, "atspi", None), self.labwc):
            if p and p.poll() is None:
                p.terminate()
                try:
                    p.wait(3)
                except subprocess.TimeoutExpired:
                    p.kill()
        if self.dbus:
            try:
                os.kill(self.dbus[1], signal.SIGTERM)
            except OSError:
                pass
        self.labwc_log.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def client_env(self, **extra) -> dict:
        env = dict(self.env)
        env.update({k: str(v) for k, v in extra.items() if v is not None})
        return env

    def screenshot(self, path: str) -> bool:
        r = subprocess.run(["grim", path], env=self.env, capture_output=True, timeout=30)
        return r.returncode == 0


def proc_mem_kib(pid: int) -> dict:
    res = {"rss_kib": None, "pss_kib": None}
    try:
        with open(f"/proc/{pid}/smaps_rollup") as f:
            for line in f:
                if line.startswith("Rss:"):
                    res["rss_kib"] = int(line.split()[1])
                elif line.startswith("Pss:"):
                    res["pss_kib"] = int(line.split()[1])
    except OSError:
        pass
    if res["rss_kib"] is None:
        try:
            with open(f"/proc/{pid}/status") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        res["rss_kib"] = int(line.split()[1])
        except OSError:
            pass
    return res


def children(pid: int) -> list:
    kids = []
    for d in glob.glob("/proc/[0-9]*"):
        try:
            with open(os.path.join(d, "stat")) as f:
                parts = f.read().rsplit(")", 1)[1].split()
            if int(parts[1]) == pid:
                kids.append(int(os.path.basename(d)))
        except (OSError, IndexError, ValueError):
            continue
    return kids


def tree_mem_kib(pid: int) -> dict:
    total = {"rss_kib": 0, "pss_kib": 0}
    for p in [pid] + children(pid):
        m = proc_mem_kib(p)
        for k in total:
            total[k] += m[k] or 0
    return total


CLK_TCK = os.sysconf("SC_CLK_TCK")


def cpu_ticks(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/stat") as f:
            parts = f.read().rsplit(")", 1)[1].split()
        return int(parts[11]) + int(parts[12])
    except (OSError, IndexError, ValueError):
        return None


def ip_sockets(pid: int) -> list:
    """IP sockets held by pid and its children (gate G5)."""
    found = []
    for p in [pid] + children(pid):
        try:
            for fd in glob.glob(f"/proc/{p}/fd/*"):
                tgt = os.readlink(fd)
                if tgt.startswith("socket:"):
                    ino = tgt[8:-1]
                    for table in ("tcp", "tcp6", "udp", "udp6"):
                        try:
                            with open(f"/proc/{p}/net/{table}") as f:
                                for line in f.readlines()[1:]:
                                    cols = line.split()
                                    if len(cols) > 9 and cols[9] == ino:
                                        found.append({"pid": p, "table": table, "local": cols[1],
                                                      "remote": cols[2]})
                        except OSError:
                            pass
        except OSError:
            pass
    return found


def read_lines(path: str) -> list:
    try:
        return _read_regular_text(path, max_bytes=MAX_LOG_BYTES).splitlines()
    except (OSError, ValueError):
        return []


def wait_ready(out_path: str, timeout=15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        for line in read_lines(out_path):
            if line.startswith("SPIKE_READY "):
                return int(line.split()[1])
        time.sleep(0.002)
    return None


def stop(p: subprocess.Popen):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def run_startup(sess: Session, cand: str, binary: str, outdir: str, n: int) -> list:
    runs = []
    for i in range(n):
        out = os.path.join(outdir, f"{cand}-startup-{i:02d}.log")
        load = loadavg()
        with open(out, "w") as fo:
            t0 = now_ns()
            p = subprocess.Popen([binary], env=sess.client_env(WCOS_SPIKE_TIME="09:41"),
                                 stdout=fo, stderr=subprocess.STDOUT)
            ready = wait_ready(out)
            ms = (ready - t0) / 1e6 if ready else None
            time.sleep(0.3)
            stop(p)
        runs.append({"i": i, "startup_ms": ms, "load1": load})
    return runs


def run_memory_idle(sess: Session, cand: str, binary: str, outdir: str, idle_s: float) -> dict:
    out = os.path.join(outdir, f"{cand}-mem.log")
    load = loadavg()
    with open(out, "w") as fo:
        p = subprocess.Popen([binary], env=sess.client_env(WCOS_SPIKE_TIME="09:41"),
                             stdout=fo, stderr=subprocess.STDOUT)
        wait_ready(out)
        time.sleep(10)
        mem = tree_mem_kib(p.pid)
        c0 = cpu_ticks(p.pid)
        t0 = time.monotonic()
        time.sleep(idle_s)
        c1 = cpu_ticks(p.pid)
        dt = time.monotonic() - t0
        socks = ip_sockets(p.pid)
        shot = os.path.join(outdir, f"{cand}-bar.png")
        sess.screenshot(shot)
        stop(p)
    cpu_pct = None
    if c0 is not None and c1 is not None and dt > 0:
        cpu_pct = (c1 - c0) / CLK_TCK / dt * 100.0
    return {"pss_mib": mem["pss_kib"] / 1024.0, "rss_mib": mem["rss_kib"] / 1024.0,
            "idle_cpu_pct": cpu_pct, "idle_seconds": dt, "ip_sockets": socks, "load1": load,
            "screenshot": os.path.relpath(shot, SPIKE)}


def run_open(sess: Session, cand: str, binary: str, outdir: str, extra: dict, suffix: str,
             wait=2.5) -> dict:
    out = os.path.join(outdir, f"{cand}-{suffix}.log")
    load = loadavg()
    with open(out, "w") as fo:
        p = subprocess.Popen([binary], env=sess.client_env(WCOS_SPIKE_TIME="09:41",
                                                           WCOS_SPIKE_OPEN="1", **extra),
                             stdout=fo, stderr=subprocess.STDOUT)
        wait_ready(out)
        time.sleep(wait)
        shot = os.path.join(outdir, f"{cand}-{suffix}.png")
        ok = sess.screenshot(shot)
        lines = read_lines(out)
        stop(p)
    frames = [float(l.split()[1]) for l in lines if l.startswith("SPIKE_FRAME_INTERVAL_MS ")]
    search = [float(l.split()[1]) for l in lines if l.startswith("SPIKE_SEARCH_FRAME_MS ")]
    return {"screenshot": os.path.relpath(shot, SPIKE) if ok else None, "frames_ms": frames,
            "search_ms": search, "load1": load}


def run_wayland_debug(sess: Session, cand: str, binary: str, outdir: str) -> dict:
    out = os.path.join(outdir, f"{cand}-wayland-debug.log")
    with open(out, "w") as fo:
        p = subprocess.Popen([binary], env=sess.client_env(WCOS_SPIKE_TIME="09:41", WAYLAND_DEBUG="1",
                                                           WCOS_SPIKE_OPEN="1"),
                             stdout=fo, stderr=subprocess.STDOUT)
        time.sleep(2.5)
        stop(p)
    log = "\n".join(read_lines(out))
    ti = [l for l in log.splitlines() if "zwp_text_input_v3#" in l and " -> " in l]
    return {"text_input_requests": ti[:20],
            "get_layer_surface": "zwlr_layer_shell_v1#" in log and ".get_layer_surface(" in log,
            "set_exclusive_zone_48": bool(re.search(r"set_exclusive_zone\(48\)", log)),
            "set_anchor": [int(x) for x in re.findall(r"zwlr_layer_surface_v1#\d+\.set_anchor\((\d+)\)", log)],
            "text_input_v3_bound": "zwp_text_input_manager_v3" in log and ".get_text_input(" in log,
            "text_input_enable": any(".enable()" in l for l in ti),
            "foreign_toplevel_bound": "zwlr_foreign_toplevel_manager_v1" in log and
                                      re.search(r"bind\(\d+, \"zwlr_foreign_toplevel_manager_v1\"", log) is not None,
            "log": os.path.relpath(out, SPIKE)}


# zwlr_layer_surface_v1 anchor bits: top 1, bottom 2, left 4, right 8.
# edge: (bar anchors, exclusive zone, popup anchors)
EDGES = {"bottom": (2 | 4 | 8, 48, 2 | 4), "top": (1 | 4 | 8, 48, 1 | 4),
         "left": (1 | 2 | 4, 160, 1 | 4), "right": (1 | 2 | 8, 160, 1 | 8)}


def check_edge_log(edge: str, log: str) -> dict:
    """Gate G6, protocol half: anchors and exclusive zone requested for this edge."""
    bar, zone, popup = EDGES[edge]
    anchors = [int(x) for x in re.findall(r"zwlr_layer_surface_v1#\d+\.set_anchor\((\d+)\)", log)]
    zones = [int(x) for x in re.findall(r"zwlr_layer_surface_v1#\d+\.set_exclusive_zone\((-?\d+)\)", log)]
    return {"anchors": anchors, "zones": zones,
            "ok": bar in anchors and popup in anchors and zone in zones}


def run_edges(cand: str, binary: str, outdir: str) -> dict:
    res = {}
    for edge in EDGES:
        with Session() as sess:
            shot = run_open(sess, cand, binary, outdir,
                            {"WCOS_SPIKE_EDGE": edge, "WAYLAND_DEBUG": "1"}, f"edge-{edge}")
        log = "\n".join(read_lines(os.path.join(outdir, f"{cand}-edge-{edge}.log")))
        res[edge] = dict(check_edge_log(edge, log), screenshot=shot["screenshot"])
    return res


def run_search(sess: Session, cand: str, binary: str, outdir: str, script: str) -> dict:
    """Type a fixed script into the search field with wtype and collect per-keystroke latency."""
    out = os.path.join(outdir, f"{cand}-search.log")
    load = loadavg()
    with open(out, "w") as fo:
        p = subprocess.Popen([binary], env=sess.client_env(WCOS_SPIKE_TIME="09:41", WCOS_SPIKE_OPEN="1"),
                             stdout=fo, stderr=subprocess.STDOUT)
        wait_ready(out)
        time.sleep(1.5)
        typed = []
        for ch in script:
            subprocess.run(["wtype", "-s", "50", ch], env=sess.client_env(), capture_output=True, timeout=15)
            typed.append(ch)
            time.sleep(0.4)
        time.sleep(0.5)
        shot = os.path.join(outdir, f"{cand}-search.png")
        sess.screenshot(shot)
        lines = read_lines(out)
        stop(p)
    search = [float(l.split()[1]) for l in lines if l.startswith("SPIKE_SEARCH_FRAME_MS ")]
    return {"typed": "".join(typed), "search_ms": search, "load1": load,
            "screenshot": os.path.relpath(shot, SPIKE)}


ATSPI_DUMP = r'''
import json, sys
import pyatspi
pid = int(sys.argv[1])
res = {"apps": [], "nodes": []}
desktop = pyatspi.Registry.getDesktop(0)
def walk(node, depth):
    if depth > 25:
        return
    try:
        res["nodes"].append({"role": node.getRoleName(), "name": node.name or "", "depth": depth})
    except Exception:
        return
    try:
        n = node.childCount
    except Exception:
        return
    for i in range(n):
        try:
            c = node.getChildAtIndex(i)
        except Exception:
            continue
        if c is not None:
            walk(c, depth + 1)
for i in range(desktop.childCount):
    app = desktop.getChildAtIndex(i)
    try:
        apid = app.get_process_id()
    except Exception:
        apid = None
    res["apps"].append({"name": app.name, "pid": apid})
    if apid == pid:
        walk(app, 0)
print(json.dumps(res))
'''


def run_atspi(sess: Session, cand: str, binary: str, outdir: str) -> dict:
    out = os.path.join(outdir, f"{cand}-atspi-client.log")
    with open(out, "w") as fo:
        env = sess.client_env(WCOS_SPIKE_TIME="09:41", WCOS_SPIKE_OPEN="1")
        if cand == "qt":
            env["QT_LINUX_ACCESSIBILITY_ALWAYS_ON"] = "1"
        p = subprocess.Popen([binary], env=env, stdout=fo, stderr=subprocess.STDOUT)
        wait_ready(out)
        time.sleep(3)
        try:
            r = subprocess.run([sys.executable, "-c", ATSPI_DUMP, str(p.pid)], env=sess.client_env(),
                               capture_output=True, text=True, timeout=30)
            data = _strict_json_loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else \
                {"error": _scrub_pii((r.stderr or "no output")[-400:])}
        except Exception as e:  # noqa: BLE001
            data = {"error": str(e)}
        stop(p)
    _write_json_atomic(os.path.join(outdir, f"{cand}-atspi.json"), data)
    return data


def measure_candidate(cand: str, binary: str, outdir: str, args) -> dict:
    res = {"candidate": cand, "binary": binary, "binary_bytes": os.path.getsize(binary),
           "started": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
           "load1_start": loadavg(), "heavy_jobs_at_start": heavy_jobs()}
    with Session() as sess:
        res["startup"] = run_startup(sess, cand, binary, outdir, args.startup_runs)
        res["mem_idle"] = [run_memory_idle(sess, cand, binary, outdir, args.idle_seconds)
                           for _ in range(args.repeats)]
        res["open"] = [run_open(sess, cand, binary, outdir, {}, "open") for _ in range(args.repeats)]
        res["scroll"] = [run_open(sess, cand, binary, outdir, {"WCOS_SPIKE_SCROLL": "1"},
                                  f"scroll{i}", wait=args.scroll_seconds) for i in range(args.repeats)]
        res["search"] = [run_search(sess, cand, binary, outdir, args.search_script)
                         for _ in range(args.repeats)]
        res["rtl"] = run_open(sess, cand, binary, outdir, {"WCOS_SPIKE_RTL": "1"}, "rtl")
        res["wayland_debug"] = run_wayland_debug(sess, cand, binary, outdir)
        res["atspi"] = run_atspi(sess, cand, binary, outdir)
    scales = {}
    for label, sc in (("100", 1.0), ("150", 1.5), ("200", 2.0)):
        with Session(scale=sc) as sess:
            scales[label] = run_open(sess, cand, binary, outdir, {}, f"scale{label}")
            r = subprocess.run(["wlr-randr"], env=sess.env, capture_output=True, text=True, timeout=15).stdout
            scales[label]["output"] = r.strip()
    res["scales"] = scales
    res["edges"] = run_edges(cand, binary, outdir)
    res["load1_end"] = loadavg()
    res["heavy_jobs_at_end"] = heavy_jobs()
    res["non_final"] = bool(res["heavy_jobs_at_start"] or res["heavy_jobs_at_end"])
    return res


def _validate_cli_args(args) -> list[str]:
    if args.score is not None:
        _validate_safe_path(args.score, "--score", expect_dir=True)
        if not os.path.isdir(args.score):
            raise ValueError("--score directory does not exist")
    if args.manual is not None:
        _validate_safe_path(args.manual, "--manual", expect_dir=False)
    if args.out is not None:
        _validate_safe_path(args.out, "--out", expect_dir=True)
    if not isinstance(args.candidates, str) or not args.candidates.strip() or _has_control_chars(args.candidates):
        raise ValueError("--candidates must be a non-empty comma-separated list")
    cands = [c.strip() for c in args.candidates.split(",") if c.strip()]
    if not cands:
        raise ValueError("--candidates must select at least one candidate")
    for cand in cands:
        if cand not in BINARIES:
            raise ValueError(f"unknown candidate: {cand!r}")
    if args.startup_runs < 1 or args.startup_runs > MAX_STARTUP_RUNS:
        raise ValueError(f"--startup-runs must be between 1 and {MAX_STARTUP_RUNS}")
    if args.repeats < 1 or args.repeats > MAX_REPEATS:
        raise ValueError(f"--repeats must be between 1 and {MAX_REPEATS}")
    if not math.isfinite(args.idle_seconds) or args.idle_seconds <= 0.0 or args.idle_seconds > MAX_IDLE_SECONDS:
        raise ValueError(f"--idle-seconds must be finite and in (0, {MAX_IDLE_SECONDS}]")
    if not math.isfinite(args.scroll_seconds) or args.scroll_seconds <= 0.0 or args.scroll_seconds > MAX_SCROLL_SECONDS:
        raise ValueError(f"--scroll-seconds must be finite and in (0, {MAX_SCROLL_SECONDS}]")
    if (
        not isinstance(args.search_script, str)
        or not args.search_script
        or len(args.search_script.encode("utf-8", errors="surrogateescape")) > MAX_SEARCH_SCRIPT_BYTES
        or _has_control_chars(args.search_script)
    ):
        raise ValueError(f"--search-script must be non-empty, <= {MAX_SEARCH_SCRIPT_BYTES} bytes, with no control characters")
    return cands


def main():
    os.umask(0o077)
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidates", default="gtk,qt")
    ap.add_argument("--startup-runs", type=int, default=20)
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--idle-seconds", type=float, default=30)
    ap.add_argument("--scroll-seconds", type=float, default=7)
    ap.add_argument("--search-script", default="app 0005 fjo")
    ap.add_argument("--edges", action="store_true", help="only run the four-edge gate G6 (not timed)")
    ap.add_argument("--out", default=None)
    ap.add_argument("--score", default=None, help="score an existing results directory")
    ap.add_argument("--manual", default=os.path.join(HERE, "manual_scores.json"))
    args = ap.parse_args()
    try:
        cands = _validate_cli_args(args)
    except (OSError, ValueError) as exc:
        print(f"error: {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2
    if args.score is not None:
        try:
            return score_dir(args.score, args.manual)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f"error: {_scrub_pii(str(exc))}", file=sys.stderr)
            return 2
    run_id = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    outdir = args.out or os.path.join(SPIKE, "results", run_id)
    try:
        _validate_safe_path(outdir, "--out", expect_dir=True)
        _assert_writable_dir(outdir, "--out")
        os.makedirs(outdir, mode=0o700, exist_ok=True)
    except (OSError, ValueError) as exc:
        print(f"error: {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2
    for cand in cands:
        binary = BINARIES[cand]
        if not os.path.exists(binary):
            print(f"{cand}: binary missing at {_scrub_pii(binary)}; skipped", file=sys.stderr)
            continue
        print(f"== {cand} (load {loadavg():.2f})", flush=True)
        if args.edges:
            edges = run_edges(cand, binary, outdir)
            _write_json_atomic(os.path.join(outdir, f"{cand}-edges.json"), edges)
            for edge, r in edges.items():
                print(f"   {edge}: protocol {'ok' if r['ok'] else 'FAIL'} anchors={r['anchors']} zones={r['zones']}")
            continue
        res = measure_candidate(cand, binary, outdir, args)
        _write_json_atomic(os.path.join(outdir, f"{cand}.json"), res)
        print(f"   done, non_final={res['non_final']}", flush=True)
    print("results:", _scrub_pii(outdir))
    return 0


def score_dir(d: str, manual_path: str) -> int:
    safe_dir = _validate_safe_path(d, "results directory", expect_dir=True)
    if not os.path.isdir(safe_dir):
        raise ValueError(f"results directory does not exist: {_scrub_pii(safe_dir)}")
    safe_manual = _validate_safe_path(manual_path, "manual scores path", expect_dir=False)
    manual = {}
    if os.path.exists(safe_manual):
        loaded_manual = _strict_json_loads(_read_regular_text(safe_manual, max_bytes=MAX_JSON_BYTES))
        if not isinstance(loaded_manual, dict):
            raise ValueError("manual scores JSON must be an object")
        manual = loaded_manual
    results = []
    for path in sorted(glob.glob(os.path.join(safe_dir, "*.json"))):
        cand = os.path.basename(path)[:-5]
        # iced: its code was removed after the spike, but its recorded results can still be scored.
        if cand in ("gtk", "qt", "iced"):
            raw = _strict_json_loads(_read_regular_text(path, max_bytes=MAX_JSON_BYTES))
            if not isinstance(raw, dict):
                raise ValueError(f"candidate result JSON must be an object: {_scrub_pii(path)}")
            cand_manual = manual.get(cand, {})
            if not isinstance(cand_manual, dict):
                raise ValueError(f"manual entry for {cand!r} must be an object")
            m = metrics_from_raw(raw, cand_manual)
            gates = cand_manual.get("gates", {})
            if not isinstance(gates, dict):
                raise ValueError(f"manual gates for {cand!r} must be an object")
            results.append(score_candidate_wrap(cand, m, gates))
    ranking = scoring.rank(results)
    out = {"results": results, "ranking": ranking}
    _write_json_atomic(os.path.join(safe_dir, "scores.json"), out)
    print(json.dumps(ranking, indent=1, allow_nan=False))
    for r in results:
        print(r["candidate"], r["weighted_total"], "eligible" if r["eligible"] else "NOT eligible",
              "untested:", r["untested_criteria"])
    return 0


def score_candidate_wrap(cand, m, gates):
    r = scoring.score_candidate(cand, m, gates)
    r["metrics"] = m
    return r


def _require_list_of_dicts(raw: dict, key: str) -> list[dict]:
    val = raw.get(key, [])
    if not isinstance(val, list) or not all(isinstance(item, dict) for item in val):
        raise ValueError(f"raw.{key} must be a list of objects")
    return val


def metrics_from_raw(raw: dict, manual: dict) -> dict:
    if not isinstance(raw, dict) or not isinstance(manual, dict):
        raise ValueError("raw and manual inputs must be objects")
    startup_rows = _require_list_of_dicts(raw, "startup")
    mem_rows = _require_list_of_dicts(raw, "mem_idle")
    scroll_rows = _require_list_of_dicts(raw, "scroll")
    search_rows = _require_list_of_dicts(raw, "search")
    st = scoring.summary([r.get("startup_ms") for r in startup_rows])
    pss = scoring.summary([r.get("pss_mib") for r in mem_rows])
    rss = scoring.summary([r.get("rss_mib") for r in mem_rows])
    cpu = scoring.summary([r.get("idle_cpu_pct") for r in mem_rows])
    frames = []
    for s in scroll_rows:
        f_list = s.get("frames_ms", [])
        if not isinstance(f_list, list):
            raise ValueError("scroll.frames_ms must be a list")
        frames.extend(scoring._as_finite_number(v, "frame_ms") for v in f_list)
    search = []
    for s in search_rows:
        s_list = s.get("search_ms", [])
        if not isinstance(s_list, list):
            raise ValueError("search.search_ms must be a list")
        search.extend(scoring._as_finite_number(v, "search_ms") for v in s_list)
    m = {
        "startup_ms_median": st["median"], "startup_ms_p95": st["p95"], "startup_n": st["n"],
        "pss_mib_median": pss["median"], "rss_mib_median": rss["median"],
        "idle_cpu_pct_median": cpu["median"], "idle_cpu_pct_p95": cpu["p95"],
        "frame_p95_ms": scoring.p95(frames), "frame_median_ms": scoring.median(frames),
        "frame_n": len(frames),
        "frame_share_over_33ms": (sum(1 for v in frames if v > 33.3) / len(frames)) if frames else None,
        "search_p95_ms": scoring.p95(search), "search_median_ms": scoring.median(search),
        "search_n": len(search),
        "non_final": raw.get("non_final"),
    }
    for k in ("atspi_share", "rtl_points", "ime_points", "foreign_toplevel_points", "scaling_share",
              "footprint_mib", "licence_points", "maintenance_points"):
        m[k] = manual.get(k)
    return m


if __name__ == "__main__":
    sys.exit(main())
