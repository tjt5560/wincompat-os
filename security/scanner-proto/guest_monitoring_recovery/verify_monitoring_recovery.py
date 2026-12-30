#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Verify optional monitoring health, event rotation, and consumer crash recovery with real fanotify events.

Stage a new injection directory with --stage DIR, then inject that directory into a separate
disposable guest with --extra-units. The service is not enabled by default.
Run without arguments as root to perform the same checks on the host.
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import fcntl
import errno
import hashlib
import importlib.util
import json
import os
import pwd
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
STAGED = (HERE / "manifest.json").exists()
SOURCE = HERE if STAGED else HERE.parent
MODULES = (
    "wcos_open_gate", "event_consumer", "wcos_broker", "wcos_scan", "archive_scan",
    "quarantine", "definitions", "ipc", "sandbox", "engine_worker", "app_receipts",
    "wcos_dbus", "amsi_stub", "behavioural_cli", "behavioural_rules", "crash_rollback",
    "security_center_status", "app_permissions", "precompiled_rules",
)
GUEST_DIR = Path("usr/local/lib/wcos-monitoring-recovery-test")
UNIT = "wcos-monitoring-recovery-test.service"
TIMEOUT = 60


class CheckFailed(Exception):
    pass


def require(condition, message):
    if not condition:
        raise CheckFailed(message)


def say(message):
    print("MONITORING-RECOVERY: " + message, flush=True)


def eicar():
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-", b"ANTIVIRUS-TEST-FILE!$H+H*"))


def regular(path):
    require(stat.S_ISREG(os.lstat(path).st_mode), f"not a regular file: {path.name}")
    return path.read_bytes()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def stage(destination):
    require(not STAGED, "stage from the source checkout, not from a staged bundle")
    dest = Path(os.path.abspath(destination))
    require(not os.path.lexists(dest), "staging destination already exists")
    for parent in dest.parents:
        require(not parent.is_symlink(), "staging destination has a symlink ancestor")
    require(dest.parent.is_dir(), "staging destination parent does not exist")
    files = {}
    for name in MODULES:
        files[name + ".py"] = regular(SOURCE / (name + ".py"))
    rules = SOURCE / "rules"
    require(rules.is_dir() and not rules.is_symlink(), "rules directory is missing or unsafe")
    for base, dirs, names in os.walk(rules, followlinks=False):
        for d in dirs:
            require(not (Path(base) / d).is_symlink(), "rules directory contains a symlink")
        for name in sorted(names):
            p = Path(base) / name
            files[p.relative_to(SOURCE).as_posix()] = regular(p)
    for name in ("rules/wcos-test.yar", "rules/hashes.json"):
        require(name in files, f"missing {name}")
    files["open-gate.json"] = regular(SOURCE / "dbus" / "open-gate.json")
    files["verify_monitoring_recovery.py"] = regular(HERE / "verify_monitoring_recovery.py")
    unit = regular(HERE / UNIT)

    # Create exclusively so an existing destination is never overwritten.
    dest.mkdir(mode=0o755)
    try:
        os.chmod(dest, 0o755)

        def put(relative, data, mode=0o644):
            target = dest / relative
            current = dest
            for part in relative.parent.parts:
                current = current / part
                if not current.exists():
                    current.mkdir(mode=0o755)
                    os.chmod(current, 0o755)
            with open(target, "xb") as f:
                f.write(data)
                os.fchmod(f.fileno(), mode)

        for name, data in sorted(files.items()):
            put(GUEST_DIR / name, data, 0o755 if name == "verify_monitoring_recovery.py" else 0o644)
        manifest = {name: digest(data) for name, data in sorted(files.items())}
        put(GUEST_DIR / "manifest.json", (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode())
        put(Path("etc/systemd/system") / UNIT, unit)
    except BaseException:
        shutil.rmtree(dest)
        raise
    say(f"staged injection directory {dest}")


def verify_manifest():
    if not STAGED:
        return
    manifest = json.loads(regular(HERE / "manifest.json"))
    require(isinstance(manifest, dict) and manifest, "invalid bundle manifest")
    for name, expected in manifest.items():
        rel = Path(name)
        require(not rel.is_absolute() and ".." not in rel.parts, "unsafe bundle manifest path")
        p = HERE / rel
        for parent in p.parents:
            if parent == HERE:
                break
            require(not parent.is_symlink(), "symlink in staged bundle")
        require(digest(regular(p)) == expected, f"staged file changed: {name}")
    actual = set()
    for base, dirs, names in os.walk(HERE, followlinks=False):
        for d in dirs:
            require(not (Path(base) / d).is_symlink(), "symlink in staged bundle")
        for name in names:
            actual.add((Path(base) / name).relative_to(HERE).as_posix())
    require(actual == set(manifest) | {"manifest.json"}, "unexpected or missing files in staged bundle")
    say("CHECK bundle-integrity PASS")


def load(name):
    path = SOURCE / (name + ".py")
    sys.path.insert(0, str(SOURCE))
    try:
        spec = importlib.util.spec_from_file_location(name, path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.path.pop(0)


def snapshot(path):
    """Read-only fingerprint; do not follow symlinks."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except PermissionError:
        return ("unreadable",)
    if stat.S_ISREG(st.st_mode):
        try:
            data = digest(Path(path).read_bytes())
        except PermissionError:
            data = "unreadable"
        return (st.st_mode, st.st_uid, st.st_gid, st.st_size, st.st_mtime_ns, data)
    return (st.st_mode, st.st_uid, st.st_gid, st.st_size, st.st_mtime_ns)


def stop(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    with contextlib.suppress(ProcessLookupError):
        os.killpg(proc.pid, signal.SIGKILL)
    proc.wait()


BROKER = r'''
import asyncio, signal, sys
sys.path.insert(0, sys.argv[1])
import wcos_dbus as wd

async def main():
    root, sock = sys.argv[2], sys.argv[3]
    cfg = wd.Config(status_dir=root, gate_socket=sock,
                    rules=[sys.argv[1] + "/rules/wcos-test.yar"],
                    hashes=sys.argv[1] + "/rules/hashes.json")
    svc = wd.SecurityService(cfg)
    done = asyncio.Event()
    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGTERM, done.set)
    try:
        await svc.start_gate_socket()
        await done.wait()
    finally:
        await svc.stop()

asyncio.run(main())
'''

WORKER = r'''
import errno, json, os, sys
cgroup = sys.argv[1]
with open(os.path.join(cgroup, "cgroup.procs"), "w") as f:
    f.write(str(os.getpid()))
print(json.dumps({"ready": True}), flush=True)
for line in sys.stdin:
    req = json.loads(line)
    try:
        if req["op"] == "write":
            data = b"harmless document\n"
            if req.get("kind") == "clean":
                data = b"MZ\x90\x00" + b"harmless" * 16
            elif req.get("kind") == "eicar":
                data = b"MZ\x90\x00" + b"".join((
                    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-",
                    b"ANTIVIRUS-TEST-FILE!$H+H*"))
            with open(req["path"], "wb") as f:
                f.write(data)
        elif req["op"] == "read":
            with open(req["path"], "rb") as f:
                f.read(16)
        else:
            raise ValueError("unknown operation")
        result = {"ok": True}
    except OSError as e:
        result = {"ok": False, "errno": e.errno}
    print(json.dumps(result), flush=True)
'''


def libc():
    lib = ctypes.CDLL(None, use_errno=True)
    lib.unshare.argtypes = [ctypes.c_int]
    lib.unshare.restype = ctypes.c_int
    lib.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                          ctypes.c_ulong, ctypes.c_void_p]
    lib.mount.restype = ctypes.c_int
    lib.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]
    lib.umount2.restype = ctypes.c_int
    return lib


def os_check(rc, what):
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"{what}: {os.strerror(err)}")


def check_config(path, label):
    cfg = json.loads(regular(path))
    require(isinstance(cfg, dict), f"{label} is not an object")
    require(not cfg.get("events_out"), f"{label} enables event output")
    require(not cfg.get("events_health"), f"{label} enables monitoring health")
    require(not cfg.get("events_rotation"), f"{label} enables event rotation")
    require(not cfg.get("receipts_store"), f"{label} enables receipts")
    return cfg


def default_checks():
    config = SOURCE / ("open-gate.json" if STAGED else "dbus/open-gate.json")
    cfg = check_config(config, "default guest gate configuration")
    require(cfg.get("enabled") is False, "default guest gate configuration enables the gate")
    og = load("wcos_open_gate")
    for default in (og.GateConfig(), og.GateConfig.parse(b"{}")):
        require(not default.events_out and not default.events_health and not default.events_rotation,
                "monitoring is enabled by default")
    say("CHECK default-guest-config PASS")
    with tempfile.TemporaryDirectory(prefix="wge-default-", dir="/tmp") as tmp:
        root = Path(tmp)
        out = root / "events.jsonl"
        health = root / "health.json"
        local = root / "gate.json"
        local.write_text(json.dumps({"enabled": False, "events_out": str(out),
                                     "events_health": str(health), "events_rotation": True}))
        env = {"PATH": "/usr/bin:/bin", "HOME": tmp, "PYTHONDONTWRITEBYTECODE": "1"}
        for args in (["--config", str(config)], ["--config", str(local)]):
            p = subprocess.run([sys.executable, "-I", "-B", str(SOURCE / "wcos_open_gate.py"),
                                "run", *args], cwd=tmp, env=env, capture_output=True,
                               text=True, timeout=TIMEOUT)
            require(p.returncode == 0, f"disabled gate failed: {p.stderr[-1000:]}")
            require(sorted(x.name for x in root.iterdir()) == ["gate.json"],
                    "disabled gate created monitoring files")
    say("CHECK disabled-gate-creates-nothing PASS")


# Only the test gate uses smaller segments so that a few real events cause rotation.
GATE = r"""
import errno, os, sys
sys.path.insert(0, sys.argv[1])
import wcos_open_gate as og
limit = int(sys.argv[2])
if limit:
    og.EVENT_MAX_FILE = limit
if sys.argv[3] == "fail":
    def fail(self):
        raise OSError(errno.EIO, "injected rotation failure")
    og.GateEventRotation.rotate = fail
raise SystemExit(og.main(sys.argv[4:]))
"""

# Stop the consumer at a chosen publication point and wait for the parent to kill it.
CRASH = r"""
import os, signal, sys, time
sys.path.insert(0, sys.argv[1])
import event_consumer as ec
point, marker = sys.argv[2], sys.argv[3]

def pause():
    fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    while True:
        time.sleep(1)

if point == "before_cursor":
    ec._RotatedInput.commit = lambda self: pause()
elif point == "after_receipts":
    original_load = ec._load_app_receipts
    def load_receipts():
        module = original_load()
        original_append = module.append_receipt_batch
        def append(*args, **kwargs):
            original_append(*args, **kwargs)
            pause()
        module.append_receipt_batch = append
        return module
    ec._load_app_receipts = load_receipts
else:
    raise SystemExit("unknown interruption point")
raise SystemExit(ec.main(sys.argv[4:]))
"""


class Verification:
    def __init__(self, root):
        self.root = root
        # Behavioural rules ignore temporary directories, so use a separate private mount.
        self.og = load("wcos_open_gate")
        self.fs = Path("/run") / ("wcos-monitoring-" + root.name)
        self.fs.mkdir(mode=0o700)
        self.counter = 0
        self.lib = libc()
        self.env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(root),
            "TMPDIR": str(root),
            "XDG_STATE_HOME": str(root / "state"),
            "XDG_CACHE_HOME": str(root / "cache"),
            "XDG_CONFIG_HOME": str(root / "config"),
            "LANG": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        token = root.name.replace("wge-", "").replace("_", "")
        self.slice = "wcos-gate-test-" + token + ".slice"
        self.cgroup_parent = Path("/sys/fs/cgroup") / self.slice
        self.cgroup = self.cgroup_parent / "app-gate-test.scope"
        self.worker = None
        self.broker = None
        self.sock = root / "broker.sock"

    def case(self, name):
        self.counter += 1
        p = self.root / f"{self.counter}-{name}"
        p.mkdir(mode=0o700)
        return p

    def wait(self, predicate, message, proc=None, timeout=TIMEOUT):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if predicate():
                return
            if proc is not None and proc.poll() is not None:
                raise CheckFailed(f"{message}; process exited with {proc.returncode}")
            time.sleep(0.05)
        raise CheckFailed(message)

    def start_broker(self):
        status = self.root / "broker-status"
        status.mkdir(mode=0o700, exist_ok=True)
        self.broker_log = open(self.root / "broker.log", "ab")
        self.broker = subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", BROKER, str(SOURCE), str(status), str(self.sock)],
            cwd=self.root, env=self.env, stdin=subprocess.DEVNULL,
            stdout=self.broker_log, stderr=self.broker_log, start_new_session=True)
        self.wait(self.sock.exists, "scanner broker did not start", self.broker)

    def stop_broker(self):
        if self.broker is not None:
            stop(self.broker)
            self.broker = None
        log = getattr(self, "broker_log", None)
        if log is not None:
            log.close()
            self.broker_log = None

    def start_worker(self):
        self.worker = subprocess.Popen(
            [sys.executable, "-I", "-B", "-u", "-c", WORKER, str(self.cgroup)],
            cwd=self.root, env=self.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, start_new_session=True)
        require(self.reply() == {"ready": True}, "test worker did not start")

    def reply(self):
        p = self.worker
        ready, _, _ = select.select([p.stdout], [], [], TIMEOUT)
        if not ready:
            raise CheckFailed("test worker timed out")
        line = p.stdout.readline()
        if not line:
            p.poll()
            detail = ""
            if p.returncode is not None:
                detail = p.stderr.read().decode(errors="replace")[-1000:]
            raise CheckFailed("test worker exited unexpectedly: " + detail)
        return json.loads(line)

    def action(self, op, path, kind="document"):
        req = {"op": op, "path": str(path), "kind": kind}
        self.worker.stdin.write((json.dumps(req) + "\n").encode())
        self.worker.stdin.flush()
        return self.reply()

    def write(self, path, kind="document"):
        result = self.action("write", path, kind)
        require(result.get("ok"), f"could not write test file: {result}")

    def read(self, path, allowed):
        result = self.action("read", path)
        if allowed:
            require(result.get("ok"), f"clean test file was not allowed: {result}")
        else:
            require(not result.get("ok") and result.get("errno") in (errno.EPERM, errno.EACCES),
                    f"test file was not blocked by the gate: {result}")

    def stop_worker(self):
        p = self.worker
        if p is not None:
            stop(p)
            for stream in (p.stdin, p.stdout, p.stderr):
                stream.close()
            self.worker = None

    @contextlib.contextmanager
    def gate(self, case, *, output=None, health=None, rotation=False, limit=0,
             fail=False, queue=256, cli=True):
        cfg = {
            "enabled": True,
            "mark_paths": [str(self.fs)],
            "broker_socket": str(self.sock),
            "slice_name": self.slice,
            "deadline_s": 20.0,
            "system_root": "",
            "deny_log": str(case / "deny.jsonl"),
            "events_queue_size": queue,
        }
        args = []
        if output is not None:
            if cli:
                args += ["--events-out", str(output)]
                if health is not None:
                    args += ["--events-health", str(health)]
                if rotation:
                    args += ["--events-rotation", "--events-segments", "3"]
            else:
                cfg["events_out"] = str(output)
                if health is not None:
                    cfg["events_health"] = str(health)
                if rotation:
                    cfg.update(events_rotation=True, events_segments=3)
        config = case / "gate.json"
        config.write_text(json.dumps(cfg))
        log_path = case / "gate.log"
        script = str(SOURCE / "wcos_open_gate.py")
        if limit or fail:
            command = [sys.executable, "-I", "-B", "-c", GATE, str(SOURCE), str(limit),
                       "fail" if fail else "normal"]
        else:
            command = [sys.executable, "-I", "-B", script]
        with open(log_path, "ab") as log:
            p = subprocess.Popen(
                [*command, "run", "--config", str(config), *args],
                cwd=self.root, env=self.env, stdin=subprocess.DEVNULL,
                stdout=log, stderr=log, start_new_session=True)

            def marked():
                try:
                    for info in Path(f"/proc/{p.pid}/fdinfo").iterdir():
                        with contextlib.suppress(FileNotFoundError):
                            if any(line.startswith("fanotify ") and "mask:" in line
                                   for line in info.read_text().splitlines()):
                                return True
                except FileNotFoundError:
                    return False
                return False

            failed = False
            try:
                self.wait(marked, "gate did not set fanotify marks", p)
                yield p
            except BaseException:
                failed = True
                raise
            finally:
                if p.poll() is None:
                    p.send_signal(signal.SIGTERM)
                    try:
                        p.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        pass
                stop(p)
                if failed:
                    say("gate log: " + log_path.read_text(errors="replace")[-2000:].replace("\n", " | "))
            require(p.returncode == 0, f"gate exited with {p.returncode}: "
                    + log_path.read_text(errors="replace")[-1000:])

    def rows(self, path):
        if not path.exists():
            return []
        data = path.read_bytes()
        # The background writer may be between writes; only parse complete lines.
        end = data.rfind(b"\n")
        if end < 0:
            return []
        return [json.loads(line) for line in data[:end + 1].splitlines()]

    def await_event(self, output, path, gate):
        self.wait(lambda: any(r.get("path") == str(path) for r in self.rows(output)),
                  f"no write event recorded for {path.name}", gate)

    def private(self, output):
        st = output.lstat()
        parent = output.parent.lstat()
        require(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600,
                "event output is not a regular file with mode 0600")
        require(stat.S_ISDIR(parent.st_mode) and stat.S_IMODE(parent.st_mode) == 0o700,
                "event output directory is not private (0700)")
        require(st.st_uid == os.geteuid() and parent.st_uid == os.geteuid(),
                "event output owner is incorrect")

    def denied(self, case, path):
        reasons = []
        for line in (case / "gate.log").read_text(errors="replace").splitlines():
            if line.startswith("WCOS-GATE {"):
                row = json.loads(line[len("WCOS-GATE "):])
                if row.get("action") == "deny" and row.get("path") == str(path):
                    reasons.append(row.get("reason"))
        return reasons

    def scan_pair(self, case, label, expected_reason="malicious"):
        clean = self.fs / f"{label}-clean.bin"
        bad = self.fs / f"{label}-test.bin"
        self.write(clean, "clean")
        self.write(bad, "eicar")
        self.read(clean, True)
        self.read(bad, False)
        self.wait(lambda: bool(self.denied(case, bad)), "gate did not log the denial", timeout=5)
        reasons = self.denied(case, bad)
        require(expected_reason in reasons,
                f"expected denial reason {expected_reason}, found {reasons}")
        require(not self.denied(case, clean), "clean file appears in denial log")
        return clean, bad

    def run(self, guest):
        mounted = False
        created = False
        try:
            os_check(self.lib.unshare(0x00020000), "unshare mount namespace")
            os_check(self.lib.mount(None, b"/", None, (1 << 18) | 16384, None), "make mounts private")
            data = ctypes.create_string_buffer(b"size=16m,mode=0700")
            os_check(self.lib.mount(b"tmpfs", os.fsencode(self.fs), b"tmpfs", 2 | 4,
                                    ctypes.cast(data, ctypes.c_void_p)), "mount temporary filesystem")
            mounted = True
            self.cgroup_parent.mkdir()
            created = True
            self.cgroup.mkdir()
            self.start_broker()
            self.start_worker()
            return self.exercise(guest)
        finally:
            self.stop_worker()
            self.stop_broker()
            if created:
                for path in (self.cgroup, self.cgroup_parent):
                    for attempt in range(20):
                        try:
                            path.rmdir()
                            break
                        except FileNotFoundError:
                            break
                        except OSError:
                            if attempt == 19:
                                raise
                            time.sleep(0.05)
            try:
                if mounted:
                    os_check(self.lib.umount2(os.fsencode(self.fs), 2), "unmount temporary filesystem")
            finally:
                self.fs.rmdir()

    def setup_case(self, name):
        case = self.case(name)
        outdir = case / "output"
        outdir.mkdir(mode=0o700)
        return case, outdir / "events.jsonl", outdir / "health.json"

    def metadata(self, path):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            return self.og._rotation_read(fd)[1]
        finally:
            os.close(fd)

    def retained(self, output):
        meta = self.metadata(str(output) + ".rotation")
        rows = []
        for seg in meta["segments"]:
            slot = seg["slot"]
            path = output if slot == 0 else Path(f"{output}.{slot}")
            rows.extend(self.rows(path))
        return rows

    def record(self, output, path, gate, kind="document"):
        self.write(path, kind)
        self.wait(lambda: any(r.get("path") == str(path) for r in self.retained(output)),
                  f"no write event recorded for {path.name}", gate)
        matches = [r for r in self.retained(output) if r.get("path") == str(path)]
        rec = matches[-1]
        require(rec.get("schema") == "wcos.security.event.v1" and rec.get("source") == "fanotify"
                and rec.get("kind") == "write", "unexpected event schema, source, or kind")
        require(rec.get("pid") == self.worker.pid and rec.get("app_id") == "app-gate-test.scope",
                "write event has incorrect process identity")
        return rec

    def rotation_wrapped(self, output):
        segments = self.metadata(str(output) + ".rotation")["segments"]
        return len(segments) == 3 and segments[0]["start"] > 0

    def unread_rotation(self, output, g):
        # Record sizes vary with process IDs and paths. Stop based on the data written,
        # never on the loss counters that this check is meant to verify.
        written = []
        total = 0
        for i in range(48):
            path = self.fs / f"loss-{i}.txt"
            rec = self.record(output, path, g)
            require(rec.get("seq") == i, "rotation loss test event sequence is not continuous")
            written.append(str(path))
            total += len(self.og.GateEventOutput._encode(rec))
            if self.rotation_wrapped(output) or total > 3 * 1100:
                break
        else:
            raise CheckFailed("rotation did not fill all segments within the test limit")

        meta = self.metadata(str(output) + ".rotation")
        lost = meta["lost_events"]
        require(lost > 0 and meta["lost_segments"] > 0, "rotation did not remove unread events")
        retained = [r.get("path") for r in self.retained(output)]
        missing = len(written) - len(retained)
        require(missing > 0 and retained == written[missing:],
                "rotation did not retain the latest unread events")
        require(lost == missing and meta["segments"][0]["start"] == missing,
                f"rotation reported {lost} lost events, but {missing} unread events are missing")
        require(meta["lost_segments"] == 1, "rotation reported an incorrect number of lost segments")
        return meta

    def status(self, case, health=None, receipts=None):
        args = [sys.executable, "-E", "-B", str(SOURCE / "security_center_status.py")]
        for flag, name in (
            ("--broker-status", "broker-status.json"),
            ("--defs-dir", "definitions"),
            ("--keys-dir", "keys"),
            ("--quarantine-dir", "quarantine"),
        ):
            args += [flag, str(case / name)]
        if health is not None:
            args += ["--monitoring-health", str(health)]
        if receipts is not None:
            args += ["--receipts-store", str(receipts)]
        p = subprocess.run(args, cwd=self.root, env=self.env, capture_output=True,
                           text=True, timeout=TIMEOUT)
        require(p.returncode == 0, f"Security Center status failed: {p.stdout[-1000:]} {p.stderr[-1000:]}")
        doc = json.loads(p.stdout)
        if health is not None:
            require(isinstance(doc.get("monitoring"), dict), "Security Center omitted monitoring status")
        return doc

    def await_status(self, case, health, predicate, gate=None):
        last = {}

        def check():
            nonlocal last
            last = self.status(case, health)
            return predicate(last["monitoring"])

        try:
            self.wait(check, "Security Center did not report the expected monitoring status", gate, timeout=20)
        except CheckFailed as exc:
            raise CheckFailed(f"{exc}: {last.get('monitoring')}") from exc
        return last

    def degraded(self, doc, *reasons):
        mon = doc["monitoring"]
        require(doc.get("overall") == "degraded" and mon.get("status") == "degraded",
                f"Security Center did not report degraded monitoring: {mon}")
        for reason in reasons:
            require(reason in doc.get("reasons", []), f"Security Center omitted {reason}: {doc.get('reasons')}")

    def consumer_args(self, case, output):
        return [
            str(output), "--rotated", "--strict",
            "--events-out", str(case / "normalized.jsonl"),
            "--alerts-out", str(case / "alerts.jsonl"),
            "--receipts-store", str(case / "receipts" / "receipts.jsonl"),
        ]

    def consume(self, case, output, receipts=False):
        if receipts:
            args = self.consumer_args(case, output)
        else:
            args = [str(output), "--rotated", "--strict", "--events-out", str(case / "normalized.jsonl")]
        p = subprocess.run(
            [sys.executable, "-E", "-B", str(SOURCE / "event_consumer.py"), *args],
            cwd=self.root, env=self.env, capture_output=True, text=True, timeout=TIMEOUT)
        require(p.returncode in (0, 1), f"event consumer failed: {p.stdout} {p.stderr[-1000:]}")
        summary = json.loads(p.stdout)
        require(summary.get("malformed_lines") == 0, "event consumer found malformed records")
        return summary

    def interrupt(self, case, output, point):
        marker = case / ("interrupted-" + point)
        p = subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", CRASH, str(SOURCE), point, str(marker),
             *self.consumer_args(case, output)],
            cwd=self.root, env=self.env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        try:
            try:
                self.wait(marker.exists, "consumer did not reach the interruption point", p)
            except CheckFailed:
                if p.poll() is not None:
                    out, err = p.communicate()
                    say("consumer output: " + (out + err).decode(errors="replace")[-2000:])
                raise
            p.kill()
            p.wait(timeout=10)
            require(p.returncode == -signal.SIGKILL, "consumer was not killed")
        finally:
            stop(p)
            p.stdout.close()
            p.stderr.close()

    def recovery_check(self, point, label):
        case, output, health = self.setup_case(label)
        alerts = case / "alerts.jsonl"
        normalized = case / "normalized.jsonl"
        receipts = case / "receipts" / "receipts.jsonl"
        pending = Path(str(output) + ".consumer-pending")
        startup = self.fs / label / ".config" / "autostart"
        startup.mkdir(parents=True, mode=0o700)

        with self.gate(case, output=output, health=health, rotation=True, cli=False) as g:
            first = self.record(output, startup / "example.desktop", g)
            second = self.record(output, self.fs / f"{label}-document.txt", g)
        before_cursor = self.metadata(str(output) + ".cursor")
        self.interrupt(case, output, point)
        require(self.metadata(str(output) + ".cursor") == before_cursor,
                "interrupted consumer advanced its cursor")
        self.private(pending)
        alert_rows = self.rows(alerts)
        receipt_rows = self.rows(receipts)
        require(len(alert_rows) == 1 and alert_rows[0].get("rule_id") == "WCOS-BEH-002",
                f"real write event did not produce the expected alert: {alert_rows}")
        require(len(receipt_rows) == 1, f"expected one receipt before recovery, found {len(receipt_rows)}")
        require([r.get("path") for r in self.rows(normalized)] == [first["path"], second["path"]],
                "interrupted consumer did not write the expected normalized events")
        saved = (alerts.read_bytes(), receipts.read_bytes(), normalized.read_bytes())

        if point == "before_cursor":
            self.other_user([pending, health])

        with self.gate(case, output=output, health=health, rotation=True, cli=False) as g:
            later = self.record(output, self.fs / f"{label}-later.txt", g)
            self.scan_pair(case, label)
            recovered = self.consume(case, output, receipts=True)
            require(recovered.get("rotation_recovered") is True, "consumer did not report recovery")
            require((alerts.read_bytes(), receipts.read_bytes(), normalized.read_bytes()) == saved,
                    "recovery changed or duplicated alerts, receipts, or normalized events")
            require(not pending.exists(), "recovery file remains after recovery")
            require(self.metadata(str(output) + ".cursor")["offset"] == second["seq"] + 1,
                    "recovery did not save the interrupted batch's cursor")
            remaining = [r for r in self.retained(output) if r["seq"] > second["seq"]]
            require(remaining and remaining[0]["path"] == later["path"], "later event is missing")

        remaining = [r for r in self.retained(output) if r["seq"] > second["seq"]]
        following = self.consume(case, output, receipts=True)
        require(not following.get("rotation_recovered"), "completed batch was recovered again")
        require([r.get("path") for r in self.rows(normalized)] == [r["path"] for r in remaining],
                "consumer did not process only the later events")
        require(receipts.read_bytes() == saved[1], "later consumption duplicated receipts")
        empty = self.consume(case, output)
        require(empty.get("records") == 0, "recovered events were consumed again")
        for path in (output, health, receipts, alerts, normalized):
            require(eicar() not in path.read_bytes(), "monitoring output contains test file content")
        say(f"CHECK {label} PASS")

    def exercise(self, guest):
        case = self.case("disabled")
        with self.gate(case):
            self.write(self.fs / "disabled-document.txt")
            self.scan_pair(case, "disabled")
        require(sorted(p.name for p in case.iterdir()) == ["deny.jsonl", "gate.json", "gate.log"],
                "default gate created monitoring files")
        require("monitoring" not in self.status(case), "default Security Center status includes monitoring")
        say("CHECK monitoring-disabled-by-default PASS")

        # Consume each event so that reusing segments does not lose unread events.
        case, output, health = self.setup_case("rotation")
        collected = []
        expected = []
        with self.gate(case, output=output, health=health, rotation=True, limit=1100) as g:
            for i in range(48):
                path = self.fs / f"rotation-{i}.txt"
                rec = self.record(output, path, g)
                expected.append(path)
                summary = self.consume(case, output)
                require(summary.get("rotation_lost_events") == 0, "consumed events were reported as lost")
                collected.extend(r.get("path") for r in self.rows(case / "normalized.jsonl"))
                require(rec["seq"] == i, "rotated event sequence is not continuous")
                if i >= 11 and self.rotation_wrapped(output):
                    break
            meta = self.metadata(str(output) + ".rotation")
            require(len(meta["segments"]) == 3 and meta["segments"][0]["start"] > 0,
                    "event output did not rotate through all segments")
            doc = self.status(case, health)
            require(doc["monitoring"]["status"] == "ok", f"healthy rotation reported as degraded: {doc['monitoring']}")
            self.scan_pair(case, "rotation")
        require(collected == [str(p) for p in expected], "rotated consumer lost, repeated, or reordered events")
        for path in output.parent.iterdir():
            self.private(path)
        say("CHECK rotation-ordered-without-loss PASS")

        case, output, health = self.setup_case("loss")
        with self.gate(case, output=output, health=health, rotation=True, limit=1100, cli=False) as g:
            meta = self.unread_rotation(output, g)
            lost = meta["lost_events"]
            doc = self.await_status(case, health, lambda m: m.get("rotation_lost_events") == lost, g)
            self.degraded(doc, "monitoring_rotation_loss")
            require(doc["monitoring"].get("rotation_lost_segments") == meta["lost_segments"],
                    "Security Center reported an incorrect number of lost segments")
            self.scan_pair(case, "loss")
        retained = self.retained(output)
        summary = self.consume(case, output)
        require(summary.get("rotation_lost_events") == self.metadata(str(output) + ".rotation")["lost_events"],
                "consumer and rotation metadata disagree about lost events")
        require([r.get("path") for r in self.rows(case / "normalized.jsonl")] ==
                [r["path"] for r in retained], "consumer did not return the retained events")
        self.degraded(self.status(case, health), "monitoring_rotation_loss")
        say("CHECK rotation-loss-degraded PASS")

        # Hold the rotation lock to fill a one-event queue without causing an output failure.
        case, output, health = self.setup_case("drops")
        with self.gate(case, output=output, health=health, rotation=True, queue=1) as g:
            self.record(output, self.fs / "drops-initial.txt", g)
            require(self.status(case, health)["monitoring"]["status"] == "ok",
                    "initial monitoring status is not healthy")
            fd = os.open(str(output) + ".rotation", os.O_RDONLY | os.O_NOFOLLOW)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                for i in range(8):
                    self.write(self.fs / f"drops-{i}.txt")
                doc = self.await_status(case, health, lambda m: m.get("dropped_events", 0) > 0, g)
                self.degraded(doc, "monitoring_events_dropped")
                require(doc["monitoring"].get("output_failures") == 0,
                        "queue overflow was reported as an output failure")
                self.scan_pair(case, "drops")
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
        self.degraded(self.status(case, health), "monitoring_events_dropped")
        say("CHECK dropped-events-degraded PASS")

        for label, failure in (("full", "output_full"), ("unavailable", "output_unavailable"),
                               ("write-error", "write_failed")):
            case, output, health = self.setup_case(label)
            if label == "full":
                fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    os.ftruncate(fd, 64 * 1024 * 1024)
                finally:
                    os.close(fd)
            elif label == "unavailable":
                output.write_bytes(b"")
                output.chmod(0o644)
            rotated = label == "write-error"
            with self.gate(case, output=output, health=health, rotation=rotated,
                           limit=1100 if rotated else 0, fail=rotated) as g:
                for i in range(4):
                    self.write(self.fs / f"{label}-{i}.txt")
                doc = self.await_status(
                    case, health,
                    lambda m: m.get("output_failures", 0) > 0 and m.get("last_output_failure") == failure, g)
                self.degraded(doc, "monitoring_output_failed", "monitoring_events_dropped")
                self.scan_pair(case, label)
            self.degraded(self.status(case, health), "monitoring_output_failed")
            if label == "full":
                require(output.stat().st_size == 64 * 1024 * 1024, "full event output changed size")
                output.unlink()
            elif label == "unavailable":
                require(output.read_bytes() == b"", "gate wrote to an unsafe event output")
            say(f"CHECK {label}-output-degraded PASS")

        self.recovery_check("before_cursor", "recovery-before-cursor")
        self.recovery_check("after_receipts", "recovery-after-receipts")

        self.stop_broker()
        case, output, health = self.setup_case("scanner-down")
        output.write_bytes(b"")
        output.chmod(0o644)
        with self.gate(case, output=output, health=health, rotation=True):
            bad = self.fs / "scanner-down-test.bin"
            self.write(bad, "eicar")
            self.read(bad, False)
            self.wait(lambda: bool(self.denied(case, bad)), "gate did not log the denial", timeout=5)
            require("scanner_down" in self.denied(case, bad), "missing scanner did not deny the test file")
        self.degraded(self.status(case, health), "monitoring_output_failed")
        say("CHECK output-and-scanner-failure-blocks-eicar PASS")

    def other_user(self, outputs):
        user = None
        for name in ("wcos-app", "nobody", "daemon"):
            try:
                entry = pwd.getpwnam(name)
            except KeyError:
                continue
            if entry.pw_uid != 0:
                user = entry
                break
        require(user is not None, "no unprivileged account available for permission check")
        code = r'''
import errno, os, sys
for p in sys.argv[1:]:
    try:
        fd = os.open(p, os.O_RDONLY)
    except OSError as e:
        if e.errno in (errno.EACCES, errno.EPERM):
            continue
        sys.exit(2)
    else:
        os.close(fd)
        sys.exit(1)
'''
        # Allow traversal only for this probe so the file's own permissions are tested.
        os.chmod(self.root, 0o711)
        try:
            for output in outputs:
                case = output.parent.parent
                os.chmod(case, 0o711)
                try:
                    control = case / "public-control"
                    control.write_text("public control\n")
                    control.chmod(0o644)
                    p = subprocess.run(
                        [sys.executable, "-I", "-B", "-c",
                         "import os,sys; assert os.geteuid() != 0; open(sys.argv[1], 'rb').close()",
                         str(control)],
                        cwd="/", capture_output=True, timeout=30,
                        user=user.pw_uid, group=user.pw_gid, extra_groups=[])
                    control.unlink()
                    require(p.returncode == 0, "another user could not read the public control file")
                    p = subprocess.run(
                        [sys.executable, "-I", "-B", "-c", code, str(output.parent), str(output)],
                        cwd="/", capture_output=True, timeout=30,
                        user=user.pw_uid, group=user.pw_gid, extra_groups=[])
                    require(p.returncode == 0, "another user could access the monitoring directory")
                    os.chmod(output.parent, 0o711)
                    try:
                        p = subprocess.run(
                            [sys.executable, "-I", "-B", "-c", code, str(output)],
                            cwd="/", capture_output=True, timeout=30,
                            user=user.pw_uid, group=user.pw_gid, extra_groups=[])
                        require(p.returncode == 0, "another user could read the monitoring or recovery file")
                    finally:
                        os.chmod(output.parent, 0o700)
                finally:
                    os.chmod(case, 0o700)
                self.private(output)
        finally:
            os.chmod(self.root, 0o700)
        say("CHECK other-user-access-denied PASS")

def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__)
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--stage", metavar="DIR", help="create a new --extra-units directory")
    group.add_argument("--guest", action="store_true", help="run the staged verification in a disposable guest")
    ap.add_argument("--inner", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--inner-guest", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)

    def cancelled(signum, frame):
        raise CheckFailed(f"cancelled by signal {signum}")

    signal.signal(signal.SIGTERM, cancelled)
    try:
        if args.stage:
            stage(args.stage)
            return 0
        verify_manifest()
        if args.inner or args.inner_guest:
            require(os.geteuid() == 0, "real fanotify verification requires root")
            signal.signal(signal.SIGALRM, cancelled)
            signal.alarm(480)
            with tempfile.TemporaryDirectory(prefix="wge-", dir="/tmp") as tmp:
                root = Path(tmp)
                os.chmod(root, 0o700)
                verification = Verification(root)
                verification.run(args.inner_guest)
            signal.alarm(0)
            return 0

        default_checks()
        installed = Path("/etc/wcos/security/open-gate.json")
        before = None
        if args.guest:
            require(STAGED, "--guest requires a staged bundle")
            require(os.geteuid() == 0, "--guest must run as root")
            before = snapshot(installed)
            if os.path.lexists(installed):
                check_config(installed, "installed guest gate configuration")
                say("CHECK installed-guest-config PASS")
            else:
                say("installed guest gate configuration is absent")

        if os.geteuid() != 0:
            say("RESULT PARTIAL: real fanotify events require root; no real-event checks were run")
            return 3

        p = subprocess.Popen(
            [sys.executable, "-u", "-I", "-B", str(Path(__file__).resolve()),
             "--inner-guest" if args.guest else "--inner"],
            start_new_session=False)
        try:
            rc = p.wait(timeout=520)
        except BaseException:
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
                try:
                    p.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
            raise
        require(rc == 0, f"real fanotify verification failed with exit {rc}")
        if args.guest:
            require(snapshot(installed) == before, "installed guest gate configuration changed")
            say("CHECK installed-guest-config-unchanged PASS")
        say("RESULT PASS")
        return 0
    except Exception as exc:
        say(f"RESULT FAIL: {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
