#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Verify optional open-gate write-event output with real fanotify events."""
from __future__ import annotations

import argparse
import contextlib
import ctypes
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
)
GUEST_DIR = Path("usr/local/lib/wcos-open-gate-events-test")
UNIT = "wcos-open-gate-events-test.service"
TIMEOUT = 60


class CheckFailed(Exception):
    pass


def require(condition, message):
    if not condition:
        raise CheckFailed(message)


def say(message):
    print("GATE-EVENTS: " + message, flush=True)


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
    files["verify_open_gate_events.py"] = regular(HERE / "verify_open_gate_events.py")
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
            put(GUEST_DIR / name, data, 0o755 if name == "verify_open_gate_events.py" else 0o644)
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
    return cfg


def default_checks():
    config = SOURCE / ("open-gate.json" if STAGED else "dbus/open-gate.json")
    cfg = check_config(config, "default guest gate configuration")
    require(cfg.get("enabled") is False, "default guest gate configuration enables the gate")
    og = load("wcos_open_gate")
    require(og.GateConfig().events_out == "", "event output is enabled by default")
    require(og.GateConfig.parse(b"{}").events_out == "", "parsed default enables event output")
    say("CHECK default-guest-config PASS")
    with tempfile.TemporaryDirectory(prefix="wge-default-", dir="/tmp") as tmp:
        root = Path(tmp)
        out = root / "events.jsonl"
        local = root / "gate.json"
        local.write_text(json.dumps({"enabled": False, "events_out": str(out)}))
        env = {"PATH": "/usr/bin:/bin", "HOME": tmp, "PYTHONDONTWRITEBYTECODE": "1"}
        for args in (["--config", str(config)], ["--config", str(local), "--events-out", str(out)]):
            p = subprocess.run([sys.executable, "-I", "-B", str(SOURCE / "wcos_open_gate.py"),
                                "run", *args], cwd=tmp, env=env, capture_output=True,
                               text=True, timeout=TIMEOUT)
            require(p.returncode == 0, f"disabled gate failed: {p.stderr[-1000:]}")
            require(not out.exists(), "disabled gate created event output")
    say("CHECK disabled-gate-creates-nothing PASS")


class Verification:
    def __init__(self, root):
        self.root = root
        self.fs = root / "files"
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
    def gate(self, case, *, mode="disabled", output=None, broker=None):
        cfg = {
            "enabled": True,
            "mark_paths": [str(self.fs)],
            "broker_socket": str(broker or self.sock),
            "slice_name": self.slice,
            "deadline_s": 20.0,
            "system_root": "",
            "deny_log": str(case / "deny.jsonl"),
        }
        args = []
        if mode == "config":
            cfg["events_out"] = str(output)
        elif mode == "cli":
            args = ["--events-out", str(output)]
        config = case / "gate.json"
        config.write_text(json.dumps(cfg))
        log_path = case / "gate.log"
        with open(log_path, "ab") as log:
            p = subprocess.Popen(
                [sys.executable, "-I", "-B", str(SOURCE / "wcos_open_gate.py"),
                 "run", "--config", str(config), *args],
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

    def identity(self):
        pid = self.worker.pid
        status = {}
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                status[k] = v.strip()
        return {
            "pid": pid,
            "ppid": int(status["PPid"]),
            "uid": int(status["Uid"].split()[0]),
            "exe": os.readlink(f"/proc/{pid}/exe"),
            "app_id": "app-gate-test.scope",
        }

    def consume(self, case, output, expected):
        normalized = case / "normalized.jsonl"
        p = subprocess.run(
            [sys.executable, "-E", "-B", str(SOURCE / "event_consumer.py"),
             str(output), "--strict", "--events-out", str(normalized)],
            cwd=self.root, env=self.env, capture_output=True, text=True, timeout=TIMEOUT)
        require(p.returncode in (0, 1), f"event consumer failed: {p.stdout} {p.stderr[-1000:]}")
        summary = json.loads(p.stdout)
        rows = self.rows(output)
        require(summary.get("records") == len(rows), "event consumer returned unexpected counts")
        require(summary.get("malformed_lines") == 0, "event consumer found malformed records")
        consumed = self.rows(normalized)
        require(len(consumed) == len(rows), "event consumer dropped records")
        for path, identity in expected.items():
            matches = [r for r in rows if r.get("path") == str(path)]
            require(len(matches) == 1, f"expected one write event for {path.name}, found {len(matches)}")
            rec = matches[0]
            require(rec.get("schema") == "wcos.security.event.v1" and rec.get("source") == "fanotify"
                    and rec.get("kind") == "write", "unexpected event schema, source, or kind")
            for key, value in identity.items():
                require(rec.get(key) == value, f"event {key} is {rec.get(key)!r}, expected {value!r}")
            matches = [r for r in consumed if r.get("path") == str(path)]
            require(len(matches) == 1, f"consumer did not return {path.name}")
            for key, value in identity.items():
                require(matches[0].get(key) == value,
                        f"consumer {key} is {matches[0].get(key)!r}, expected {value!r}")
        return rows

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
        os_check(self.lib.unshare(0x00020000), "unshare mount namespace")
        os_check(self.lib.mount(None, b"/", None, (1 << 18) | 16384, None), "make mounts private")
        mounted = False
        created = False
        try:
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
            if mounted:
                os_check(self.lib.umount2(os.fsencode(self.fs), 2), "unmount temporary filesystem")

    def exercise(self, guest):
        case = self.case("disabled")
        with self.gate(case) as g:
            self.write(self.fs / "disabled-document.txt")
            self.scan_pair(case, "disabled")
            for fd in Path(f"/proc/{g.pid}/fd").iterdir():
                with contextlib.suppress(FileNotFoundError):
                    target = os.readlink(fd)
                    require(not target.endswith("events.jsonl"), "disabled gate opened event output")
        require(not list(self.root.rglob("events.jsonl")), "default gate created event output")
        require(sorted(p.name for p in case.iterdir()) == ["deny.jsonl", "gate.json", "gate.log"],
                "default gate created unexpected files")
        say("CHECK write-events-disabled-by-default PASS")

        retained = []
        for mode in ("cli", "config"):
            case = self.case(mode)
            outdir = case / "output"
            outdir.mkdir(mode=0o700)
            output = outdir / "events.jsonl"
            first = self.fs / f"{mode}-document.txt"
            second = self.fs / f"{mode}-second.txt"
            identity = self.identity()
            with self.gate(case, mode=mode, output=output) as g:
                self.write(first)
                self.await_event(output, first, g)
                # Reading an existing file must not create another write event.
                self.read(first, True)
                clean, bad = self.scan_pair(case, mode)
                self.write(second)
                self.await_event(output, second, g)
                self.private(output)
            expected = {p: identity for p in (first, second, clean, bad)}
            rows = self.consume(case, output, expected)
            require(all(r.get("pid") != g.pid for r in rows), "gate recorded its own writes")
            require(eicar() not in output.read_bytes(), "event output contains test file content")
            self.private(output)
            retained.append(output)
            say(f"CHECK {mode}-real-events-identity-consumer PASS")
            say(f"CHECK {mode}-private-permissions PASS")

        case = self.case("disabled-again")
        before = [p.read_bytes() for p in retained]
        with self.gate(case):
            self.write(self.fs / "disabled-again.txt")
            self.scan_pair(case, "disabled-again")
        require([p.read_bytes() for p in retained] == before, "disabling output changed existing events")
        require(sorted(self.root.rglob("events.jsonl")) == sorted(retained),
                "disabling output created another event file")
        say("CHECK write-events-disabled-again PASS")

        # Runtime failure: the existing output has reached the gate's 64 MiB limit.
        case = self.case("full")
        output = case / "events.jsonl"
        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.ftruncate(fd, 64 * 1024 * 1024)
        finally:
            os.close(fd)
        with self.gate(case, mode="cli", output=output):
            self.scan_pair(case, "full")
        require(output.stat().st_size == 64 * 1024 * 1024, "full event output changed size")
        require("event output dropped=" in (case / "gate.log").read_text(),
                "full event output did not report dropped events")
        output.unlink()
        say("CHECK output-write-failure-blocks-eicar PASS")

        # Startup failure: an existing output has unsafe permissions.
        case = self.case("unsafe")
        output = case / "events.jsonl"
        output.write_bytes(b"")
        output.chmod(0o644)
        with self.gate(case, mode="config", output=output):
            self.scan_pair(case, "unsafe")
        require(output.read_bytes() == b"", "gate wrote to an unsafe event output")
        require("event output unavailable" in (case / "gate.log").read_text(),
                "unsafe event output did not produce a warning")
        output.unlink()
        say("CHECK output-open-failure-blocks-eicar PASS")

        case = self.case("symlink")
        target = case / "target"
        target.write_bytes(b"unchanged\n")
        link = case / "link.jsonl"
        link.symlink_to(target)
        config = case / "gate.json"
        config.write_text(json.dumps({"enabled": True, "mark_paths": [str(self.fs)],
                                      "system_root": ""}))
        p = subprocess.run(
            [sys.executable, "-I", "-B", str(SOURCE / "wcos_open_gate.py"), "run",
             "--config", str(config), "--events-out", str(link)],
            cwd=self.root, env=self.env, capture_output=True, text=True, timeout=TIMEOUT)
        require(p.returncode == 2, "gate accepted a symlinked event output")
        require(target.read_bytes() == b"unchanged\n" and link.is_symlink(),
                "symlink target changed")
        say("CHECK symlink-output-rejected PASS")

        self.stop_broker()
        case = self.case("scanner-down")
        output = case / "events.jsonl"
        output.write_bytes(b"")
        output.chmod(0o644)
        with self.gate(case, mode="cli", output=output):
            bad = self.fs / "scanner-down-test.bin"
            self.write(bad, "eicar")
            self.read(bad, False)
            self.wait(lambda: bool(self.denied(case, bad)), "gate did not log the denial", timeout=5)
            require("scanner_down" in self.denied(case, bad), "missing scanner did not deny the test file")
        output.unlink()
        say("CHECK output-and-scanner-failure-blocks-eicar PASS")

        if guest:
            self.other_user(retained)
        return retained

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
                    p = subprocess.run(
                        [sys.executable, "-I", "-B", "-c", code, str(output.parent), str(output)],
                        cwd="/", capture_output=True, timeout=30,
                        user=user.pw_uid, group=user.pw_gid, extra_groups=[])
                    require(p.returncode == 0, "another user could access the event output directory")
                    os.chmod(output.parent, 0o711)
                    try:
                        p = subprocess.run(
                            [sys.executable, "-I", "-B", "-c", code, str(output)],
                            cwd="/", capture_output=True, timeout=30,
                            user=user.pw_uid, group=user.pw_gid, extra_groups=[])
                        require(p.returncode == 0, "another user could read the event output file")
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
                Verification(root).run(args.inner_guest)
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
