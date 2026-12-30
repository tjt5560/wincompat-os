#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Verify optional local broker receipts on the host or in a disposable guest."""
from __future__ import annotations

import argparse
import asyncio
import contextlib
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
    "wcos_broker", "wcos_scan", "archive_scan", "quarantine", "definitions",
    "ipc", "sandbox", "engine_worker", "app_receipts",
    "wcos_dbus", "amsi_stub", "behavioural_cli", "behavioural_rules", "crash_rollback",
)
GUEST_DIR = Path("usr/local/lib/wcos-broker-receipts-test")
UNIT = "wcos-broker-receipts-test.service"
TIMEOUT = 60

# Runs the real broker CLI and records attempts by that process to use the network.
WRAPPER = r'''
import os, runpy, sys
log, script = sys.argv[1], sys.argv[2]
sys.argv = [script] + sys.argv[3:]
sys.path.insert(0, os.path.dirname(script))

def audit(event, args):
    blocked = False
    if event in ("socket.__new__",):
        blocked = args[1] != 1  # Linux AF_UNIX
    elif event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"):
        blocked = True
    elif event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
        sock = args[0]
        blocked = getattr(sock, "family", 1) != 1
    if blocked:
        fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, (event + "\n").encode())
        finally:
            os.close(fd)
        raise PermissionError("network access is disabled during this test")

sys.addaudithook(audit)
runpy.run_path(script, run_name="__main__")
'''


class CheckFailed(Exception):
    pass


def require(condition, message):
    if not condition:
        raise CheckFailed(message)


def say(message):
    print("BROKER-RECEIPTS: " + message, flush=True)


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
    files["broker.guest.json"] = regular(SOURCE / "dbus" / "broker.guest.json")
    files["verify_broker_receipts.py"] = regular(HERE / "verify_broker_receipts.py")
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
            put(GUEST_DIR / name, data, 0o755 if name == "verify_broker_receipts.py" else 0o644)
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


class Verification:
    def __init__(self, root):
        self.root = root
        self.wb = load("wcos_broker")
        self.ar = load("app_receipts")
        self.network_log = root / "network.log"
        self.home = root / "home"
        self.home.mkdir(mode=0o700)
        self.cwd = root / "work"
        self.cwd.mkdir(mode=0o700)
        self.env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(self.home),
            "XDG_STATE_HOME": str(self.home / "state"),
            "XDG_DATA_HOME": str(self.home / "data"),
            "XDG_CONFIG_HOME": str(self.home / "config"),
            "XDG_CACHE_HOME": str(self.home / "cache"),
            "TMPDIR": str(root),
            "LANG": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        self.counter = 0
        self.passed = 0
        self.token = "ghp_" + "Z" * 24
        self.clean_content = b"synthetic private content " + self.token.encode() + b"\n"

    def monitor_network(self):
        log = str(self.network_log)

        def audit(event, args):
            blocked = False
            if event == "socket.__new__":
                blocked = args[1] != 1  # Linux AF_UNIX
            elif event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"):
                blocked = True
            elif event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
                blocked = getattr(args[0], "family", 1) != 1
            if blocked:
                fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    os.write(fd, (event + "\n").encode())
                finally:
                    os.close(fd)
                raise PermissionError("network access is disabled during this test")

        sys.addaudithook(audit)

    def check(self, name):
        self.passed += 1
        say(f"CHECK {name} PASS")

    def command(self, args):
        return [sys.executable, "-I", "-B", "-c", WRAPPER, str(self.network_log),
                str(SOURCE / "wcos_broker.py"), *map(str, args)]

    def sample(self, bad):
        self.counter += 1
        p = self.root / f"private-synthetic-{self.counter}-{self.token}.{'com' if bad else 'txt'}"
        p.write_bytes(eicar() if bad else self.clean_content)
        return p

    def cli(self, case, receipt=None):
        @contextlib.contextmanager
        def run():
            def scan(path, quarantine=True):
                args = ["scan", "--store", case / "q", "--rules", SOURCE / "rules" / "wcos-test.yar",
                        "--hashes", SOURCE / "rules" / "hashes.json", "--json"]
                if quarantine:
                    args.append("--quarantine")
                if receipt is not None:
                    args += ["--receipts-store", receipt]
                args.append(path)
                p = subprocess.Popen(self.command(args), cwd=self.cwd, env=self.env,
                                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True, start_new_session=True)
                try:
                    out, err = p.communicate(timeout=TIMEOUT)
                finally:
                    stop(p)
                    p.stdout.close()
                    p.stderr.close()
                require(p.returncode in (0, 1), f"broker scan failed with exit {p.returncode}: {err[-1500:]}")
                results = json.loads(out)["results"]
                require(len(results) == 1, "broker scan returned an unexpected number of results")
                return results[0]
            yield scan
        return run()

    def server(self, case, receipt=None):
        @contextlib.contextmanager
        def run():
            self.counter += 1
            sock = self.root / f"s{self.counter}"
            args = ["serve", "--store", case / "q", "--rules", SOURCE / "rules" / "wcos-test.yar",
                    "--hashes", SOURCE / "rules" / "hashes.json", "--socket", sock]
            if receipt is not None:
                args += ["--receipts-store", receipt]
            with tempfile.TemporaryFile(dir=self.root) as err:
                p = subprocess.Popen(self.command(args), cwd=self.cwd, env=self.env,
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=err, start_new_session=True)
                try:
                    deadline = time.monotonic() + TIMEOUT
                    while not sock.exists():
                        if p.poll() is not None or time.monotonic() > deadline:
                            err.seek(0)
                            raise CheckFailed("broker server did not start: " +
                                              err.read().decode(errors="replace")[-1500:])
                        time.sleep(0.05)
                    require(stat.S_IMODE(sock.lstat().st_mode) == 0o600, "broker socket is not mode 0600")

                    def scan(path, quarantine=True):
                        reply = self.wb.client_request(str(sock), "scan_path", timeout=TIMEOUT,
                                                       path=str(path), quarantine=quarantine)
                        require(reply.get("ok") is True, f"broker server request failed: {reply}")
                        return reply["result"]
                    yield scan
                finally:
                    stop(p)
        return run()

    def receipts(self):
        found = []
        for base, dirs, files in os.walk(self.root):
            for name in files:
                p = Path(base) / name
                if p.is_symlink() or not p.is_file():
                    continue
                if p.suffix == ".jsonl" or b"wcos-app-receipt-v1" in p.read_bytes():
                    found.append(p)
        return sorted(found)

    def scan(self, fn, bad, quarantine=True):
        path = self.sample(bad)
        result = fn(path, quarantine=quarantine)
        expected = "malicious" if bad else "clean"
        require(result.get("verdict") == expected, f"expected {expected}, got {result.get('verdict')}")
        if bad and quarantine:
            require(bool(result.get("quarantined_as")) and not path.exists(), "detected file was not quarantined")
        else:
            require(path.exists(), "file unexpectedly removed")
        return path

    def inspect(self, receipt, count, paths):
        require(receipt.is_file() and not receipt.is_symlink(), "enabled receipts were not written")
        raw = receipt.read_bytes()
        rows = [json.loads(line) for line in raw.splitlines()]
        require(len(rows) == count, f"expected {count} receipts, found {len(rows)}")
        for row in rows:
            require(not self.ar.validate_receipt(row), "invalid receipt")
            require(row.get("app_id") == "quarantine" and row.get("event_type") == "file_touch_summary"
                    and row.get("resource") == "quarantine-quarantine"
                    and row.get("outcome") == "quarantined"
                    and row.get("summary") == "File moved to quarantine"
                    and row.get("telemetry_enabled") is False, "unexpected receipt content")
        secrets = [str(self.root), "private-synthetic", self.token,
                   "synthetic private content", "EICAR", hashlib.sha256(eicar()).hexdigest()]
        secrets += [p.name for p in paths]
        text = raw.decode("utf-8")
        for secret in secrets:
            require(secret not in text, "receipt contains private sample data")
        require(eicar() not in raw, "receipt contains test file content")
        st = receipt.lstat()
        parent = receipt.parent.lstat()
        require(stat.S_IMODE(st.st_mode) == 0o640, f"receipt mode is {stat.S_IMODE(st.st_mode):04o}, expected 0640")
        require(stat.S_ISDIR(parent.st_mode) and stat.S_IMODE(parent.st_mode) == 0o700,
                "receipt directory is not private (0700)")
        require(st.st_uid == os.geteuid() and parent.st_uid == os.geteuid(), "receipt owner is incorrect")
        require(sorted(p.name for p in receipt.parent.iterdir()) == [receipt.name],
                "unexpected files remain in receipt directory")
        return raw

    def dbus_checks(self):
        daemon_path = shutil.which("dbus-daemon", path="/usr/bin:/bin")
        require(daemon_path is not None, "dbus-daemon is required for the D-Bus broker checks")
        wd = load("wcos_dbus")
        require(wd.HAVE_DBUS, "python3-dbus-next is required for the D-Bus broker checks")
        from dbus_next import Message, MessageType, Variant
        from dbus_next.aio import MessageBus

        case = self.root / "d"
        case.mkdir(mode=0o700)
        state = case / "state"
        state.mkdir(mode=0o700)
        procroot = case / "proc"
        (procroot / str(os.getpid())).mkdir(parents=True)
        cgroup = procroot / str(os.getpid()) / "cgroup"
        cgroup.write_text("0::/wcos.slice/app-synthetic_editor.scope\n", encoding="utf-8")
        receipt = case / "receipts" / "receipts.jsonl"
        base = {
            "allow_uids": [os.geteuid()],
            "status_dir": str(state),
            "status_gids": [os.getgid()],
            "rules": [str(SOURCE / "rules" / "wcos-test.yar")],
            "hashes": str(SOURCE / "rules" / "hashes.json"),
        }
        config = case / "broker.json"
        config.write_text(json.dumps(base), encoding="utf-8")
        busconf = case / "bus.conf"
        busconf.write_text(
            '<busconfig><type>session</type>'
            f'<listen>unix:path={case / "bus"}</listen><auth>EXTERNAL</auth>'
            '<policy context="default"><allow send_destination="*" eavesdrop="true"/>'
            '<allow eavesdrop="true"/><allow own="*"/></policy></busconfig>',
            encoding="utf-8")
        previous = self.receipts()
        daemon = subprocess.Popen(
            [daemon_path, f"--config-file={busconf}", "--nofork", "--nopidfile", "--print-address=1"],
            env=self.env, cwd=self.cwd, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            ready, _, _ = select.select([daemon.stdout], [], [], TIMEOUT)
            require(ready, "private D-Bus did not start")
            address = daemon.stdout.readline().decode().strip()
            require(address, "private D-Bus returned no address")

            async def exercise():
                cfg = wd.read_config(str(config))
                require(cfg.receipts_store == "", "D-Bus broker receipts are not disabled by default")
                svc = wd.SecurityService(cfg)
                svc.proc_root = str(procroot)
                svc.config_path = str(config)
                client = None
                try:
                    await asyncio.wait_for(svc.start(address=address), TIMEOUT)
                    client = await asyncio.wait_for(
                        MessageBus(bus_address=address, negotiate_unix_fd=True).connect(), TIMEOUT)

                    async def scan(bad=False, buffer=False):
                        path = self.sample(bad)
                        context = {
                            "app_id": Variant("s", "spoofed-app"),
                            "exe_path": Variant("s", "/home/synthetic-user/private-caller.exe"),
                            "purpose": Variant("s", "self-check"),
                            "content_name": Variant("s", "private-content"),
                        }
                        if buffer:
                            msg = Message(destination=wd.NAME, path=wd.PATH, interface=wd.IFACE,
                                          member="ScanBuffer", signature="aya{sv}",
                                          body=[path.read_bytes(), context])
                        else:
                            msg = Message(destination=wd.NAME, path=wd.PATH, interface=wd.IFACE,
                                          member="ScanPath", signature="sa{sv}", body=[str(path), {}])
                        reply = await asyncio.wait_for(client.call(msg), TIMEOUT)
                        require(reply.message_type == MessageType.METHOD_RETURN,
                                f"D-Bus scan failed: {reply.error_name}")
                        verdict = reply.body[0]["verdict"].value
                        require(verdict == ("malicious" if bad else "clean"),
                                f"unexpected D-Bus scan verdict: {verdict}")

                    def reload(data):
                        config.write_text(json.dumps(data), encoding="utf-8")
                        result = svc.reload_config()
                        require(result[0] == "reloaded", f"D-Bus configuration reload failed: {result}")

                    await scan(False)
                    await scan(True, buffer=True)
                    require(self.receipts() == previous and not receipt.parent.exists(),
                            "default D-Bus broker wrote receipts")
                    self.check("dbus-disabled-by-default")

                    reload(dict(base, receipts_store=str(receipt)))
                    await scan(False)
                    await scan(True, buffer=True)
                    cgroup.write_text(f"0::/wcos.slice/app-{self.token}.scope\n", encoding="utf-8")
                    await scan(False)
                    require(receipt.is_file() and not receipt.is_symlink(), "enabled D-Bus broker wrote no receipts")
                    raw = receipt.read_bytes()
                    rows = [json.loads(line) for line in raw.splitlines()]
                    require([(r.get("resource"), r.get("outcome")) for r in rows] ==
                            [("ScanPath", "clean"), ("ScanBuffer", "denied"), ("ScanPath", "clean")],
                            "unexpected D-Bus scan receipts")
                    for row in rows:
                        require(not self.ar.validate_receipt(row), "invalid D-Bus receipt")
                        require(row.get("event_type") == "scan_verdict" and row.get("telemetry_enabled") is False,
                                "unexpected D-Bus receipt type")
                    require([r.get("app_id") for r in rows] ==
                            ["synthetic_editor", "synthetic_editor", "unknown"],
                            "D-Bus receipt did not redact a sensitive app identifier")
                    text = raw.decode("utf-8")
                    for secret in (str(self.root), "private-synthetic", self.token,
                                   "synthetic private content", "synthetic-user", "private-caller",
                                   "private-content", "spoofed-app", "EICAR",
                                   hashlib.sha256(eicar()).hexdigest()):
                        require(secret not in text, "D-Bus receipt contains private sample data")
                    st = receipt.lstat()
                    parent = receipt.parent.lstat()
                    require(stat.S_IMODE(st.st_mode) == 0o640 and stat.S_IMODE(parent.st_mode) == 0o700,
                            "incorrect D-Bus receipt permissions")
                    require(st.st_uid == os.geteuid() and parent.st_uid == os.geteuid(),
                            "incorrect D-Bus receipt owner")
                    require(self.receipts() == sorted(previous + [receipt]),
                            "D-Bus receipts written outside selected store")
                    self.check("dbus-enabled-local-redacted-permissions")

                    reload(base)
                    await scan(False)
                    require(receipt.read_bytes() == raw, "disabling D-Bus receipts changed existing receipts")
                    require(self.receipts() == sorted(previous + [receipt]),
                            "disabled D-Bus broker wrote additional receipts")
                    self.check("dbus-disabled-again")
                finally:
                    if client is not None:
                        await wd.close_bus(client)
                    await svc.stop()

            asyncio.run(exercise())
        finally:
            stop(daemon)
            daemon.stdout.close()
        return receipt

    def run(self, probe=None):
        config = SOURCE / ("broker.guest.json" if STAGED else "dbus/broker.guest.json")
        cfg = json.loads(regular(config))
        require(not cfg.get("receipts_store"), "default guest broker configuration enables receipts")
        self.check("default-guest-config")

        system_paths = [Path("/var/lib/wcos-security/receipts/receipts.jsonl")]
        before = [snapshot(p) for p in system_paths]
        retained = []

        for mode in ("scan", "serve"):
            case = self.root / mode
            case.mkdir(mode=0o700)
            factory = self.cli if mode == "scan" else self.server
            receipt = case / "receipts" / "receipts.jsonl"
            previous = self.receipts()

            with factory(case) as fn:
                self.scan(fn, False)
                self.scan(fn, True)
            require(self.receipts() == previous, f"{mode}: default broker wrote receipts")
            require(not receipt.parent.exists(), f"{mode}: default broker created receipt directory")
            self.check(f"{mode}-disabled-by-default")

            with factory(case, receipt) as fn:
                paths = [self.scan(fn, False), self.scan(fn, True, quarantine=False)]
                require(not receipt.exists(), f"{mode}: scan without quarantine wrote a receipt")
                paths.append(self.scan(fn, True))
                self.inspect(receipt, 1, paths)
                # A permissive umask must not widen the permissions of later writes.
                old = os.umask(0)
                try:
                    paths.append(self.scan(fn, True))
                finally:
                    os.umask(old)
                saved = self.inspect(receipt, 2, paths)
            require(self.receipts() == sorted(previous + [receipt]), f"{mode}: receipts written outside selected store")
            self.check(f"{mode}-enabled-local-redacted-permissions")

            with factory(case) as fn:
                self.scan(fn, True)
            require(receipt.read_bytes() == saved, f"{mode}: returning to default changed existing receipts")
            require(self.receipts() == sorted(previous + [receipt]), f"{mode}: returning to default wrote receipts")
            self.check(f"{mode}-disabled-again")

            # An explicitly enabled store must not follow a symlink.
            target = case / "untouched"
            target.write_bytes(b"unchanged synthetic target\n")
            link = case / "link.jsonl"
            link.symlink_to(target)
            args = ["scan", "--store", case / "q", "--quarantine", "--json",
                    "--receipts-store", link, self.sample(True)]
            if mode == "serve":
                args = ["serve", "--store", case / "q", "--socket", self.root / "bad",
                        "--receipts-store", link]
            p = subprocess.Popen(self.command(args), cwd=self.cwd, env=self.env,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, start_new_session=True)
            try:
                try:
                    p.communicate(timeout=TIMEOUT)
                except subprocess.TimeoutExpired:
                    raise CheckFailed(f"{mode}: broker did not reject a symlinked receipt store") from None
                require(p.returncode == 2, f"{mode}: broker accepted a symlinked receipt store")
            finally:
                stop(p)
                p.stdout.close()
                p.stderr.close()
            require(target.read_bytes() == b"unchanged synthetic target\n" and link.is_symlink(),
                    f"{mode}: symlink target changed")
            self.check(f"{mode}-symlink-rejected")
            retained.append(receipt)

        retained.append(self.dbus_checks())

        require([snapshot(p) for p in system_paths] == before, "default system receipt store changed")
        require(not self.network_log.exists(), "broker attempted network access")
        self.check("no-broker-network-access")
        if probe is not None:
            probe(retained)
        return self.passed


def drop(user):
    return {"user": user.pw_uid, "group": user.pw_gid, "extra_groups": []}


def guest():
    require(os.geteuid() == 0, "--guest must start as root so it can drop privileges")
    def account(*names, exclude=None):
        for name in names:
            try:
                entry = pwd.getpwnam(name)
            except KeyError:
                continue
            if entry.pw_uid != 0 and entry.pw_uid != exclude:
                return entry
        raise CheckFailed("no unprivileged guest account found: " + ", ".join(names))

    user = account("wcos-user", "nobody")
    other = account("wcos-app", "nobody", "daemon", exclude=user.pw_uid)
    say(f"running as {user.pw_name}; checking access as {other.pw_name}")
    require(user.pw_uid != 0 and other.pw_uid != 0 and user.pw_uid != other.pw_uid,
            "guest test accounts are not distinct unprivileged users")
    system_receipt = Path("/var/lib/wcos-security/receipts/receipts.jsonl")
    before = snapshot(system_receipt)
    installed = Path("/etc/wcos/security/broker.json")
    if os.path.lexists(installed):
        cfg = json.loads(installed.read_text(encoding="utf-8"))
        require(isinstance(cfg, dict) and not cfg.get("receipts_store"),
                "installed broker configuration enables receipts")
        say("CHECK installed-guest-config PASS")
    else:
        say("installed guest broker configuration is absent")

    with tempfile.TemporaryDirectory(prefix="wbr-", dir="/tmp") as tmp:
        base = Path(tmp)
        os.chmod(base, 0o711)
        work = base / "u"
        work.mkdir(mode=0o700)
        os.chown(work, user.pw_uid, user.pw_gid)
        control_r, control_w = os.pipe()
        status_r, status_w = os.pipe()
        proc = None
        try:
            proc = subprocess.Popen(
                [sys.executable, "-u", "-I", "-B", str(Path(__file__).resolve()),
                 "--inner", str(work), "--control-fd", str(control_r), "--status-fd", str(status_w)],
                pass_fds=(control_r, status_w), start_new_session=True, **drop(user))
            os.close(control_r)
            control_r = -1
            os.close(status_w)
            status_w = -1
            with os.fdopen(status_r, "rb") as status:
                status_r = -1
                deadline = time.monotonic() + 560
                data = b""
                while b"\n" not in data:
                    remaining = deadline - time.monotonic()
                    require(remaining > 0, "guest verification timed out")
                    ready, _, _ = select.select([status], [], [], remaining)
                    require(ready, "guest verification timed out")
                    chunk = os.read(status.fileno(), 4096)
                    if not chunk:
                        break
                    data += chunk
            if data:
                paths = json.loads(data.decode())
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
                result = subprocess.run([sys.executable, "-I", "-B", "-c", code, *paths],
                                        capture_output=True, timeout=30, **drop(other))
                require(result.returncode == 0, "another unprivileged user could read receipts")
                say("CHECK other-user-access-denied PASS")
                os.write(control_w, b"1")
            rc = proc.wait(timeout=30)
            require(rc == 0 and bool(data), f"unprivileged guest verification failed with exit {rc}")
        finally:
            if proc is not None:
                stop(proc)
            for fd in (control_r, control_w, status_r, status_w):
                if fd >= 0:
                    os.close(fd)
    require(snapshot(system_receipt) == before, "default system receipt store changed")



def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__)
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--stage", metavar="DIR", help="create a new --extra-units directory")
    group.add_argument("--guest", action="store_true", help="run as guest root, dropping to wcos-user")
    ap.add_argument("--inner", help=argparse.SUPPRESS)
    ap.add_argument("--control-fd", type=int, help=argparse.SUPPRESS)
    ap.add_argument("--status-fd", type=int, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)

    def cancelled(signum, frame):
        raise CheckFailed(f"cancelled by signal {signum}")

    signal.signal(signal.SIGTERM, cancelled)
    try:
        if args.stage:
            stage(args.stage)
            return 0
        verify_manifest()
        if args.guest:
            require(STAGED, "--guest requires a staged bundle")
            guest()
        else:
            require(os.geteuid() != 0, "run the host verification as an unprivileged user")
            with contextlib.ExitStack() as stack:
                if args.inner:
                    root = Path(args.inner)
                else:
                    root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="wbr-", dir="/tmp")))
                os.chmod(root, 0o700)

                def probe(paths):
                    os.write(args.status_fd, (json.dumps([str(p) for p in paths]) + "\n").encode())
                    require(os.read(args.control_fd, 1) == b"1", "cross-user permission check failed")

                v = Verification(root)
                v.monitor_network()
                v.run(probe if args.inner else None)
        if not args.inner:
            say("RESULT PASS")
        return 0
    except Exception as exc:
        say(f"RESULT FAIL: {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
