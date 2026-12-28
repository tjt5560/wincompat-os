# SPDX-License-Identifier: MPL-2.0
"""Publish the Security Center report for the desktop session."""

from __future__ import annotations

import argparse
import asyncio
import grp
import json
import os
import pwd
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

STATUS_DIR = "run/wcos/security-status"
STATUS_FILE = STATUS_DIR + "/status.json"
MONITORING_PRIVATE_DIR = "run/wcos/.wcos-monitoring-status"
FIREWALL_COLLECTED = "/run/wcos-firewall-collector/result.json"
INTERVAL = 60.0
TIMEOUT = 60.0
BROKER_TIMEOUT = 5.0
SYSTEM_BUS = "unix:path=/run/dbus/system_bus_socket"


def check_accounts(root: Path, system: bool = False) -> int:
    """Return the wcos-users gid, refusing access by the application account."""
    groups = {}
    users = {}
    for line in (root / "etc/group").read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) != 4:
            raise ValueError("malformed group database")
        if fields[0] == "wcos-users":
            if fields[0] in groups:
                raise ValueError("duplicate wcos-users group")
            groups[fields[0]] = (int(fields[2]), [m for m in fields[3].split(",") if m])
    for line in (root / "etc/passwd").read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) != 7:
            raise ValueError("malformed account database")
        if fields[0] in ("wcos-user", "wcos-app"):
            if fields[0] in users:
                raise ValueError(f"duplicate account: {fields[0]}")
            users[fields[0]] = int(fields[3])
    if "wcos-users" not in groups:
        raise ValueError("missing wcos-users group")
    for name in ("wcos-user", "wcos-app"):
        if name not in users:
            raise ValueError(f"missing account: {name}")
    gid, members = groups["wcos-users"]
    if "wcos-app" in members or users["wcos-app"] == gid:
        raise ValueError("wcos-app must not be in wcos-users")
    if "wcos-user" not in members and users["wcos-user"] != gid:
        raise ValueError("wcos-user must be in wcos-users")
    if system:
        group = grp.getgrnam("wcos-users")
        app = pwd.getpwnam("wcos-app")
        if group.gr_gid != gid:
            raise ValueError("inconsistent wcos-users group")
        if gid in os.getgrouplist("wcos-app", app.pw_gid) or "wcos-app" in group.gr_mem:
            raise ValueError("wcos-app must not be in wcos-users")
    return gid


def check_path(root: Path, path: Path) -> None:
    current = root
    for part in (None, *path.relative_to(root).parts):
        if part is not None:
            current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            return
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing unsafe directory: {current}")


def prepare_directory(root: Path, gid: int, owner: int) -> Path:
    parent = root / "run/wcos"
    directory = root / STATUS_DIR
    check_path(root, directory)
    if not parent.exists():
        parent.mkdir(mode=0o755)
        os.chmod(parent, 0o755)
        os.chown(parent, owner, owner if owner != 0 else 0)
    pst = os.lstat(parent)
    if pst.st_uid != owner or pst.st_mode & 0o022:
        raise ValueError(f"unsafe runtime parent directory: {parent}")
    if not directory.exists():
        directory.mkdir(mode=0o700)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fchown(fd, owner, gid)
        os.fchmod(fd, 0o2750)
    finally:
        os.close(fd)
    return directory


def clear_monitoring_private(root: Path) -> None:
    directory = root / MONITORING_PRIVATE_DIR
    check_path(root, directory)
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return
    try:
        for name in os.listdir(fd):
            os.unlink(name, dir_fd=fd)
    finally:
        os.close(fd)
    directory.rmdir()


def cleanup(root: Path) -> None:
    directory = root / STATUS_DIR
    check_path(root, directory)
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return
    try:
        for name in os.listdir(fd):
            if name == "status.json" or (
                name.startswith(".wcos-security-status-") and name.endswith(".tmp")
            ):
                os.unlink(name, dir_fd=fd)
    finally:
        os.close(fd)
    clear_monitoring_private(root)


def unavailable(reason: str) -> dict:
    return {"state": "unavailable", "degraded_reason": reason}


def map_broker_status(reply) -> dict:
    """Validate a GetStatus reply and map it to the Security Center input."""
    from dbus_next import MessageType, Variant

    def require(condition: bool) -> None:
        if not condition:
            raise ValueError("malformed broker status")

    if reply is None or reply.message_type == MessageType.ERROR:
        return unavailable("broker_status_unavailable")
    try:
        require(reply.message_type == MessageType.METHOD_RETURN)
        require(reply.signature == "a{sv}" and len(reply.body) == 1)
        data = reply.body[0]
        require(isinstance(data, dict))

        def get(obj: dict, key: str, signature: str):
            require(isinstance(obj, dict) and key in obj)
            value = obj[key]
            require(isinstance(value, Variant) and value.signature == signature)
            expected = {"s": str, "t": int, "b": bool, "as": list, "aa{sv}": list}[signature]
            require(type(value.value) is expected)
            if signature == "t":
                require(0 <= value.value < 2**64)
            if signature == "as":
                require(all(isinstance(item, str) for item in value.value))
            return value.value

        engine = get(data, "engine", "s")
        require(engine in ("ready", "starting", "blocked"))
        get(data, "defs_version", "s")
        source = get(data, "defs_source", "s")
        require(source in ("builtin", "signed"))
        if source == "signed":
            get(data, "defs_created", "t")
            get(data, "defs_expires", "t")
        else:
            require("defs_created" not in data and "defs_expires" not in data)

        record = get(data, "detection_record", "s")
        require(record in ("ok", "unavailable"))
        detections = get(data, "detections", "aa{sv}")
        require(len(detections) <= 8)
        for entry in detections:
            get(entry, "time", "t")
            names = get(entry, "names", "as")
            require(len(names) <= 8 and all(len(n) <= 128 and n.isprintable() for n in names))
            get(entry, "app_id", "s")
        if record == "ok":
            get(data, "detections_total", "t")
        else:
            require("detections_total" not in data)
        get(data, "detections_dropped", "b")

        if "not_inspected" in data:
            entries = get(data, "not_inspected", "aa{sv}")
            require(len(entries) <= 8)
            for entry in entries:
                get(entry, "time", "t")
                get(entry, "app_id", "s")
                get(entry, "formats", "as")
        if "not_inspected_dropped" in data:
            get(data, "not_inspected_dropped", "b")
    except (ValueError, TypeError, AttributeError, KeyError):
        return unavailable("broker_status_invalid")

    if engine == "ready":
        return {"state": "ready"}
    if engine == "starting":
        return {"state": "degraded", "degraded_reason": "broker_starting"}
    return unavailable("broker_blocked")


async def fetch_broker_status(address: str, activate: bool) -> dict:
    from dbus_next import Message
    from dbus_next.aio import MessageBus
    from dbus_next.constants import MessageFlag

    bus = MessageBus(bus_address=address)
    try:
        await bus.connect()
        reply = await bus.call(Message(
            destination="org.wcos.Security1",
            path="/org/wcos/Security1",
            interface="org.wcos.Security1",
            member="GetStatus",
            flags=MessageFlag.NONE if activate else MessageFlag.NO_AUTOSTART,
        ))
        return map_broker_status(reply)
    finally:
        if getattr(bus, "_sock", None) is not None:
            try:
                bus.disconnect()
                await asyncio.wait_for(asyncio.shield(bus.wait_for_disconnect()), 1)
            except (Exception, asyncio.CancelledError):
                pass
        for attr in ("_stream", "_sock"):
            try:
                getattr(bus, attr).close()
            except (AttributeError, OSError):
                pass


def query_worker(args: list[str]) -> int:
    os.umask(0o077)
    try:
        if len(args) != 3 or args[0] not in ("system", "test") or args[2] not in ("0", "1"):
            return 2
        if args[0] == "system":
            if os.geteuid() != 0:
                return 2
            address = SYSTEM_BUS
        else:
            address = args[1]
            if not address.startswith("unix:path="):
                return 2
        result = asyncio.run(fetch_broker_status(address, args[2] == "1"))
    except Exception:
        result = unavailable("broker_status_unavailable")
    print(json.dumps(result))
    return 0


class Publisher:
    def __init__(self, root: Path, test: bool):
        self.root = root
        self.test = test
        self.owner = os.geteuid() if test else 0
        self.stop = threading.Event()
        self.seen: set[str] = set()
        self.test_bus_address: str | None = None
        self.broker_timeout = BROKER_TIMEOUT
        self.broker_queried = False
        self.monitoring_health: str | None = None
        self.firewall_collected = False

    def set_monitoring_health(self, value: str) -> None:
        """Enable forwarding of one private health record."""
        try:
            valid = (
                isinstance(value, str) and value.startswith("/")
                and not value.endswith("/")
                and not any(part in ("", ".", "..") for part in value.split("/")[1:])
                and not any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in value)
                and len(os.fsencode(value)) <= 4096
            )
        except UnicodeError:
            valid = False
        if not valid:
            raise ValueError("invalid monitoring health path")
        status = "/" + STATUS_DIR
        private = "/" + MONITORING_PRIVATE_DIR
        if (value == status or value.startswith(status + "/")
                or value == private or value.startswith(private + "/")):
            raise ValueError("monitoring health path must be outside the published status directory")
        self.monitoring_health = value

    def path(self, absolute: str) -> str:
        if not isinstance(absolute, str) or not absolute.startswith("/") or ".." in Path(absolute).parts:
            raise ValueError("invalid security input path")
        return str(self.root / absolute.lstrip("/"))

    def command(self) -> list[str]:
        config_path = self.root / "etc/wcos/security/broker.json"
        check_path(self.root, config_path.parent)
        fd = os.open(config_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise ValueError("broker configuration is not a regular file")
            config = json.loads(handle.read(1 << 20))
        if not isinstance(config, dict):
            raise ValueError("broker configuration is not an object")
        cmd = [
            sys.executable, "-B", "-E",
            str(self.root / "usr/lib/wcos/security/security_center_status.py"),
            "--defs-dir=" + self.path(config.get("defs_store_dir", "/var/lib/wcos/security/definitions")),
            "--keys-dir=" + self.path(config.get("defs_keys_dir", "/usr/lib/wcos/security/keys")),
            "--quarantine-dir=" + self.path("/var/lib/wcos-sec/quarantine"),
        ]
        if config.get("alerts_log_path") is not None:
            cmd.append("--alerts-log=" + self.path(config["alerts_log_path"]))
        for flag, location in (
            ("--permissions-store", "/var/lib/wcos-security/app-permissions.json"),
            ("--receipts-store", "/var/lib/wcos-security/receipts/receipts.jsonl"),
        ):
            path = self.path(location)
            if os.path.lexists(path):
                self.seen.add(flag)
            if flag in self.seen:
                cmd.append(flag + "=" + path)
        if self.monitoring_health is not None:
            # Forward even when the record is missing so the report is degraded.
            cmd.append("--monitoring-health=" + self.path(self.monitoring_health))
        if self.firewall_collected:
            # Forward even when the result is missing so the report shows unknown.
            cmd.append("--firewall-collected=" + self.path(FIREWALL_COLLECTED))
        cmd.append("--output=" + str(self.root / STATUS_FILE))
        return cmd

    def query_broker(self) -> dict | None:
        if not self.test and os.geteuid() != 0:
            raise ValueError("security status publisher must run as root")
        activate = not self.broker_queried
        self.broker_queried = True
        if self.test:
            if not self.test_bus_address:
                return unavailable("broker_status_unavailable")
            mode, address = "test", self.test_bus_address
        else:
            mode, address = "system", SYSTEM_BUS
        cmd = [
            sys.executable, "-B", "-E", str(Path(__file__).resolve()),
            "_query-broker", mode, address, "1" if activate else "0",
        ]
        try:
            proc = subprocess.Popen(
                cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/nonexistent",
                     "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8"},
            )
        except OSError:
            return unavailable("broker_status_unavailable")
        deadline = time.monotonic() + self.broker_timeout
        try:
            while True:
                if self.stop.is_set():
                    return None
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return unavailable("broker_status_timeout")
                try:
                    out, _ = proc.communicate(timeout=min(0.05, remaining))
                    break
                except subprocess.TimeoutExpired:
                    continue
            if proc.returncode != 0 or len(out) > 4096:
                return unavailable("broker_status_unavailable")
            try:
                result = json.loads(out)
            except (ValueError, UnicodeDecodeError):
                return unavailable("broker_status_invalid")
            if (not isinstance(result, dict)
                    or result.get("state") not in ("ready", "degraded", "unavailable")):
                return unavailable("broker_status_invalid")
            return result
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.communicate()

    def publish(self) -> bool:
        try:
            return self._publish()
        except (OSError, ValueError, RuntimeError, KeyError):
            # A failed refresh must not leave the previous report visible.
            cleanup(self.root)
            raise

    def _publish(self) -> bool:
        if self.monitoring_health is None:
            return self._publish_report()
        try:
            return self._publish_report()
        finally:
            clear_monitoring_private(self.root)

    def _publish_report(self) -> bool:
        gid = check_accounts(self.root, system=not self.test)
        directory = prepare_directory(self.root, gid, self.owner)
        output = self.root / STATUS_FILE
        if os.path.lexists(output) and not stat.S_ISREG(os.lstat(output).st_mode):
            raise ValueError("refusing unsafe status file")
        cmd = self.command()
        broker = self.query_broker()
        if broker is None or self.stop.is_set():
            return False
        check_path(self.root, directory)
        published = output
        if self.monitoring_health is not None:
            # Check the optional report before making it visible to the desktop.
            private_dir = self.root / MONITORING_PRIVATE_DIR
            private_dir.mkdir(mode=0o700)
            os.chown(private_dir, self.owner, gid)
            os.chmod(private_dir, 0o2700)
            output = private_dir / "status.json"
            if os.path.lexists(published):
                # Preserve the status command's checks on the previous report.
                source = os.open(published, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(source, "rb") as handle:
                    if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                        raise ValueError("refusing unsafe status file")
                    previous = handle.read(65537)
                dest = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(dest, "wb") as handle:
                    handle.write(previous)
            cmd = ["--output=" + str(output) if arg == "--output=" + str(published) else arg
                   for arg in cmd]
        fd, temporary = tempfile.mkstemp(
            prefix=".wcos-security-status-broker-", suffix=".tmp", dir=directory
        )
        errors = None
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                os.fchmod(handle.fileno(), 0o600)
                json.dump(broker, handle)
            cmd.append("--broker-status=" + temporary)
            if self.monitoring_health is not None:
                errors = tempfile.TemporaryFile()
            proc = subprocess.Popen(
                cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errors,
                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/nonexistent",
                     "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8"},
            )
            deadline = time.monotonic() + TIMEOUT
            try:
                while proc.poll() is None:
                    if self.stop.wait(0.05):
                        return False
                    if time.monotonic() >= deadline:
                        raise TimeoutError("security status command timed out")
                if self.stop.is_set():
                    return False
                if proc.returncode != 0:
                    raise RuntimeError(f"security status command exited with {proc.returncode}")
            finally:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()
        finally:
            try:
                if errors is not None:
                    with errors:
                        errors.seek(0)
                        raw = errors.read(65537)
                        if len(raw) > 65536:
                            sys.stderr.write("wcos-security-status: security status command reported an error\n")
                        elif raw:
                            message = raw.decode("utf-8", errors="replace")
                            for private in sorted(self.private_monitoring_paths(), key=len, reverse=True):
                                message = message.replace(private, "<private>")
                            sys.stderr.write(message)
            finally:
                try:
                    os.unlink(temporary)
                except FileNotFoundError:
                    pass
        st = os.lstat(output)
        if (not stat.S_ISREG(st.st_mode) or st.st_size > 65536
                or stat.S_IMODE(st.st_mode) != 0o640
                or st.st_uid != self.owner or st.st_gid != gid):
            raise ValueError("published security status has unsafe permissions or size")
        if self.monitoring_health is not None:
            self.check_monitoring_privacy(output)
            check_path(self.root, directory)
            if os.path.lexists(published) and not stat.S_ISREG(os.lstat(published).st_mode):
                raise ValueError("refusing unsafe status file")
            os.replace(output, published)
        return True

    def private_monitoring_paths(self) -> set[str]:
        assert self.monitoring_health is not None
        paths = set()
        for value in (self.monitoring_health, self.path(self.monitoring_health)):
            paths.add(value)
            parent = os.path.dirname(value)
            if parent and parent != "/":
                paths.add(parent)
        return paths

    def check_monitoring_privacy(self, output: Path) -> None:
        fd = os.open(output, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            data = handle.read(65537)
        try:
            report = json.loads(data)
        except (ValueError, UnicodeError, RecursionError):
            raise ValueError("published security status is invalid") from None
        if len(data) > 65536 or not isinstance(report, dict):
            raise ValueError("published security status is invalid")
        private = self.private_monitoring_paths()

        def contains(value) -> bool:
            if isinstance(value, str):
                return any(path in value for path in private)
            if isinstance(value, list):
                return any(contains(item) for item in value)
            if isinstance(value, dict):
                return any(contains(key) or contains(item) for key, item in value.items())
            return False

        try:
            leaked = contains(report)
        except RecursionError:
            raise ValueError("published security status is invalid") from None
        if leaked:
            raise ValueError("published security status contains a private monitoring path")

    def run(self, interval: float, once: bool) -> int:
        def request_stop(signum, frame):
            self.stop.set()

        previous = {s: signal.signal(s, request_stop) for s in (signal.SIGTERM, signal.SIGINT)}
        result = 0
        try:
            cleanup(self.root)
            first = True
            while not self.stop.is_set():
                if not self.publish():
                    break
                if first:
                    notify_ready()
                    first = False
                if once:
                    return 0
                self.stop.wait(interval)
        except (OSError, ValueError, RuntimeError, KeyError) as exc:
            print(f"wcos-security-status: {exc}", file=sys.stderr)
            result = 1
        try:
            cleanup(self.root)
        except (OSError, ValueError) as exc:
            print(f"wcos-security-status: cleanup failed: {exc}", file=sys.stderr)
            result = 1
        finally:
            for s, handler in previous.items():
                signal.signal(s, handler)
        return result


def notify_ready() -> None:
    address = os.environ.get("NOTIFY_SOCKET")
    if not address:
        return
    if address.startswith("@"):
        address = "\0" + address[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.connect(address)
        sock.sendall(b"READY=1")


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    arguments = sys.argv[1:] if argv is None else argv
    if arguments and arguments[0] == "_query-broker":
        return query_worker(list(arguments[1:]))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("run", "cleanup"))
    parser.add_argument("--test-root", help="use an existing temporary root for host-only testing")
    parser.add_argument("--interval", type=float, default=INTERVAL)
    parser.add_argument("--once", action="store_true", help="publish once and leave the report (testing only)")
    parser.add_argument("--test-bus-address", help="private Unix D-Bus address (testing only)")
    parser.add_argument("--monitoring-health", metavar="PATH",
                        help="optional absolute path to a private monitoring health record (disabled by default)")
    parser.add_argument("--firewall-collected", action="store_true",
                        help="publish the separate firewall collector's result (disabled by default)")
    args = parser.parse_args(argv)
    try:
        test = args.test_root is not None
        if test:
            root = Path(os.path.abspath(args.test_root))
            if root == Path("/") or not root.is_dir() or ".." in Path(args.test_root).parts:
                raise ValueError("invalid test root")
            for path in (root, *root.parents):
                if path.is_symlink():
                    raise ValueError(f"refusing symlink: {path}")
        else:
            root = Path("/")
            if os.geteuid() != 0:
                raise ValueError("security status publisher must run as root")
            if args.once or args.interval != INTERVAL:
                raise ValueError("--once and --interval require --test-root")
        if args.test_bus_address is not None:
            if not test:
                raise ValueError("--test-bus-address requires --test-root")
            if not args.test_bus_address.startswith("unix:path=") or ";" in args.test_bus_address:
                raise ValueError("test bus address must be a Unix socket path")
        if not 0 < args.interval < float("inf"):
            raise ValueError("interval must be positive and finite")
        if args.action == "cleanup":
            cleanup(root)
            return 0
        publisher = Publisher(root, test)
        publisher.test_bus_address = args.test_bus_address
        if args.monitoring_health is not None:
            publisher.set_monitoring_health(args.monitoring_health)
        publisher.firewall_collected = args.firewall_collected
        return publisher.run(args.interval, args.once)
    except (OSError, ValueError) as exc:
        print(f"wcos-security-status: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
