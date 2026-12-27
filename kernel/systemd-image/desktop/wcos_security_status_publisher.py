# SPDX-License-Identifier: MPL-2.0
"""Publish the Security Center report for the desktop session."""

from __future__ import annotations

import argparse
import grp
import json
import os
import pwd
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

STATUS_DIR = "run/wcos/security-status"
STATUS_FILE = STATUS_DIR + "/status.json"
INTERVAL = 60.0
TIMEOUT = 60.0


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


class Publisher:
    def __init__(self, root: Path, test: bool):
        self.root = root
        self.test = test
        self.owner = os.geteuid() if test else 0
        self.stop = threading.Event()
        self.seen: set[str] = set()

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
        cmd.append("--output=" + str(self.root / STATUS_FILE))
        return cmd

    def publish(self) -> bool:
        gid = check_accounts(self.root, system=not self.test)
        prepare_directory(self.root, gid, self.owner)
        output = self.root / STATUS_FILE
        if os.path.lexists(output) and not stat.S_ISREG(os.lstat(output).st_mode):
            raise ValueError("refusing unsafe status file")
        proc = subprocess.Popen(
            self.command(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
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
        st = os.lstat(output)
        if (not stat.S_ISREG(st.st_mode) or st.st_size > 65536
                or stat.S_IMODE(st.st_mode) != 0o640
                or st.st_uid != self.owner or st.st_gid != gid):
            raise ValueError("published security status has unsafe permissions or size")
        return True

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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("run", "cleanup"))
    parser.add_argument("--test-root", help="use an existing temporary root for host-only testing")
    parser.add_argument("--interval", type=float, default=INTERVAL)
    parser.add_argument("--once", action="store_true", help="publish once and leave the report (testing only)")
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
        if not 0 < args.interval < float("inf"):
            raise ValueError("interval must be positive and finite")
        if args.action == "cleanup":
            cleanup(root)
            return 0
        return Publisher(root, test).run(args.interval, args.once)
    except (OSError, ValueError) as exc:
        print(f"wcos-security-status: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
