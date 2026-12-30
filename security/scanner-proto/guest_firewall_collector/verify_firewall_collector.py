#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Verify the separate read-only firewall collector in the system's network namespace.

Stage a new injection directory with --stage DIR, then inject it into a disposable
guest with --extra-units. Run without arguments as root for the host checks.
"""
from __future__ import annotations

import argparse
import ctypes
import errno
import hashlib
import json
import os
import platform
import pwd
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
PROTO = HERE if STAGED else HERE.parent
FIREWALL = HERE if STAGED else HERE.parents[1] / "firewall"
GUEST_DIR = Path("usr/local/lib/wcos-firewall-collector-test")
UNIT = "wcos-firewall-collector-test.service"
DESKTOP = "wcos-security-status.service"
SCANNER_MODULES = (
    "amsi_stub", "archive_scan", "behavioural_cli", "behavioural_rules",
    "crash_rollback", "definitions", "firewall_live_collector",
    "installer_image_verify", "ipc", "live_usb_trust", "quarantine", "sandbox",
    "security_center_status", "security_system_check", "wcos_broker",
    "wcos_dbus", "wcos_scan",
)
FILES = tuple(name + ".py" for name in SCANNER_MODULES) + (
    "wcos_fw.py", "fw_policy.py", "verify_firewall_collector.py", "desktop-status.reference",
)
CLONE_NEWNET = 0x40000000
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
POLICY = """version = 1
[inbound]
allow_icmpv6_nd = true
allow_dhcp_client = true
[outbound]
default = "deny"
[wineserver]
network = "deny"
"""

EXPECTED_SERVICE = {
    "User": "root",
    "Group": "root",
    "NoNewPrivileges": "yes",
    "ProtectSystem": "strict",
    "ProtectHome": "yes",
    "PrivateTmp": "disconnected",
    "PrivateNetwork": "yes",
    "RestrictAddressFamilies": "AF_UNIX",
    "ProtectKernelTunables": "yes",
    "ProtectKernelModules": "yes",
    "ProtectControlGroups": "yes",
    "LockPersonality": "yes",
}


class CheckFailed(Exception):
    pass


def require(condition, message):
    if not condition:
        raise CheckFailed(message)


def say(message):
    print("FIREWALL-COLLECTOR: " + message, flush=True)


def passed(name):
    say(f"CHECK {name} PASS")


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
    for name in FILES:
        if name == "verify_firewall_collector.py":
            source = HERE
        elif name == "desktop-status.reference":
            source = HERE
        elif name in ("wcos_fw.py", "fw_policy.py"):
            source = FIREWALL
        else:
            source = PROTO
        files[name] = regular(source / name)
    unit = regular(HERE / UNIT)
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
            put(GUEST_DIR / name, data, 0o755 if name == "verify_firewall_collector.py" else 0o644)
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
    require(isinstance(manifest, dict) and set(manifest) == set(FILES), "invalid bundle manifest")
    for name, expected in manifest.items():
        require(digest(regular(HERE / name)) == expected, f"staged file changed: {name}")
    actual = set()
    for p in HERE.iterdir():
        require(not p.is_symlink() and p.is_file(), "unexpected entry in staged bundle")
        actual.add(p.name)
    require(actual == set(FILES) | {"manifest.json"}, "unexpected or missing files in staged bundle")
    passed("bundle-integrity")


def find_nft():
    path = shutil.which("nft", path=ENV["PATH"])
    require(path is not None, "nft is not installed")
    return path


def namespace():
    return os.readlink("/proc/self/ns/net")


def run(args, script=None, check=True, **kwargs):
    env = kwargs.pop("env", ENV)
    p = subprocess.run(args, input=script, capture_output=True, text=True, timeout=90,
                       env=env, cwd="/", check=False, **kwargs)
    if check:
        require(p.returncode == 0, f"{Path(args[0]).name} exited with {p.returncode}")
    return p


def clean_rules(value):
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if key == "counter" and isinstance(item, dict):
                result[key] = {k: clean_rules(v) for k, v in item.items() if k not in ("packets", "bytes")}
            else:
                result[key] = clean_rules(item)
        return result
    if isinstance(value, list):
        return [clean_rules(item) for item in value]
    return value


def ruleset(nft):
    doc = json.loads(run([nft, "-j", "list", "ruleset"]).stdout)
    require(isinstance(doc, dict) and isinstance(doc.get("nftables"), list), "invalid nftables listing")
    return clean_rules([item for item in doc["nftables"] if "metainfo" not in item])


def file_snapshot(path):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if stat.S_ISREG(st.st_mode):
        return (st.st_mode, st.st_uid, st.st_gid, st.st_mtime_ns, digest(path.read_bytes()))
    if stat.S_ISLNK(st.st_mode):
        return (st.st_mode, os.readlink(path))
    return (st.st_mode, st.st_uid, st.st_gid)


def installed_snapshot():
    paths = [Path("/etc/wcos/firewall.toml"), Path("/run/wcos/firewall.state")]
    state = Path("/var/lib/wcos/fw")
    paths.append(state)
    if state.is_dir() and not state.is_symlink():
        paths.extend(sorted(state.iterdir()))
    collector = Path("/run/wcos-firewall-collector")
    paths.append(collector)
    if collector.is_dir() and not collector.is_symlink():
        paths.extend(sorted(collector.iterdir()))
    return {str(p): file_snapshot(p) for p in paths}


def parse_unit(texts):
    values = {}
    for text in texts:
        section = None
        pending = ""
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if line.endswith("\\"):
                pending += line[:-1] + " "
                continue
            line = pending + line
            pending = ""
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1]
                continue
            if section != "Service" or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key, value = key.strip(), value.strip()
            if key == "RestrictAddressFamilies" and value and values.get(key):
                values[key] += " " + value
            else:
                values[key] = value
        require(not pending, "desktop service contains an incomplete continuation")
    return values


def check_unit_values(values):
    for key, expected in EXPECTED_SERVICE.items():
        require(values.get(key) == expected, f"desktop service restriction changed: {key}")
    require(not values.get("NetworkNamespacePath"), "desktop service has a custom network namespace")


def desktop_snapshot(guest):
    if not guest:
        path = HERE / "desktop-status.reference"
        data = regular(path)
        check_unit_values(parse_unit([data.decode("utf-8")]))
        return {"reference": digest(data)}

    systemctl = shutil.which("systemctl", path=ENV["PATH"])
    require(systemctl is not None, "systemctl is not installed")
    properties = [
        "LoadState", "ActiveState", "MainPID", "FragmentPath", "DropInPaths",
        "NeedDaemonReload", "NetworkNamespacePath", "PrivateTmpEx", *EXPECTED_SERVICE,
    ]
    output = run([systemctl, "show", DESKTOP, "--no-pager",
                  "--property=" + ",".join(properties)]).stdout
    props = {}
    for line in output.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            props[key] = value
    require(props.get("LoadState") == "loaded", "desktop status service is not loaded")
    require(props.get("ActiveState") == "active", "desktop status service is not active")
    require(props.get("NeedDaemonReload") == "no", "desktop status service needs a daemon reload")
    runtime = dict(props)
    # systemd exposes PrivateTmp as a boolean and the disconnected mode through PrivateTmpEx.
    if "PrivateTmpEx" in props:
        require(props.get("PrivateTmp") in ("yes", "disconnected"),
                "desktop service restriction changed: PrivateTmp")
        runtime["PrivateTmp"] = props["PrivateTmpEx"]
    check_unit_values(runtime)

    fragment = props.get("FragmentPath", "")
    require(fragment.startswith("/"), "desktop status service has no unit file")
    paths = [Path(fragment), *(Path(p) for p in props.get("DropInPaths", "").split())]
    texts = []
    files = {}
    for path in paths:
        require(path.is_absolute(), "invalid desktop service file path")
        data = path.read_bytes()
        texts.append(data.decode("utf-8"))
        files[str(path)] = (digest(data), file_snapshot(path))
    check_unit_values(parse_unit(texts))

    pid = int(props.get("MainPID", "0"))
    require(pid > 0, "desktop status service has no main process")
    service_ns = os.readlink(f"/proc/{pid}/ns/net")
    require(service_ns != os.readlink("/proc/1/ns/net"),
            "desktop status service shares the system's network namespace")
    status = {}
    for line in Path(f"/proc/{pid}/status").read_text(encoding="ascii").splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            if key in ("NoNewPrivs", "Seccomp", "Uid"):
                status[key] = value.strip()
    require(status.get("NoNewPrivs") == "1", "desktop status service does not enforce no-new-privileges")
    require(status.get("Seccomp") == "2", "desktop status service does not enforce a seccomp filter")
    require(status.get("Uid", "").split() == ["0", "0", "0", "0"],
            "desktop status service is not running as root")
    return {"properties": props, "files": files, "namespace": service_ns, "status": status}


def restrict_sockets():
    machine = platform.machine()
    if machine == "x86_64":
        arch, socket_nr, socketpair_nr = 0xC000003E, 41, 53
    elif machine == "aarch64":
        arch, socket_nr, socketpair_nr = 0xC00000B7, 198, 199
    else:
        raise CheckFailed("socket restriction is unsupported on this architecture")

    class Filter(ctypes.Structure):
        _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte),
                    ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint)]

    class Program(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(Filter))]

    load, equal, ret = 0x20, 0x15, 0x06
    allow = 0x7FFF0000
    deny = 0x00050000 | errno.EAFNOSUPPORT
    kill = 0x80000000
    instructions = [
        (load, 0, 0, 4),             # architecture
        (equal, 1, 0, arch),
        (ret, 0, 0, kill),
        (load, 0, 0, 0),             # system call number
        (equal, 2, 0, socket_nr),
        (equal, 1, 0, socketpair_nr),
        (ret, 0, 0, allow),
        (load, 0, 0, 16),            # first argument: address family
        (equal, 1, 0, 1),            # AF_UNIX
        (ret, 0, 0, deny),
        (ret, 0, 0, allow),
    ]
    filters = (Filter * len(instructions))(*(Filter(*item) for item in instructions))
    program = Program(len(instructions), filters)
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.restype = ctypes.c_int
    require(libc.prctl(38, 1, 0, 0, 0) == 0, "cannot set no-new-privileges")
    require(libc.prctl(22, 2, ctypes.byref(program), 0, 0) == 0, "cannot restrict socket address families")


def isolate():
    parent = namespace()
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(CLONE_NEWNET) != 0:
        error = ctypes.get_errno()
        raise CheckFailed(f"cannot create an isolated network namespace: {os.strerror(error)}")
    require(namespace() != parent, "network namespace isolation failed")


def reader_child(clock, arguments):
    import runpy
    import socket

    isolate()
    restrict_sockets()
    for family, kind in (
        (socket.AF_INET, socket.SOCK_STREAM),
        (socket.AF_INET6, socket.SOCK_STREAM),
        (socket.AF_NETLINK, socket.SOCK_RAW),
    ):
        try:
            sock = socket.socket(family, kind)
        except OSError as exc:
            require(exc.errno == errno.EAFNOSUPPORT, "unexpected error while checking socket restriction")
        else:
            sock.close()
            raise CheckFailed("reader could open a restricted socket")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM):
        pass

    if clock == "boot":
        original = time.clock_gettime

        def advanced(clock_id):
            value = original(clock_id)
            return value + 301 if clock_id == time.CLOCK_BOOTTIME else value

        time.clock_gettime = advanced
    else:
        require(clock == "normal", "invalid reader clock")
    target = str(PROTO / "security_center_status.py")
    sys.argv = [target, *arguments]
    runpy.run_path(target, run_name="__main__")


def drop_capabilities():
    class Header(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]

    class Data(ctypes.Structure):
        _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32),
                    ("inheritable", ctypes.c_uint32)]

    mask = (1 << 12) | (1 << 19)  # CAP_NET_ADMIN and CAP_SYS_PTRACE
    header = Header(0x20080522, 0)
    data = (Data * 2)()
    for i in range(2):
        data[i].effective = data[i].permitted = (mask >> (32 * i)) & 0xFFFFFFFF
    libc = ctypes.CDLL(None, use_errno=True)
    require(libc.capset(ctypes.byref(header), ctypes.byref(data)) == 0,
            "cannot limit collector capabilities")


def write_result(path, data):
    temp = path.with_name(".verification-result.tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(data)
        os.replace(temp, path)
    finally:
        if os.path.lexists(temp):
            os.unlink(temp)


class Verification:
    def __init__(self, root, nft):
        self.root = root
        self.nft = nft
        self.private = root / "collector"
        self.private.mkdir(mode=0o700)
        self.private.chmod(0o700)
        self.result = self.private / "result.json"
        self.bin = root / "bin"
        self.bin.mkdir(mode=0o755)
        self.bin.chmod(0o755)
        self.log = root / "nft-calls.jsonl"
        self.log.touch(mode=0o600)
        wrapper = self.bin / "nft"
        wrapper.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            f"with open({str(self.log)!r}, 'a', encoding='utf-8') as f:\n"
            "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            "if sys.argv[1:] != ['list', 'table', 'inet', 'wcos_fw']:\n"
            "    sys.exit(99)\n"
            f"os.execv({nft!r}, [{nft!r}] + sys.argv[1:])\n",
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
        self.env = dict(ENV)
        self.env["PATH"] = str(self.bin) + ":" + ENV["PATH"]
        installed = Path("/etc/wcos/firewall.toml")
        if installed.is_file():
            self.policy = installed
            self.cgroups = Path("/sys/fs/cgroup")
        else:
            self.policy = root / "policy.toml"
            self.policy.write_text(POLICY, encoding="utf-8")
            self.policy.chmod(0o644)
            self.cgroups = root / "cgroups"
            self.cgroups.mkdir(mode=0o755)
            self.cgroups.chmod(0o755)

    def calls(self):
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def collector_args(self, enable=True):
        args = []
        if enable:
            args.append("--enable")
        return args + [
            "--output", str(self.result),
            "--firewall-policy", str(self.policy),
            "--firewall-cgroup-root", str(self.cgroups),
        ]

    def collect(self, mode=None, enable=True):
        if mode is None:
            command = [sys.executable, "-I", "-B", str(PROTO / "firewall_live_collector.py")]
        else:
            command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--child", mode, "--"]
        return run(command + self.collector_args(enable), check=False, env=self.env)

    def center(self, collected=True, clock="normal"):
        args = [
            "--broker-status", str(self.root / "unused-broker"),
            "--defs-dir", str(self.root / "unused-definitions"),
            "--keys-dir", str(self.root / "unused-keys"),
            "--quarantine-dir", str(self.root / "unused-quarantine"),
        ]
        if collected:
            args.append("--firewall-collected=" + str(self.result))
        start = len(self.calls())
        before = file_snapshot(self.result)
        p = run(
            [sys.executable, "-I", "-B", str(Path(__file__).resolve()),
             "--reader", clock, "--", *args],
            check=False, env=self.env)
        require(p.returncode == 0, f"Security Center reader failed with exit {p.returncode}")
        require(self.calls()[start:] == [], "Security Center reader ran nft")
        require(file_snapshot(self.result) == before, "Security Center reader changed the collected result")
        doc = json.loads(p.stdout)
        require(isinstance(doc, dict), "Security Center returned an invalid report")
        return doc

    def expect_fresh(self, doc, expected):
        require(doc.get("firewall_live") == expected, "Security Center did not return the fresh collected result")
        text = json.dumps(doc.get("firewall_live"))
        boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        for value in (boot, str(self.root), "collected_at", "collected_boottime", "boot_id"):
            require(value not in text, "Security Center exposed collector metadata")

    def expect_unknown(self, name, reason, clock="normal"):
        doc = self.center(clock=clock)
        expected = {
            "schema": "wcos.security_firewall_live.v1",
            "status": "unknown",
            "state": "unknown",
            "reason": reason,
        }
        require(doc.get("firewall_live") == expected, f"{name}: expected unknown/{reason}")
        require(doc.get("overall") == "degraded", f"{name}: Security Center is not degraded")
        require("firewall_live_unknown" in doc.get("reasons", []), f"{name}: missing degradation reason")
        passed(name)

    def direct(self):
        code = (
            "import importlib.util, json, sys\n"
            "sys.dont_write_bytecode = True\n"
            "spec = importlib.util.spec_from_file_location('check', sys.argv[1])\n"
            "m = importlib.util.module_from_spec(spec)\n"
            "sys.modules[spec.name] = m\n"
            "spec.loader.exec_module(m)\n"
            "print(json.dumps(m.check_firewall_live(sys.argv[2], cgroup_root=sys.argv[3])))\n"
        )
        p = run([sys.executable, "-I", "-B", "-c", code,
                 str(PROTO / "security_system_check.py"), str(self.policy), str(self.cgroups)],
                env=self.env)
        return json.loads(p.stdout)

    def run_all(self):
        require(namespace() == os.readlink("/proc/1/ns/net"),
                "verification must run in the system's network namespace")
        passed("system-network-namespace")

        disabled = self.collect(enable=False)
        require(disabled.returncode == 0 and not list(self.private.iterdir()),
                "disabled collector wrote a result or failed")
        require(self.calls() == [], "disabled collector ran nft")
        default = self.center(collected=False)
        require("firewall_live" not in default, "default Security Center included firewall data")
        passed("disabled-by-default")

        self.expect_unknown("missing-result", "collector_missing")

        direct = self.direct()
        start = len(self.calls())
        collected = self.collect()
        require(collected.returncode == 0, f"collector failed to produce a fresh known result (exit {collected.returncode})")
        require(self.calls()[start:] == [["list", "table", "inet", "wcos_fw"]],
                "collector ran an unexpected nft command")
        original = regular(self.result)
        doc = json.loads(original)
        require(set(doc) == {"schema", "collected_at", "collected_boottime", "boot_id", "firewall_live"},
                "collected result has unexpected fields")
        require(doc["schema"] == "wcos.security_firewall_collected.v1", "unexpected collector schema")
        boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        require(doc["boot_id"] == boot, "collected result belongs to another boot")
        live = doc["firewall_live"]
        require(live == direct and live.get("state") in ("matching", "fallback", "missing", "changed"),
                "collected result differs from the current firewall diagnostic")
        self.expect_fresh(self.center(), live)
        passed("fresh-result")

        directory = os.lstat(self.private)
        file = os.lstat(self.result)
        require(stat.S_ISDIR(directory.st_mode) and stat.S_IMODE(directory.st_mode) == 0o700
                and directory.st_uid == 0, "collector directory is not protected")
        require(stat.S_ISREG(file.st_mode) and stat.S_IMODE(file.st_mode) == 0o600
                and file.st_uid == 0 and file.st_nlink == 1, "collector result is not protected")
        nobody = pwd.getpwnam("nobody")
        denied = run(
            [sys.executable, "-I", "-B", "-c",
             "import sys\n"
             "try:\n"
             " f = open(sys.argv[1], 'rb')\n"
             "except PermissionError:\n"
             " sys.exit(0)\n"
             "f.close()\n"
             "sys.exit(1)\n", str(self.result)],
            check=False, user=nobody.pw_uid, group=nobody.pw_gid, extra_groups=[])
        require(denied.returncode == 0, "unprivileged user could read the collected result")
        passed("protected-result")

        with open(self.result, "rb") as old:
            again = self.collect(mode="limited")
            require(again.returncode == 0, "collector failed with the documented service capabilities")
            require(old.read() == original, "collector changed the previous result in place")
            require(os.fstat(old.fileno()).st_ino != os.lstat(self.result).st_ino,
                    "collector did not replace the result atomically")
        require(sorted(p.name for p in self.private.iterdir()) == ["result.json"],
                "collector left temporary files")
        original = regular(self.result)
        doc = json.loads(original)
        require(doc["firewall_live"] == live, "limited collector returned a different result")
        self.expect_fresh(self.center(), live)
        passed("atomic-replacement-with-limited-capabilities")

        stale = dict(doc)
        stale["collected_at"] = doc["collected_at"] - 301
        write_result(self.result, json.dumps(stale).encode())
        self.expect_unknown("stale-result", "collector_stale")

        write_result(self.result, original)
        self.expect_unknown("stale-boot-clock", "collector_stale", clock="boot")

        other = dict(doc)
        other["boot_id"] = ("00000000-0000-4000-8000-000000000001"
                            if boot != "00000000-0000-4000-8000-000000000001"
                            else "00000000-0000-4000-8000-000000000002")
        write_result(self.result, json.dumps(other).encode())
        self.expect_unknown("other-boot-result", "collector_stale")

        write_result(self.result, original)
        os.chmod(self.result, 0o644)
        try:
            self.expect_unknown("untrusted-result", "collector_untrusted")
        finally:
            os.chmod(self.result, 0o600)

        self.result.unlink()
        self.expect_unknown("removed-result", "collector_missing")

        recovered = self.collect()
        require(recovered.returncode == 0, "collector did not recover after removing the result")
        self.expect_fresh(self.center(), live)
        passed("recovered-fresh-result")

        start = len(self.calls())
        isolated = self.collect(mode="isolated")
        require(isolated.returncode == 3, "collector in another network namespace did not report unknown")
        require(self.calls()[start:] == [], "collector in another network namespace ran nft")
        isolated_doc = json.loads(regular(self.result))
        require(isolated_doc["firewall_live"].get("state") == "unknown",
                "isolated collector saved a known result")
        self.expect_unknown("isolated-collector", "diagnostic_unavailable")

        require(all(call == ["list", "table", "inet", "wcos_fw"] for call in self.calls()),
                "verification observed an unexpected nft command")


def main(argv=None):
    os.umask(0o077)
    argv = list(sys.argv[1:] if argv is None else argv)
    # Internal child modes pass the remaining arguments unchanged.
    if len(argv) >= 3 and argv[0] in ("--reader", "--child") and argv[2] == "--":
        try:
            if argv[0] == "--reader":
                reader_child(argv[1], argv[3:])
                return 0
            import runpy
            if argv[1] == "isolated":
                isolate()
            elif argv[1] == "limited":
                drop_capabilities()
            else:
                raise CheckFailed("invalid child mode")
            target = str(PROTO / "firewall_live_collector.py")
            sys.argv = [target, *argv[3:]]
            runpy.run_path(target, run_name="__main__")
            return 0
        except CheckFailed as exc:
            print(f"FIREWALL-COLLECTOR: child failed: {exc}", file=sys.stderr)
            return 1

    ap = argparse.ArgumentParser(description=__doc__)
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--stage", metavar="DIR", help="create a new --extra-units directory")
    group.add_argument("--guest", action="store_true", help="run the staged verification in a disposable guest")
    args = ap.parse_args(argv)

    def cancelled(signum, frame):
        raise CheckFailed(f"cancelled by signal {signum}")

    signal.signal(signal.SIGTERM, cancelled)
    signal.signal(signal.SIGALRM, cancelled)
    try:
        if args.stage:
            stage(args.stage)
            return 0
        verify_manifest()
        if args.guest:
            require(STAGED, "--guest requires a staged bundle")
            require(os.geteuid() == 0, "--guest must run as root")
        if os.geteuid() != 0:
            say("RESULT PARTIAL: real nftables verification requires root; no firewall checks were run")
            return 3

        signal.alarm(480)
        nft = find_nft()
        before = ruleset(nft)
        files_before = installed_snapshot()
        desktop_before = desktop_snapshot(args.guest)
        passed("desktop-service-restrictions")
        failure = None
        try:
            with tempfile.TemporaryDirectory(prefix="wcos-firewall-collector-", dir="/tmp") as tmp:
                root = Path(tmp)
                os.chmod(root, 0o755)
                Verification(root, nft).run_all()
        except Exception as exc:
            failure = exc

        require(ruleset(nft) == before, "firewall rules changed during verification")
        require(installed_snapshot() == files_before, "installed firewall or collector files changed")
        passed("firewall-unchanged")
        require(desktop_snapshot(args.guest) == desktop_before,
                "desktop status service changed during verification")
        passed("desktop-service-unchanged")
        if failure is not None:
            raise failure
        if args.guest:
            say("RESULT PASS")
        else:
            say("RESULT HOST PASS: desktop service checked against the bundled reference; installed guest service not checked")
        return 0
    except Exception as exc:
        say(f"RESULT FAIL: {type(exc).__name__}: {exc}")
        return 1
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    sys.exit(main())
