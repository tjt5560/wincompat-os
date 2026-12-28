#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Optional read-only firewall collector for the system's network namespace."""
from __future__ import annotations

import argparse
import errno
import fcntl
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import time
from typing import Any

SCHEMA = "wcos.security_firewall_collected.v1"
DEFAULT_OUTPUT = "/run/wcos-firewall-collector/result.json"
DEFAULT_POLICY = "/etc/wcos/firewall.toml"
MAX_AGE_SECONDS = 300
MAX_BYTES = 8192

REASONS = {
    "matching": ("policy_matches",),
    "fallback": ("builtin_fallback", "last_resort_fallback"),
    "missing": ("table_missing", "rules_missing"),
    "changed": ("rules_changed",),
    "unknown": (
        "permission_denied", "rules_unreadable", "rules_unrecognized",
        "policy_unavailable", "expected_rules_unavailable",
        "firewall_module_unavailable", "diagnostic_unavailable",
    ),
}
COUNTS = (
    "expected_rules", "loaded_rules", "missing_rules", "changed_rules",
    "extra_rules", "missing_chains", "changed_chains", "extra_chains",
    "extra_object_lines",
)


class CollectorError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def unknown(reason: str = "diagnostic_unavailable") -> dict[str, Any]:
    return {
        "schema": "wcos.security_firewall_live.v1",
        "status": "unknown",
        "state": "unknown",
        "reason": reason,
    }


def sanitize(report: Any) -> dict[str, Any]:
    if not isinstance(report, dict) or report.get("schema") != "wcos.security_firewall_live.v1":
        return unknown()
    state, reason = report.get("state"), report.get("reason")
    if not isinstance(state, str) or state not in REASONS:
        return unknown()
    if not isinstance(reason, str) or reason not in REASONS[state]:
        return unknown()
    status = "pass" if state == "matching" else "unknown" if state == "unknown" else "warn"
    if report.get("status") != status:
        return unknown()
    if state == "unknown":
        return unknown(reason)
    result = {
        "schema": "wcos.security_firewall_live.v1",
        "status": status,
        "state": state,
        "reason": reason,
    }
    if "counts" in report:
        counts = report["counts"]
        if not isinstance(counts, dict):
            return unknown()
        clean = {}
        for key in COUNTS:
            value = counts.get(key)
            if type(value) is not int or not 0 <= value <= (1 << 31) - 1:
                return unknown()
            clean[key] = value
        result["counts"] = clean
    if state == "matching":
        counts = result.get("counts")
        if (counts is None or counts["expected_rules"] != counts["loaded_rules"]
                or any(counts[key] for key in COUNTS[2:])):
            return unknown()
    return result


def _trusted(uid: int) -> bool:
    current = os.geteuid()
    return uid == 0 or (current != 0 and uid == current)


def _path(value: Any) -> tuple[str, str]:
    try:
        path = os.fspath(value)
    except TypeError:
        raise CollectorError("collector_untrusted") from None
    if (not isinstance(path, str) or not path.startswith("/") or path.startswith("//")
            or any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in path)
            or len(os.fsencode(path)) > 4096):
        raise CollectorError("collector_untrusted")
    parts = path.split("/")[1:]
    if any(part in ("", ".", "..") for part in parts):
        raise CollectorError("collector_untrusted")
    if parts[0] in ("dev", "proc", "sys"):
        raise CollectorError("collector_untrusted")
    return os.path.dirname(path), parts[-1]


def _open_dir(parent: str) -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        parts = [p for p in parent.split("/") if p]
        for index in range(len(parts) + 1):
            if index:
                nxt = os.open(parts[index - 1], flags, dir_fd=fd)
                os.close(fd)
                fd = nxt
            st = os.fstat(fd)
            if not _trusted(st.st_uid):
                raise CollectorError("collector_untrusted")
            if index == len(parts):
                if stat.S_IMODE(st.st_mode) != 0o700:
                    raise CollectorError("collector_untrusted")
            elif st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX:
                raise CollectorError("collector_untrusted")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _constant(value):
    raise ValueError("invalid number")


def _read_at(directory: int, name: str) -> Any:
    parent = os.fstat(directory)
    for attempt in range(3):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=directory)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o600
                    or not _trusted(before.st_uid) or before.st_uid != parent.st_uid):
                raise CollectorError("collector_untrusted")
            if before.st_nlink == 0 and attempt < 2:
                continue
            if before.st_nlink != 1:
                raise CollectorError("collector_untrusted")
            if before.st_size > MAX_BYTES:
                raise CollectorError("collector_malformed")
            chunks = []
            size = 0
            while size <= MAX_BYTES:
                chunk = os.read(fd, MAX_BYTES + 1 - size)
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
            after = os.fstat(fd)
            if after.st_nlink == 0 and attempt < 2:
                continue
            if (before.st_size, before.st_mtime_ns, before.st_ctime_ns, before.st_mode,
                    before.st_uid, before.st_nlink) != (
                    after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_mode,
                    after.st_uid, after.st_nlink):
                raise CollectorError("collector_untrusted")
            if size > MAX_BYTES:
                raise CollectorError("collector_malformed")
            try:
                return json.loads(b"".join(chunks).decode("utf-8"),
                                  object_pairs_hook=_unique, parse_constant=_constant)
            except (ValueError, UnicodeError, RecursionError):
                raise CollectorError("collector_malformed") from None
        finally:
            os.close(fd)
    raise CollectorError("collector_untrusted")


def _boot_id() -> str:
    with open("/proc/sys/kernel/random/boot_id", "r", encoding="ascii") as f:
        value = f.read(128).strip()
    if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value):
        raise ValueError("boot identifier unavailable")
    return value


def _boottime() -> float:
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def _system_namespace() -> bool:
    try:
        return os.readlink("/proc/thread-self/ns/net") == os.readlink("/proc/1/ns/net")
    except OSError:
        return False


def _number(value: Any) -> bool:
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(value) and value >= 0
    except OverflowError:
        return False


def _validate(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, dict) or set(doc) != {
            "schema", "collected_at", "collected_boottime", "boot_id", "firewall_live"}:
        raise CollectorError("collector_malformed")
    if doc["schema"] != SCHEMA or not _number(doc["collected_at"]) or not _number(doc["collected_boottime"]):
        raise CollectorError("collector_malformed")
    boot = doc["boot_id"]
    if not isinstance(boot, str) or not re.fullmatch(
            r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot):
        raise CollectorError("collector_malformed")
    report = doc["firewall_live"]
    clean = sanitize(report)
    if not isinstance(report, dict) or clean != report:
        raise CollectorError("collector_malformed")
    return clean


def _fs_reason(exc: OSError) -> str:
    if isinstance(exc, FileNotFoundError):
        return "collector_missing"
    if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EACCES, errno.EPERM):
        return "collector_untrusted"
    return "collector_untrusted"


def read_collected(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Read a protected collector result without running nft."""
    directory = None
    try:
        parent, name = _path(path)
        directory = _open_dir(parent)
        doc = _read_at(directory, name)
        report = _validate(doc)
        wall_age = time.time() - doc["collected_at"]
        boot_age = _boottime() - doc["collected_boottime"]
        if (doc["boot_id"] != _boot_id()
                or not 0 <= wall_age <= MAX_AGE_SECONDS
                or not 0 <= boot_age <= MAX_AGE_SECONDS):
            return unknown("collector_stale")
        return report
    except CollectorError as exc:
        return unknown(exc.reason)
    except OSError as exc:
        return unknown(_fs_reason(exc))
    except Exception:
        return unknown()
    finally:
        if directory is not None:
            os.close(directory)


def _diagnose(policy_path: Any, cgroup_root: Any, nft_run: Any) -> dict[str, Any]:
    here = Path(__file__).resolve().parent
    source = here / "security_system_check.py"
    if here == Path("/usr/lib/wcos/security") and not os.path.lexists(source):
        source = Path("/usr/libexec/wcos/security_system_check.py")
    try:
        if not stat.S_ISREG(os.lstat(source).st_mode):
            return unknown("firewall_module_unavailable")
    except OSError:
        return unknown("firewall_module_unavailable")
    name = "_wcos_firewall_collector_diagnostic"
    absent = object()
    previous = sys.modules.get(name, absent)
    saved_path = list(sys.path)
    saved_bytecode = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True
        spec = importlib.util.spec_from_file_location(name, source)
        if spec is None or spec.loader is None:
            return unknown("firewall_module_unavailable")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return sanitize(module.check_firewall_live(
            policy_path, cgroup_root=cgroup_root, nft_run=nft_run))
    except Exception:
        return unknown()
    finally:
        sys.path[:] = saved_path
        sys.dont_write_bytecode = saved_bytecode
        if previous is absent:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous


def _check_existing(directory: int, name: str) -> None:
    try:
        doc = _read_at(directory, name)
    except FileNotFoundError:
        return
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        raise CollectorError("collector_output_conflict")


def collect(
    output: str | os.PathLike[str] = DEFAULT_OUTPUT,
    *,
    policy_path: str | os.PathLike[str] | None = None,
    cgroup_root: str | os.PathLike[str] | None = None,
    nft_run: Any = None,
) -> dict[str, Any]:
    """Collect once and atomically replace the protected result."""
    parent, name = _path(output)
    policy = os.path.abspath(os.fspath(policy_path)) if policy_path is not None else DEFAULT_POLICY
    target = os.path.join(parent, name)
    if target == policy or os.path.realpath(target) == os.path.realpath(policy):
        raise CollectorError("collector_output_conflict")
    cgroups = os.path.realpath(os.fspath(cgroup_root)) if cgroup_root is not None else "/sys/fs/cgroup"
    if target == cgroups or target.startswith(cgroups.rstrip("/") + "/"):
        raise CollectorError("collector_output_conflict")

    directory = _open_dir(parent)
    temp = None
    try:
        if os.fstat(directory).st_uid != os.geteuid():
            raise CollectorError("collector_untrusted")
        fcntl.flock(directory, fcntl.LOCK_EX)
        _check_existing(directory, name)
        collected_at = time.time()
        collected_boottime = _boottime()
        boot = _boot_id()
        if _system_namespace():
            report = sanitize(_diagnose(policy_path, cgroup_root, nft_run))
            if not _system_namespace():
                report = unknown()
        else:
            report = unknown()
        doc = {
            "schema": SCHEMA,
            "collected_at": collected_at,
            "collected_boottime": collected_boottime,
            "boot_id": boot,
            "firewall_live": report,
        }
        data = (json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
        try:
            candidate = ".wcos-firewall-collector-" + os.urandom(16).hex() + ".tmp"
            fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=directory)
            temp = candidate
            try:
                os.fchmod(fd, 0o600)
                view = memoryview(data)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError("could not write collector result")
                    view = view[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
            # Confirm that the pathname still refers to the directory we opened.
            current = _open_dir(parent)
            try:
                a, b = os.fstat(current), os.fstat(directory)
                if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino):
                    raise CollectorError("collector_untrusted")
            finally:
                os.close(current)
            _check_existing(directory, name)
            os.replace(temp, name, src_dir_fd=directory, dst_dir_fd=directory)
            temp = None
            os.fsync(directory)
        except BaseException:
            # Don't leave an earlier successful result behind after a failed write.
            try:
                _check_existing(directory, name)
                os.unlink(name, dir_fd=directory)
            except (OSError, CollectorError):
                pass
            raise
        return report
    finally:
        try:
            if temp is not None:
                try:
                    os.unlink(temp, dir_fd=directory)
                except FileNotFoundError:
                    pass
        finally:
            os.close(directory)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Collect a redacted read-only firewall result (disabled by default).")
    p.add_argument("--enable", action="store_true", help="Collect and publish one result")
    p.add_argument("--output", default=DEFAULT_OUTPUT, metavar="PATH",
                   help=f"Absolute result path in an existing private directory (default: {DEFAULT_OUTPUT})")
    p.add_argument("--firewall-policy", metavar="PATH", help=f"Saved firewall policy (default: {DEFAULT_POLICY})")
    p.add_argument("--firewall-cgroup-root", metavar="PATH", help="Cgroup root (default: /sys/fs/cgroup)")
    args = p.parse_args(argv)
    if not args.enable:
        print("firewall collector is disabled; use --enable to collect", file=sys.stderr)
        return 0
    os.umask(0o077)
    try:
        report = collect(args.output, policy_path=args.firewall_policy,
                         cgroup_root=args.firewall_cgroup_root)
    except (CollectorError, OSError, ValueError, TypeError):
        print("firewall collector: could not publish a protected result", file=sys.stderr)
        return 2
    return 0 if report["state"] != "unknown" else 3


if __name__ == "__main__":
    raise SystemExit(main())
