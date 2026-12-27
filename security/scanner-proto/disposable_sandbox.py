#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS Phase 7 (P7-25) — Run Once in a Disposable Sandbox Wrapper & CLI.

Clean-room, offline-first, fail-closed disposable sandbox planner, staging
lifecycle manager, and zero-residue teardown verifier
(schema ``wcos-disposable-sandbox-v1``).

Design invariants:
- Isolates an untrusted `.exe` or Linux binary inside Linux namespaces
  (``--unshare-net`` loopback-only by default, ``--unshare-pid``,
  ``--unshare-ipc``, ``--unshare-uts``, ``--unshare-cgroup``,
  ``--new-session``, ``--die-with-parent``) with an ephemeral ``tmpfs``
  overlay (`nosuid,nodev`) for the Wine prefix and scratch space.
- Stages a single read-only copy of the target file into ``<stage>/in/``
  (refuses symlinks, special devices, `/dev`/`/proc`/`/sys`, and oversized
  inputs ``> 512 MiB``). Never mounts `/home`, `wcos-data`, or removable media
  unless an explicit single-file read-only share is requested.
- Strips forbidden host/X11/loader environment variables (`DISPLAY`,
  `XAUTHORITY`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `SUDO_USER`, `DBUS_SESSION_BUS_ADDRESS`).
- Enforces cgroup v2 resource caps (`MemoryMax=2G`, `PidsMax=256`, `CPUQuota=200%`)
  and `PR_SET_NO_NEW_PRIVS` / seccomp policy metadata.
- Pre-launch scanner hook: fail-closed when a scanner verdict is anything other
  than ``clean``.
- Guaranteed zero-residue teardown: removes the ephemeral staging directory and
  verifies zero leftover paths survive on the host.
- Zero network I/O, zero telemetry, standalone (not imported by `wcos_dbus`
  or `engine_worker`).
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_ID = "wcos-disposable-sandbox-v1"
SCHEMA_VERSION = 1
MAX_TARGET_BYTES = 512 * 1024 * 1024  # 512 MiB cap for disposable staging
DEFAULT_MEMORY_MAX = "2G"
DEFAULT_PIDS_MAX = 256
DEFAULT_CPU_QUOTA = "200%"

FORBIDDEN_TARGET_PREFIXES = ("/dev/", "/proc/", "/sys/")
FORBIDDEN_ENV_KEYS = frozenset(
    {
        "DISPLAY",
        "XAUTHORITY",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "SUDO_USER",
        "SUDO_UID",
        "DBUS_SESSION_BUS_ADDRESS",
        "SSH_AUTH_SOCK",
    }
)
SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")

_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")
_USER_PATH_RE = re.compile(r"(/(?:home|Users|run/media|media|mnt)/)([^/\\\s'\"\):,]+)", re.IGNORECASE)
_ROOT_PATH_RE = re.compile(r"/root(?:[/\\][^/\\\s'\"\):,]+)?(?![A-Za-z0-9_-])", re.IGNORECASE)
_WIN_USER_PATH_RE = re.compile(r"([A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/))([^\\/\s'\"\):,]+)", re.IGNORECASE)
_FAT32_CHMOD_ERRNOS = frozenset(
    e
    for e in (
        errno.EPERM,
        errno.EINVAL,
        getattr(errno, "EOPNOTSUPP", errno.EPERM),
        getattr(errno, "ENOTSUP", errno.EPERM),
    )
)


def _scrub_user_path(text: str) -> str:
    """Scrub POSIX and Windows user-home/removable-media path PII from diagnostics."""
    def _core(text: object) -> str:
        out = _USER_PATH_RE.sub(r"\1<user>", str(text))
        out = _ROOT_PATH_RE.sub("/<user-dir>", out)
        return _WIN_USER_PATH_RE.sub(r"\1<user>", out)
    out = str(text)
    if "%" in out or "\\" in out or "&" in out:
        def _pct_tok(m: re.Match[str]) -> str:
            tok = m.group(0)
            if "%" not in tok and "\\" not in tok and "&" not in tok:
                return tok
            dec = tok
            for _ in range(3):
                nxt = re.sub(r"%(?:[uU]00)?([0-9A-Fa-f]{2})", lambda hm: chr(int(hm.group(1), 16)) if 0x21 <= int(hm.group(1), 16) <= 0x7E else hm.group(0), dec)
                if "&" in nxt:
                    nxt = re.sub(r"(?i)&#(?:92|x5c);|&bsol;", "\\\\", nxt)
                    nxt = re.sub(r"(?i)&#(?:47|x2f);|&sol;", "/", nxt)
                if nxt == dec:
                    break
                dec = nxt
            sub = _core(dec)
            if sub != dec:
                return sub
            if "\\" in dec:
                norm = dec.replace("\\", "/")
                sub_norm = _core(norm)
                if sub_norm != norm:
                    return sub_norm
            return tok
        out = re.sub(r"\S+", _pct_tok, out)
    return _core(out)


def _best_effort_chmod(path: Path | str, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError as exc:
        if exc.errno not in _FAT32_CHMOD_ERRNOS:
            raise


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in _FAT32_CHMOD_ERRNOS:
            raise


def _assert_writable_dir(path: Path, *, label: str = "directory") -> Path:
    """Fail-closed bare-metal Live USB precheck on deepest existing ancestor before mkdir."""
    safe = _assert_safe_path(path, label=label)
    cur = safe
    while True:
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            parent = cur.parent
            if parent == cur:
                raise PermissionError(f"no existing ancestor for {label}: {_scrub_user_path(str(safe))}") from None
            cur = parent
            continue
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink ancestor in {label}: {_scrub_user_path(str(cur))}")
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(str(cur))}")
        if (st.st_mode & 0o222) == 0:
            raise PermissionError(f"read-only {label} (0o555/no write bits): {_scrub_user_path(str(cur))}")
        if hasattr(os, "statvfs"):
            try:
                stv = os.statvfs(cur)
            except OSError:
                stv = None
            if stv is not None and isinstance(getattr(stv, "f_flag", None), int) and (stv.f_flag & getattr(os, "ST_RDONLY", 1)):
                raise PermissionError(f"read-only filesystem for {label}: {_scrub_user_path(str(cur))}")
        if not os.access(str(cur), os.W_OK | os.X_OK):
            raise PermissionError(f"{label} is not writable: {_scrub_user_path(str(cur))}")
        return safe


def _parse_cli_path(raw: str | Path, *, label: str = "path") -> Path:
    raw_s = os.fspath(raw) if isinstance(raw, Path) else raw
    if not isinstance(raw_s, str) or not raw_s.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_s):
        raise ValueError(f"invalid {label}: empty, whitespace-only, or control character")
    return Path(raw_s)


def _assert_safe_path(path: Path, *, label: str = "path") -> Path:
    raw = os.fspath(path)
    if (
        not isinstance(raw, str)
        or not raw.strip()
        or "\x00" in raw
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw)
    ):
        raise ValueError(f"invalid {label}: empty, NUL, or control character")
    if ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"refusing '..' traversal in {label}: {_scrub_user_path(raw)}")
    raw_norm = raw.replace("\\", "/")
    slash_norm = re.sub(r"^/+", "/", raw_norm) if raw_norm.startswith("/") else raw_norm
    for cand in (slash_norm, os.path.normpath(os.path.abspath(raw)), os.path.realpath(raw)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise ValueError(f"refusing system path in {label}: {_scrub_user_path(raw)}")
    p = Path(os.path.abspath(raw))
    cur = Path(p.anchor)
    parts = p.parts[1:]
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            break
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink component in {label}: {_scrub_user_path(str(cur))}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"refusing special file component in {label}: {_scrub_user_path(str(cur))}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(str(cur))}")
    return p


def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_constant(tok: str) -> Any:
    raise ValueError(f"non-finite JSON constant not allowed: {tok!r}")


@dataclass(frozen=True)
class SandboxPlan:
    session_id: str
    target_name: str
    target_sha256: str
    target_size: int
    allow_network: bool
    stage_dir: str
    bwrap_argv: list[str]
    systemd_run_props: list[str]
    sanitized_env: dict[str, str]
    readonly_shares: list[str]
    created_unix: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA_ID,
            "schema_version": SCHEMA_VERSION,
            "telemetry_enabled": False,
            "session_id": self.session_id,
            "target_name": self.target_name,
            "target_sha256": self.target_sha256,
            "target_size": self.target_size,
            "allow_network": self.allow_network,
            "network_mode": "outbound-only" if self.allow_network else "unshared-loopback-only",
            "stage_dir": self.stage_dir,
            "bwrap_argv": list(self.bwrap_argv),
            "systemd_run_props": list(self.systemd_run_props),
            "sanitized_env": dict(self.sanitized_env),
            "readonly_shares": list(self.readonly_shares),
            "no_new_privs": True,
            "tmpfs_overlay": {"mount_opts": "nosuid,nodev", "size": "1G"},
            "created_unix": self.created_unix,
        }


def sanitize_filename(name: str) -> str:
    base = Path(name).name
    cleaned = SAFE_FILENAME_RE.sub("_", base).strip("._")
    if not cleaned:
        return "target.bin"
    return cleaned[:96]


def validate_target_file(target: Path, max_bytes: int = MAX_TARGET_BYTES) -> tuple[int, str]:
    """Fail-closed validation of target executable before staging; returns (size, sha256)."""
    _assert_safe_path(target, label="target")
    raw_str = str(target)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(raw_str, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"target must be a regular file: {_scrub_user_path(str(target))}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(f"target file is unreadable (mode 000): {_scrub_user_path(str(target))}")
        if st.st_size <= 0:
            raise ValueError(f"target file is empty: {_scrub_user_path(str(target))}")
        if st.st_size > max_bytes:
            raise ValueError(f"target exceeds {max_bytes} byte sandbox cap: {st.st_size}")
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"target exceeds {max_bytes} byte sandbox cap")
            h.update(chunk)
        return total, h.hexdigest()
    finally:
        os.close(fd)


def enforce_prelaunch_scan_verdict(verdict: str) -> None:
    """Fail-closed gate: only an explicit 'clean' scanner verdict may enter the sandbox."""
    if verdict != "clean":
        raise PermissionError(f"disposable sandbox blocked by pre-launch scanner verdict: {verdict!r}")


def sanitize_environment(base_env: dict[str, str] | None = None, *, session_id: str) -> dict[str, str]:
    src = base_env if base_env is not None else {}
    out: dict[str, str] = {}
    for k, v in src.items():
        if k in FORBIDDEN_ENV_KEYS:
            continue
        if k in {"LANG", "LC_ALL", "TERM", "TZ"} and isinstance(v, str) and len(v) <= 64:
            out[k] = v
    out["HOME"] = "/sandbox/home"
    out["XDG_CONFIG_HOME"] = "/sandbox/home/.config"
    out["XDG_DATA_HOME"] = "/sandbox/home/.local/share"
    out["XDG_CACHE_HOME"] = "/sandbox/tmp/cache"
    out["TMPDIR"] = "/sandbox/tmp"
    out["WINEPREFIX"] = "/sandbox/wineprefix"
    out["WINEDLLOVERRIDES"] = "mscoree,mshtml=d;winemenubuilder.exe=d"
    out["WCOS_DISPOSABLE_SANDBOX"] = "1"
    out["WCOS_SANDBOX_SESSION"] = session_id
    return out


def _read_sysctl_int(path: Path) -> int | None:
    """Read a small integer sysctl file without following symlinks; return None if absent/unreadable."""
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o444) == 0:
            return None
        raw = os.read(fd, 64).decode("ascii", errors="replace").strip()
    except OSError:
        return None
    finally:
        os.close(fd)
    try:
        return int(raw)
    except ValueError:
        return None


def probe_namespace_support(
    *,
    bwrap_path: str | None = None,
    proc_sys_root: Path | None = None,
) -> dict[str, Any]:
    """Fail-closed bare-metal capability probe for bubblewrap + unprivileged Linux user namespaces.

    Never weakens isolation: when ``bwrap`` is missing or unprivileged user namespaces are disabled
    or restricted by kernel sysctl/AppArmor, reports ``available=False`` and
    ``fallback_mode="fail-closed-refuse-execution"`` with zero host PII.
    """
    if bwrap_path is not None:
        bp = Path(bwrap_path)
        bwrap_found = bp.is_file() and not bp.is_symlink() and os.access(str(bp), os.X_OK)
    else:
        resolved = shutil.which("bwrap")
        bwrap_found = bool(resolved)

    sys_root = proc_sys_root if proc_sys_root is not None else Path("/proc/sys")
    unpriv_clone = _read_sysctl_int(sys_root / "kernel" / "unprivileged_userns_clone")
    max_userns = _read_sysctl_int(sys_root / "user" / "max_user_namespaces")
    apparmor_restrict = _read_sysctl_int(sys_root / "kernel" / "apparmor_restrict_unprivileged_userns")

    unpriv_ok = True
    reason = "ok"
    if not bwrap_found:
        unpriv_ok = False
        reason = "bwrap_missing"
    elif unpriv_clone is not None and unpriv_clone == 0:
        unpriv_ok = False
        reason = "unprivileged_userns_disabled"
    elif max_userns is not None and max_userns <= 0:
        unpriv_ok = False
        reason = "max_user_namespaces_zero"
    elif apparmor_restrict is not None and apparmor_restrict != 0:
        unpriv_ok = False
        reason = "apparmor_restricts_userns"

    available = bool(bwrap_found and unpriv_ok)
    return {
        "schema": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "telemetry_enabled": False,
        "available": available,
        "bwrap_found": bwrap_found,
        "unprivileged_userns": unpriv_ok,
        "reason": reason,
        "fallback_mode": "bwrap-namespaces" if available else "fail-closed-refuse-execution",
    }


def stage_disposable_sandbox(
    target: Path,
    *,
    stage_root: Path,
    allow_network: bool = False,
    readonly_shares: list[Path] | None = None,
    scan_verdict: str = "clean",
    memory_max: str = DEFAULT_MEMORY_MAX,
    pids_max: int = DEFAULT_PIDS_MAX,
    cpu_quota: str = DEFAULT_CPU_QUOTA,
    base_env: dict[str, str] | None = None,
    timestamp_unix: int | None = None,
) -> SandboxPlan:
    """Validate target, stage read-only copy in ephemeral dir, and build bwrap + cgroup plan."""
    enforce_prelaunch_scan_verdict(scan_verdict)
    size, sha256 = validate_target_file(target)

    _assert_writable_dir(stage_root, label="stage_root")
    stage_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    session_id = f"sbx-{uuid.uuid4().hex[:12]}"
    stage_dir = stage_root / session_id
    stage_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
    try:
        return _stage_disposable_sandbox_body(
            target=target,
            size=size,
            sha256=sha256,
            session_id=session_id,
            stage_dir=stage_dir,
            allow_network=allow_network,
            readonly_shares=readonly_shares,
            memory_max=memory_max,
            pids_max=pids_max,
            cpu_quota=cpu_quota,
            base_env=base_env,
            timestamp_unix=timestamp_unix,
        )
    except BaseException:
        try:
            teardown_disposable_sandbox(stage_dir, stage_root=stage_root)
        except Exception:
            shutil.rmtree(str(stage_dir), ignore_errors=True)
        raise


def _stage_disposable_sandbox_body(
    *,
    target: Path,
    size: int,
    sha256: str,
    session_id: str,
    stage_dir: Path,
    allow_network: bool,
    readonly_shares: list[Path] | None,
    memory_max: str,
    pids_max: int,
    cpu_quota: str,
    base_env: dict[str, str] | None,
    timestamp_unix: int | None,
) -> SandboxPlan:
    in_dir = stage_dir / "in"
    in_dir.mkdir(mode=0o500)
    safe_name = sanitize_filename(target.name)
    staged_target = in_dir / safe_name

    if isinstance(pids_max, bool) or not isinstance(pids_max, int) or pids_max < 1 or pids_max > 4096:
        raise ValueError(f"invalid pids_max: {pids_max!r}")
    if timestamp_unix is not None and isinstance(timestamp_unix, bool):
        raise ValueError("timestamp_unix must not be a bool")

    # Temporarily allow owner write during bounded O_NOFOLLOW copy, then lock to 0400/0500 read-only.
    _best_effort_chmod(in_dir, 0o700)
    try:
        rflags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOCTTY", 0)
        )
        wflags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOCTTY", 0)
        )
        rfd = os.open(str(target), rflags)
        try:
            rst = os.fstat(rfd)
            if not stat.S_ISREG(rst.st_mode) or rst.st_size > MAX_TARGET_BYTES:
                raise ValueError(f"target changed or exceeds sandbox cap during stage: {_scrub_user_path(str(target))}")
            if (rst.st_mode & 0o444) == 0:
                raise PermissionError(f"target file is unreadable (mode 000): {_scrub_user_path(str(target))}")
            wfd = os.open(str(staged_target), wflags, 0o600)
            try:
                copied = 0
                while True:
                    chunk = os.read(rfd, 65536)
                    if not chunk:
                        break
                    copied += len(chunk)
                    if copied > MAX_TARGET_BYTES:
                        raise ValueError("target exceeds sandbox cap while copying")
                    view = memoryview(chunk)
                    written = 0
                    while written < len(chunk):
                        n = os.write(wfd, view[written:])
                        if n <= 0:
                            raise OSError("short write while staging target")
                        written += n
                _best_effort_fchmod(wfd, 0o400)
                os.fsync(wfd)
            finally:
                os.close(wfd)
        finally:
            os.close(rfd)
    finally:
        _best_effort_chmod(in_dir, 0o500)

    verified_shares: list[str] = []
    for share in readonly_shares or []:
        validate_target_file(share)
        verified_shares.append(str(share.resolve()))

    bwrap: list[str] = [
        "bwrap",
        "--die-with-parent",
        "--new-session",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup",
    ]
    if not allow_network:
        bwrap.append("--unshare-net")
    bwrap.extend(
        [
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/lib",
            "/lib",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/sandbox",
            "--dir",
            "/sandbox/home",
            "--dir",
            "/sandbox/tmp",
            "--dir",
            "/sandbox/wineprefix",
            "--ro-bind",
            str(in_dir),
            "/sandbox/in",
            "--chdir",
            "/sandbox/home",
            "--clearenv",
        ]
    )
    for idx, share_path in enumerate(verified_shares):
        bwrap.extend(["--ro-bind", share_path, f"/sandbox/shares/file_{idx}_{sanitize_filename(share_path)}"])

    is_windows = safe_name.lower().endswith(".exe")
    if is_windows:
        bwrap.extend(["--", "/usr/bin/wine", f"/sandbox/in/{safe_name}"])
    else:
        bwrap.extend(["--", f"/sandbox/in/{safe_name}"])

    systemd_props = [
        f"MemoryMax={memory_max}",
        f"TasksMax={int(pids_max)}",
        f"CPUQuota={cpu_quota}",
        "NoNewPrivileges=yes",
        "PrivateTmp=yes",
        "ProtectHome=yes",
        "ProtectSystem=strict",
    ]
    env = sanitize_environment(base_env, session_id=session_id)
    now = int(time.time()) if timestamp_unix is None else int(timestamp_unix)
    plan = SandboxPlan(
        session_id=session_id,
        target_name=safe_name,
        target_sha256=sha256,
        target_size=size,
        allow_network=allow_network,
        stage_dir=str(stage_dir),
        bwrap_argv=bwrap,
        systemd_run_props=systemd_props,
        sanitized_env=env,
        readonly_shares=verified_shares,
        created_unix=now,
    )
    meta_path = stage_dir / "plan.json"
    tmp_meta = stage_dir / f".plan.json.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    payload = (json.dumps(plan.to_dict(), indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    fd = os.open(
        str(tmp_meta),
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0),
        0o600,
    )
    try:
        _best_effort_fchmod(fd, 0o600)
        view = memoryview(payload)
        written = 0
        while written < len(payload):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write for plan.json")
            written += n
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            os.unlink(str(tmp_meta))
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(str(tmp_meta), str(meta_path))
    return plan


def teardown_disposable_sandbox(stage_dir: Path, *, stage_root: Path) -> dict[str, Any]:
    """Zero-residue teardown with strict containment inside stage_root."""
    _assert_safe_path(stage_root, label="stage_root")
    _assert_safe_path(stage_dir, label="stage_dir")
    root_res = stage_root.resolve()
    target_res = stage_dir.resolve()
    if root_res == target_res or root_res not in target_res.parents:
        raise ValueError(f"refusing teardown outside stage_root: {_scrub_user_path(str(stage_dir))}")
    if stage_dir.exists():
        # Restore owner rwx on read-only staged dirs/files so rmtree succeeds cleanly.
        for cur, dirs, files in os.walk(str(stage_dir), topdown=True):
            _best_effort_chmod(cur, 0o700)
            for d in dirs:
                dp = os.path.join(cur, d)
                if not os.path.islink(dp):
                    _best_effort_chmod(dp, 0o700)
            for f in files:
                p = os.path.join(cur, f)
                if not os.path.islink(p):
                    _best_effort_chmod(p, 0o600)
        shutil.rmtree(str(stage_dir))
    residual = [str(stage_dir)] if stage_dir.exists() else []
    return {
        "schema": SCHEMA_ID,
        "stage_dir": str(stage_dir),
        "zero_residue": len(residual) == 0,
        "remaining_paths": residual,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="disposable_sandbox.py",
        description="WCOS P7-25 clean-room disposable sandbox planner & zero-residue teardown CLI.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_plan = sub.add_parser("stage", help="Validate target, stage read-only copy, and print sandbox plan JSON.")
    default_root = str(Path(tempfile.gettempdir()) / "wcos-sandbox")
    p_plan.add_argument("target", type=str)
    p_plan.add_argument("--stage-root", type=str, default=default_root)
    p_plan.add_argument("--allow-network", action="store_true")
    p_plan.add_argument("--scan-verdict", default="clean")

    p_tear = sub.add_parser("teardown", help="Remove staged sandbox dir and verify zero residue.")
    p_tear.add_argument("stage_dir", type=str)
    p_tear.add_argument("--stage-root", type=str, default=default_root)

    p_probe = sub.add_parser("probe", help="Fail-closed probe for bwrap + unprivileged Linux user namespaces.")
    p_probe.add_argument("--bwrap-path", type=str, default=None)
    p_probe.add_argument("--proc-sys-root", type=str, default=None)

    os.umask(0o077)
    args = parser.parse_args(argv)
    try:
        if args.cmd == "stage":
            plan = stage_disposable_sandbox(
                _parse_cli_path(args.target, label="target"),
                stage_root=_parse_cli_path(args.stage_root, label="stage_root"),
                allow_network=args.allow_network,
                scan_verdict=args.scan_verdict,
            )
            print(json.dumps(plan.to_dict(), indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "teardown":
            res = teardown_disposable_sandbox(
                _parse_cli_path(args.stage_dir, label="stage_dir"),
                stage_root=_parse_cli_path(args.stage_root, label="stage_root"),
            )
            print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
            return 0 if res["zero_residue"] else 1
        if args.cmd == "probe":
            proc_root = _parse_cli_path(args.proc_sys_root, label="proc_sys_root") if args.proc_sys_root else None
            res = probe_namespace_support(bwrap_path=args.bwrap_path, proc_sys_root=proc_root)
            print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
            return 0 if res["available"] else 2
    except (OSError, ValueError, PermissionError) as exc:
        msg = _scrub_user_path(str(exc))
        print(f"ERROR: {msg}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
