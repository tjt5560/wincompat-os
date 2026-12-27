#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Guest-side smoke verifier for desktop security status cases A7, A8, L7, L11, L16.

Injected via run-uefi-qemu.sh --extra-units (never part of the shipped image).
Verifies live inside the guest:
  L16: /var/lib/wcos-sec exists, is root:root mode 0700, and GetStatus reports record=ok before any detection
  A8:  real wcos-user gets GetStatus (and is refused Scan); real wcos-app is refused GetStatus (and can Scan)
  A7:  refused accounts (wcos-app, nobody) calling GetStatus while broker is stopped get AccessDenied and
       do not bus-activate wcos-security-broker.service
  L7:  a process inside /wcos.slice/app-l7test.scope scanning 8 detected files with distinct names produces
       1 entry for app_id="l7test" with detections_total=8
  L11: systemctl restart wcos-security-broker.service preserves detections, detections_total, and
       detections_dropped, with /var/lib/wcos-sec/detections.json root:root mode 0600
"""
from __future__ import annotations

import json
import errno
import os
import re
import pathlib
import pwd
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any

BROKER_UNIT = "wcos-security-broker.service"
STATE_DIR = pathlib.Path("/var/lib/wcos-sec")
RECORD_FILE = STATE_DIR / "detections.json"
L7_APP_ID = "l7test"
L7_COUNT = 8
EICAR_PARTS = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}",
    b"$EICAR-STANDARD-",
    b"ANTIVIRUS-TEST-FILE!$H+H*",
)

REQUIRED_CHECKS = (
    "L16_state_dir_and_clean_record",
    "A8_real_accounts_wcos_user_and_wcos_app",
    "A7_refused_caller_does_not_activate_stopped_broker",
    "L7_app_scope_groups_eight_detections",
    "L11_restart_persists_detections_and_record_perms",
)


def make_eicar_bytes() -> bytes:
    return b"".join(EICAR_PARTS)


def emit(line: str) -> None:
    print(line, flush=True)


_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")
MAX_VARIANT_DEPTH = 64


def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_constant(tok: str) -> Any:
    raise ValueError(f"non-finite JSON constant not allowed: {tok!r}")


def _loads_strict(raw: str) -> Any:
    return json.loads(raw, object_pairs_hook=_no_dups, parse_constant=_reject_constant)


_USER_PATH_RE = re.compile(
    r"(/(?:home|Users|run/media|media|mnt)/)([^/\s'\"\):,]+)",
    re.IGNORECASE,
)
_ROOT_PATH_RE = re.compile(
    r"(^|[^A-Za-z0-9_.-]|file://localhost)(/root)(?:[/\\][^/\s'\"`:;,)]*)?(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)
_WIN_USER_PATH_RE = re.compile(
    r"([A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/))([^\\/\s'\"\):,]+)",
    re.IGNORECASE,
)
_FAT_CHMOD_ERRNOS = frozenset(
    e
    for e in (
        errno.EPERM,
        errno.EINVAL,
        getattr(errno, "EOPNOTSUPP", errno.EPERM),
        getattr(errno, "ENOTSUP", errno.EPERM),
        getattr(errno, "ENOSYS", errno.EPERM),
    )
)


def _safe_chmod(path: pathlib.Path | str, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError as exc:
        if exc.errno not in _FAT_CHMOD_ERRNOS:
            raise


def _scrub_user_path(text: str) -> str:
    """Scrub POSIX and Windows user-home/removable-media path PII from diagnostics."""
    def _core(text: object) -> str:
        out = _WIN_USER_PATH_RE.sub(r"\1<user>", str(text))
        out = _USER_PATH_RE.sub(r"\1<user>", out)
        return _ROOT_PATH_RE.sub(r"\1/<user-dir>", out)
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


def _assert_writable_dir(path: pathlib.Path | str, label: str = "directory") -> pathlib.Path:
    """Fail-closed bare-metal Live USB precheck on deepest existing ancestor before writes."""
    safe = _check_safe_path(path, label)
    cur = safe
    while True:
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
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


def _check_safe_path(path: pathlib.Path | str, label: str = "path", *, check_final_symlink: bool = False) -> pathlib.Path:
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
    norm_lead = re.sub(r"/+", "/", raw.replace("\\", "/"))
    absp = os.path.abspath(raw)
    for cand in (norm_lead, os.path.normpath(absp), os.path.realpath(absp)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise ValueError(f"refusing system path in {label}: {_scrub_user_path(cand)}")
    parts = [p for p in absp.split(os.sep) if p]
    cur = os.sep if absp.startswith(os.sep) else ""
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part) if cur else part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        is_final = idx == len(parts) - 1
        if stat.S_ISLNK(st.st_mode) and (check_final_symlink or not is_final):
            raise ValueError(f"refusing symlink component in {label}: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"refusing special file component in {label}: {_scrub_user_path(cur)}")
        if not is_final and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}")
    return pathlib.Path(absp)


def unwrap_variant(obj: Any, _depth: int = 0) -> Any:
    """Recursively unwrap dbus_next.Variant objects for JSON serialization."""
    if _depth > MAX_VARIANT_DEPTH:
        raise ValueError(f"variant nesting exceeds {MAX_VARIANT_DEPTH}")
    if hasattr(obj, "signature") and hasattr(obj, "value"):
        return unwrap_variant(obj.value, _depth + 1)
    if isinstance(obj, dict):
        return {k: unwrap_variant(v, _depth + 1) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [unwrap_variant(v, _depth + 1) for v in obj]
    return obj


def check_state_dir_stat(path: pathlib.Path, *, expect_uid: int = 0, expect_gid: int = 0) -> tuple[bool, str]:
    """Validate /var/lib/wcos-sec is a real directory owned by root:root with mode 0700."""
    try:
        path = _check_safe_path(path, "state_dir")
        st = os.lstat(path)
    except ValueError as exc:
        return False, str(exc)
    except OSError as exc:
        return False, _scrub_user_path(f"lstat({path}) failed: {exc}")
    if stat.S_ISLNK(st.st_mode):
        return False, f"{path} is a symlink"
    if not stat.S_ISDIR(st.st_mode):
        return False, f"{path} is not a directory (mode={oct(st.st_mode)})"
    mode = stat.S_IMODE(st.st_mode)
    if st.st_uid != expect_uid or st.st_gid != expect_gid:
        return False, f"{path} owner={st.st_uid}:{st.st_gid} (want {expect_uid}:{expect_gid})"
    if mode != 0o700:
        return False, f"{path} mode={oct(mode)} (want 0o700)"
    return True, f"dir uid={st.st_uid} gid={st.st_gid} mode={oct(mode)}"


def check_record_file_stat(path: pathlib.Path, *, expect_uid: int = 0, expect_gid: int = 0) -> tuple[bool, str]:
    """Validate /var/lib/wcos-sec/detections.json is a regular file owned by root:root with mode 0600."""
    try:
        path = _check_safe_path(path, "record_file")
        st = os.lstat(path)
    except ValueError as exc:
        return False, str(exc)
    except OSError as exc:
        return False, _scrub_user_path(f"lstat({path}) failed: {exc}")
    if stat.S_ISLNK(st.st_mode):
        return False, f"{path} is a symlink"
    if not stat.S_ISREG(st.st_mode):
        return False, f"{path} is not a regular file"
    mode = stat.S_IMODE(st.st_mode)
    if st.st_uid != expect_uid or st.st_gid != expect_gid:
        return False, f"{path} owner={st.st_uid}:{st.st_gid} (want {expect_uid}:{expect_gid})"
    if mode != 0o600:
        return False, f"{path} mode={oct(mode)} (want 0o600)"
    return True, f"file uid={st.st_uid} gid={st.st_gid} mode={oct(mode)}"


def evaluate_l7_status(status: dict[str, Any], app_id: str = L7_APP_ID, expected_total: int = L7_COUNT) -> tuple[bool, str]:
    """Evaluate GetStatus reply for L7: 1 entry for app_id, total == expected_total, dropped == False."""
    if not isinstance(status, dict):
        return False, f"status is not a dict: {type(status).__name__}"
    rec = status.get("detection_record")
    total = status.get("detections_total")
    dropped = status.get("detections_dropped")
    entries = status.get("detections")
    if rec != "ok":
        return False, f"detection_record={rec!r} (want 'ok')"
    if isinstance(total, bool) or total != expected_total:
        return False, f"detections_total={total!r} (want {expected_total})"
    if dropped is not False:
        return False, f"detections_dropped={dropped!r} (want False)"
    if not isinstance(entries, list) or len(entries) != 1:
        return False, f"len(detections)={len(entries) if isinstance(entries, list) else type(entries).__name__} (want 1)"
    got_app = entries[0].get("app_id") if isinstance(entries[0], dict) else None
    if got_app != app_id:
        return False, f"detections[0].app_id={got_app!r} (want {app_id!r})"
    return True, f"record=ok entries=1 app_id={got_app} total={total} dropped={dropped}"


def evaluate_l11_status(before: dict[str, Any], after: dict[str, Any]) -> tuple[bool, str]:
    """Evaluate GetStatus before vs after broker restart for L11."""
    if after.get("detection_record") != "ok":
        return False, f"after detection_record={after.get('detection_record')!r}"
    for key in ("detections", "detections_total", "detections_dropped"):
        if after.get(key) != before.get(key):
            return False, f"{key} mismatch after restart: before={before.get(key)!r} after={after.get(key)!r}"
    return (
        True,
        f"persisted entries={len(after.get('detections', []))} total={after.get('detections_total')} "
        f"dropped={after.get('detections_dropped')}",
    )


def _systemctl(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["systemctl", *args],
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )


def _broker_state() -> tuple[str, int]:
    active = _systemctl("is-active", BROKER_UNIT).stdout.strip()
    pid_raw = _systemctl("show", "-p", "MainPID", "--value", BROKER_UNIT).stdout.strip()
    pid = int(pid_raw) if pid_raw.isdigit() else 0
    return active, pid


def _wait_broker_active(prev_pid: int = 0, timeout_s: float = 20.0) -> tuple[bool, int]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        state, pid = _broker_state()
        if state == "active" and pid > 0 and pid != prev_pid:
            return True, pid
        time.sleep(0.25)
    _, pid = _broker_state()
    return False, pid


PRE_SCAN_ENGINE_STATES = ("starting", "ready")


def resolve_user_ids(user: str) -> tuple[int, int]:
    """Return (uid, primary_gid) for user via passwd (handles e.g. nobody -> nogroup on Debian)."""
    pw = pwd.getpwnam(user)
    return pw.pw_uid, pw.pw_gid


def build_setpriv_cmd(user: str, code: str, *args: str) -> list[str]:
    uid, gid = resolve_user_ids(user)
    return [
        "setpriv",
        f"--reuid={uid}",
        f"--regid={gid}",
        "--init-groups",
        "/usr/bin/python3",
        "-B",
        "-c",
        code,
        *args,
    ]


def is_valid_pre_scan_engine_state(state: Any) -> bool:
    """Before the first Scan, wcos_dbus.py starts the engine lazily so 'starting' or 'ready' is valid."""
    return state in PRE_SCAN_ENGINE_STATES


def _run_as_user(user: str, code: str, *args: str, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    cmd = build_setpriv_cmd(user, code, *args)
    return subprocess.run(cmd, text=True, capture_output=True, check=False, timeout=timeout)


_DBUS_GET_STATUS_SNIPPET = r"""
import asyncio, json, sys
from dbus_next import BusType, Message, MessageType
from dbus_next.aio import MessageBus

def unwrap(obj):
    if hasattr(obj, "signature") and hasattr(obj, "value"):
        return unwrap(obj.value)
    if isinstance(obj, dict):
        return {k: unwrap(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [unwrap(v) for v in obj]
    return obj

async def main():
    bus = MessageBus(bus_type=BusType.SYSTEM)
    await bus.connect()
    try:
        rep = await bus.call(Message(
            destination="org.wcos.Security1",
            path="/org/wcos/Security1",
            interface="org.wcos.Security1",
            member="GetStatus",
        ))
        if rep.message_type == MessageType.ERROR:
            print(json.dumps({"ok": False, "error_name": rep.error_name, "body": [str(x) for x in (rep.body or [])]}))
            sys.exit(1)
        print(json.dumps({"ok": True, "status": unwrap(rep.body[0])}))
    finally:
        bus.disconnect()

asyncio.run(main())
"""

_DBUS_SCAN_SNIPPET = r"""
import asyncio, json, os, sys
from dbus_next import BusType, Message, MessageType, Variant
from dbus_next.aio import MessageBus

def unwrap(obj):
    if hasattr(obj, "signature") and hasattr(obj, "value"):
        return unwrap(obj.value)
    if isinstance(obj, dict):
        return {k: unwrap(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [unwrap(v) for v in obj]
    return obj

async def main():
    paths = sys.argv[1:]
    bus = MessageBus(bus_type=BusType.SYSTEM, negotiate_unix_fd=True)
    await bus.connect()
    results = []
    try:
        for p in paths:
            fd = os.open(p, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_NOCTTY', 0))
            try:
                ctx = {
                    k: Variant("s", v)
                    for k, v in {"app_id": "forged-client-id", "exe_path": p, "purpose": "wine-preexec"}.items()
                }
                rep = await bus.call(Message(
                    destination="org.wcos.Security1",
                    path="/org/wcos/Security1",
                    interface="org.wcos.Security1",
                    member="Scan",
                    signature="ha{sv}",
                    body=[0, ctx],
                    unix_fds=[fd],
                ))
            finally:
                os.close(fd)
            if rep.message_type == MessageType.ERROR:
                results.append({"ok": False, "error_name": rep.error_name, "body": [str(x) for x in (rep.body or [])]})
            else:
                results.append({"ok": True, "reply": unwrap(rep.body[0])})
        print(json.dumps({"results": results}))
    finally:
        bus.disconnect()

asyncio.run(main())
"""


def _parse_json_stdout(cp: subprocess.CompletedProcess[str]) -> dict[str, Any] | None:
    for line in reversed(cp.stdout.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                return None
    return None


def _call_get_status(user: str) -> tuple[bool, dict[str, Any]]:
    cp = _run_as_user(user, _DBUS_GET_STATUS_SNIPPET)
    data = _parse_json_stdout(cp)
    if data is None:
        return False, {"rc": cp.returncode, "stdout": cp.stdout[:200], "stderr": cp.stderr[:200]}
    return bool(data.get("ok")), data


def _call_scan(user: str, paths: list[str], *, scope_unit: str | None = None) -> tuple[bool, list[dict[str, Any]]]:
    if scope_unit is None:
        cp = _run_as_user(user, _DBUS_SCAN_SNIPPET, *paths)
    else:
        cmd = [
            "systemd-run",
            "--scope",
            "--slice=wcos.slice",
            f"--unit={scope_unit}",
            "--",
            *build_setpriv_cmd(user, _DBUS_SCAN_SNIPPET, *paths),
        ]
        cp = subprocess.run(cmd, text=True, capture_output=True, check=False, timeout=60)
    data = _parse_json_stdout(cp)
    if data is None or not isinstance(data.get("results"), list):
        return False, [{"ok": False, "rc": cp.returncode, "stdout": cp.stdout[:200], "stderr": cp.stderr[:200]}]
    return True, data["results"]


def _is_access_denied(err_name: str | None) -> bool:
    return bool(err_name) and err_name.endswith(".AccessDenied")


def run_guest_checks() -> int:
    results: dict[str, tuple[bool, str]] = {}

    def record(name: str, ok: bool, detail: str) -> None:
        results[name] = (ok, detail)
        emit(f"DESKTOP-STATUS: CHECK {name} {'PASS' if ok else 'FAIL'} - {detail}")

    # 1. L16: /var/lib/wcos-sec exists, root:root mode 0700, record ok before any detection
    ok_st, st_payload = _call_get_status("wcos-user")
    dir_ok, dir_detail = check_state_dir_stat(STATE_DIR)
    if not ok_st:
        record("L16_state_dir_and_clean_record", False, f"initial GetStatus as wcos-user failed: {st_payload}")
    else:
        status = st_payload["status"]
        clean_ok = (
            dir_ok
            and is_valid_pre_scan_engine_state(status.get("engine"))
            and status.get("detection_record") == "ok"
            and status.get("detections") == []
            and status.get("detections_total") == 0
            and status.get("detections_dropped") is False
        )
        record(
            "L16_state_dir_and_clean_record",
            clean_ok,
            f"{dir_detail}; engine={status.get('engine')} record={status.get('detection_record')} "
            f"total={status.get('detections_total')} dropped={status.get('detections_dropped')}",
        )

    # 2. A8: real wcos-user gets GetStatus & is refused Scan; real wcos-app is refused GetStatus & can Scan
    with tempfile.TemporaryDirectory(prefix="wcos-a8-") as tmp:
        _safe_chmod(tmp, 0o755)
        clean_file = pathlib.Path(tmp) / "clean.txt"
        clean_file.write_bytes(b"clean desktop status check\n")
        _safe_chmod(clean_file, 0o644)

        u_st_ok, u_st = _call_get_status("wcos-user")
        u_sc_ran, u_sc = _call_scan("wcos-user", [str(clean_file)])
        a_st_ok, a_st = _call_get_status("wcos-app")
        a_sc_ran, a_sc = _call_scan("wcos-app", [str(clean_file)])

        u_scan_denied = u_sc_ran and len(u_sc) == 1 and not u_sc[0].get("ok") and _is_access_denied(u_sc[0].get("error_name"))
        a_status_denied = (not a_st_ok) and _is_access_denied(a_st.get("error_name"))
        a_no_leak = "ready" not in " ".join(a_st.get("body", [])) and "defs_version" not in " ".join(a_st.get("body", []))
        a_scan_clean = a_sc_ran and len(a_sc) == 1 and a_sc[0].get("ok") and a_sc[0]["reply"].get("verdict") == "clean"
        post_st_ok, post_st = _call_get_status("wcos-user")
        post_engine = post_st["status"].get("engine") if post_st_ok else None
        a8_ok = (
            u_st_ok
            and is_valid_pre_scan_engine_state(u_st["status"].get("engine"))
            and u_scan_denied
            and a_status_denied
            and a_no_leak
            and a_scan_clean
            and post_st_ok
            and post_engine == "ready"
        )
        record(
            "A8_real_accounts_wcos_user_and_wcos_app",
            a8_ok,
            f"user_status={u_st_ok} pre_engine={u_st.get('status', {}).get('engine')} post_engine={post_engine} "
            f"user_scan_denied={u_scan_denied} app_status_denied={a_status_denied} app_scan_clean={a_scan_clean}",
        )

    # 3. A7: refused callers (wcos-app, nobody) while broker is stopped -> AccessDenied and broker stays inactive
    _systemctl("stop", BROKER_UNIT)
    state_stopped, pid_stopped = _broker_state()
    a_ok, a_rep = _call_get_status("wcos-app")
    n_ok, n_rep = _call_get_status("nobody")
    state_after, pid_after = _broker_state()
    # Re-activate via authorized wcos-user so subsequent checks have a running broker
    wake_ok, wake_rep = _call_get_status("wcos-user")
    state_woke, pid_woke = _broker_state()
    a7_ok = (
        state_stopped == "inactive"
        and pid_stopped == 0
        and (not a_ok) and _is_access_denied(a_rep.get("error_name"))
        and (not n_ok) and _is_access_denied(n_rep.get("error_name"))
        and state_after == "inactive"
        and pid_after == 0
        and wake_ok
        and is_valid_pre_scan_engine_state(wake_rep["status"].get("engine"))
        and state_woke == "active"
        and pid_woke > 0
    )
    record(
        "A7_refused_caller_does_not_activate_stopped_broker",
        a7_ok,
        f"stopped={state_stopped} app_err={a_rep.get('error_name')} nobody_err={n_rep.get('error_name')} "
        f"after_refused={state_after}/{pid_after} wake={state_woke}/{pid_woke}",
    )

    # 4. L7: process in /wcos.slice/app-l7test.scope scans 8 detected files with distinct names -> 1 entry, total 8
    l7_before_restart: dict[str, Any] | None = None
    with tempfile.TemporaryDirectory(prefix="wcos-l7-") as tmp:
        _safe_chmod(tmp, 0o755)
        eicar = make_eicar_bytes()
        paths: list[str] = []
        for idx in range(L7_COUNT):
            p = pathlib.Path(tmp) / f"sample-{idx}.com"
            p.write_bytes(eicar)
            _safe_chmod(p, 0o644)
            paths.append(str(p))

        ran, scan_replies = _call_scan("wcos-app", paths, scope_unit=f"app-{L7_APP_ID}.scope")
        all_mal = (
            ran
            and len(scan_replies) == L7_COUNT
            and all(r.get("ok") and r["reply"].get("verdict") == "malicious" for r in scan_replies)
        )
        st_ok, st_rep = _call_get_status("wcos-user")
        if not all_mal or not st_ok:
            record("L7_app_scope_groups_eight_detections", False, f"all_mal={all_mal} st_ok={st_ok} replies={scan_replies[:2]}")
        else:
            l7_before_restart = st_rep["status"]
            l7_ok, l7_detail = evaluate_l7_status(l7_before_restart)
            record("L7_app_scope_groups_eight_detections", l7_ok, l7_detail)

    # 5. L11: broker restart preserves detections, total, and dropped flag; detections.json is root:root 0600
    if l7_before_restart is None:
        record("L11_restart_persists_detections_and_record_perms", False, "skipped because L7 produced no baseline status")
    else:
        _, old_pid = _broker_state()
        _systemctl("restart", BROKER_UNIT)
        restarted, new_pid = _wait_broker_active(prev_pid=old_pid)
        rec_ok, rec_detail = check_record_file_stat(RECORD_FILE)
        after_ok, after_rep = _call_get_status("wcos-user")
        if not restarted or not after_ok:
            record(
                "L11_restart_persists_detections_and_record_perms",
                False,
                f"restarted={restarted} old_pid={old_pid} new_pid={new_pid} after_ok={after_ok}",
            )
        else:
            l11_ok, l11_detail = evaluate_l11_status(l7_before_restart, after_rep["status"])
            record(
                "L11_restart_persists_detections_and_record_perms",
                l11_ok and rec_ok,
                f"pid {old_pid}->{new_pid}; {rec_detail}; {l11_detail}",
            )

    passed = sum(1 for ok, _ in results.values() if ok)
    failed = len(results) - passed
    summary = {
        "desktop_status_guest": failed == 0 and passed == len(REQUIRED_CHECKS),
        "passed": passed,
        "failed": failed,
        "total": len(REQUIRED_CHECKS),
    }
    emit(f"DESKTOP-STATUS: SUMMARY {json.dumps(summary, sort_keys=True, allow_nan=False)}")
    return 0 if summary["desktop_status_guest"] else 1


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(run_guest_checks())
