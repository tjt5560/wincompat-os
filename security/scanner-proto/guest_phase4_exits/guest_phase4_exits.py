#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Guest-side smoke verifier for Phase 4 Exits 1, 2, and 4.

Injected via run-uefi-qemu.sh --extra-units (never part of the shipped image).
Verifies live inside the guest:
  Exit 1: fail-closed on worker crash, bad YARA rules, and IPC loss
  Exit 2: D-Bus broker (Scan + GetStatus), standalone CLI, and launcher ScanHook
  Exit 4: running engine_worker.py is unprivileged (UID/GID > 0, CapEff=0)
          with NoNewPrivs=1 and Seccomp=2 in /proc/<pid>/status
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import pathlib
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any

BROKER_UNIT = "wcos-security-broker.service"
SECURITY_DIR = pathlib.Path("/usr/lib/wcos/security")
RULES_DIR = SECURITY_DIR / "rules"
SCAN_CLI = SECURITY_DIR / "wcos_scan.py"
LAUNCHER_HOOK = pathlib.Path("/usr/libexec/wcos/wcos_scan.py")
EICAR_PARTS = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}",
    b"$EICAR-STANDARD-",
    b"ANTIVIRUS-TEST-FILE!$H+H*",
)

REQUIRED_CHECKS = (
    "exit2_dbus_broker_and_status",
    "exit2_cli_clean_and_eicar",
    "exit2_scan_hook_clean_and_eicar",
    "exit4_worker_unprivileged_and_seccomp",
    "exit1_worker_crash_fail_closed",
    "exit1_bad_rules_fail_closed",
    "exit1_ipc_loss_fail_closed",
)


def make_eicar_bytes() -> bytes:
    return b"".join(EICAR_PARTS)


_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")
MAX_PROC_STATUS_BYTES = 1 * 1024 * 1024


_USER_PATH_RE = re.compile(r"(/(?:home|Users|run/media|media|mnt)/)([^/\s'\"\):,\]]+)", re.IGNORECASE)
_ROOT_PATH_RE = re.compile(r"/root(?:[/\\][^/\\\s'\"`:;,\)\]]+)?(?![A-Za-z0-9_-])", re.IGNORECASE)
_WIN_USER_PATH_RE = re.compile(r"([A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/))([^\\/\s'\"\):,\]]+)", re.IGNORECASE)


def _scrub_user_path(text: str) -> str:
    """Scrub POSIX and Windows user-home/removable-media path PII from diagnostics."""
    def _core(text: object) -> str:
        out = _USER_PATH_RE.sub(r"\1<user>", str(text))
        out = _ROOT_PATH_RE.sub("/<user>", out)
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


def _check_safe_path(path: pathlib.Path | str, label: str = "path") -> pathlib.Path:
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
    absp = os.path.abspath(raw)
    for cand in (os.path.normpath(absp), os.path.realpath(absp)):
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
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink component in {label}: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"refusing special file component in {label}: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}")
    return pathlib.Path(absp)


def parse_proc_status(text: str) -> dict[str, Any]:
    """Parse /proc/<pid>/status and evaluate Phase 4 Exit 4 sandbox invariants."""
    if not isinstance(text, str) or len(text) > MAX_PROC_STATUS_BYTES:
        return {
            "ok": False,
            "uids": [],
            "gids": [],
            "no_new_privs": -1,
            "seccomp": -1,
            "cap_eff": "",
            "reasons": ["invalid or oversized /proc/<pid>/status text"],
        }
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        fields[k.strip()] = v.strip()

    def _int_list(key: str) -> list[int]:
        raw = fields.get(key, "")
        if not raw:
            return []
        out: list[int] = []
        for tok in raw.split():
            if not tok.isdigit():
                return []
            out.append(int(tok))
        return out

    uids = _int_list("Uid")
    gids = _int_list("Gid")
    nnp = int(fields["NoNewPrivs"]) if fields.get("NoNewPrivs", "").isdigit() else -1
    seccomp = int(fields["Seccomp"]) if fields.get("Seccomp", "").isdigit() else -1
    cap_eff = fields.get("CapEff", "").lower()

    reasons: list[str] = []
    if len(uids) != 4 or any(u <= 0 for u in uids):
        reasons.append(f"Uid not unprivileged: {uids!r}")
    if len(gids) != 4 or any(g <= 0 for g in gids):
        reasons.append(f"Gid not unprivileged: {gids!r}")
    if nnp != 1:
        reasons.append(f"NoNewPrivs={nnp} (want 1)")
    if seccomp != 2:
        reasons.append(f"Seccomp={seccomp} (want 2)")
    if cap_eff != "0000000000000000":
        reasons.append(f"CapEff={cap_eff!r} (want 0000000000000000)")

    return {
        "ok": not reasons,
        "uids": uids,
        "gids": gids,
        "no_new_privs": nnp,
        "seccomp": seccomp,
        "cap_eff": cap_eff,
        "reasons": reasons,
    }


def check_bad_rules_fail_closed(security_dir: pathlib.Path = SECURITY_DIR) -> tuple[bool, str]:
    """Verify Engine refuses to start (fails closed) when a YARA rule fails to compile."""
    security_dir = _check_safe_path(security_dir, "security_dir")
    if str(security_dir) not in sys.path:
        sys.path.insert(0, str(security_dir))
    import wcos_broker  # type: ignore[import-not-found]

    with tempfile.TemporaryDirectory(prefix="wcos-bad-rules-") as tmp:
        bad_dir = pathlib.Path(tmp) / "rules"
        bad_dir.mkdir(mode=0o700)
        (bad_dir / "broken.yar").write_text("rule broken_syntax { condition: ??? }\n", encoding="utf-8")
        eng = wcos_broker.Engine(rules=[str(bad_dir)], hashes=None)
        try:
            eng.start()
        except wcos_broker.BrokerError as exc:
            return True, f"bad rules refused as expected: {exc}"
        except Exception as exc:  # noqa: BLE001
            return True, f"bad rules failed closed with {type(exc).__name__}: {exc}"
        finally:
            try:
                eng.close()
            except Exception:  # noqa: BLE001
                pass
    return False, "Engine unexpectedly started with invalid YARA rules"


def _systemctl(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["systemctl", *args],
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )


def _broker_main_pid() -> int:
    cp = _systemctl("show", "-p", "MainPID", "--value", BROKER_UNIT)
    val = cp.stdout.strip()
    return int(val) if val.isdigit() else 0


def _find_engine_worker_pids(broker_pid: int) -> list[int]:
    if broker_pid <= 0:
        return []
    found: list[int] = []
    proc_root = pathlib.Path("/proc")
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            status = (entry / "status").read_text(encoding="utf-8", errors="replace")
            ppid = 0
            for line in status.splitlines():
                if line.startswith("PPid:"):
                    ppid = int(line.split(":", 1)[1].strip())
                    break
            if ppid != broker_pid:
                continue
            cmdline = (entry / "cmdline").read_bytes().decode("utf-8", errors="replace")
            if "engine_worker.py" in cmdline:
                found.append(pid)
        except OSError:
            continue
    return sorted(found)


def _run_as_wcos_app(python_code: str, arg: str, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    cmd = [
        "setpriv",
        "--reuid=wcos-app",
        "--regid=wcos-app",
        "--init-groups",
        "/usr/bin/python3",
        "-B",
        "-c",
        python_code,
        arg,
    ]
    return subprocess.run(cmd, text=True, capture_output=True, check=False, timeout=timeout)


_DBUS_SCAN_SNIPPET = r"""
import asyncio, json, os, sys
from dbus_next import BusType, Message, MessageType, Variant
from dbus_next.aio import MessageBus

async def main():
    p = sys.argv[1]
    bus = MessageBus(bus_type=BusType.SYSTEM, negotiate_unix_fd=True)
    await bus.connect()
    try:
        fd = os.open(p, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_NOCTTY', 0))
        try:
            ctx = {
                k: Variant("s", v)
                for k, v in {"app_id": "phase4-guest", "exe_path": p, "purpose": "wine-preexec"}.items()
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
            print(json.dumps({"error": rep.error_name, "body": rep.body}))
            return 2
        def _unwrap(x):
            if hasattr(x, "value") and hasattr(x, "signature"):
                return _unwrap(x.value)
            if isinstance(x, dict):
                return {k: _unwrap(v) for k, v in x.items()}
            if isinstance(x, (list, tuple)):
                return [_unwrap(v) for v in x]
            return x
        res = _unwrap(rep.body[0])
        print(json.dumps({"result": res}))
        return 0
    finally:
        bus.disconnect()

sys.exit(asyncio.run(main()))
"""

_SCAN_HOOK_SNIPPET = r"""
import importlib.util, sys
spec = importlib.util.spec_from_file_location("wcos_scan", "/usr/libexec/wcos/wcos_scan.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
p = sys.argv[1]
hook = mod.ScanHook(p, {"app_id": "phase4-guest", "exe_path": p, "purpose": mod.PURPOSE})
try:
    hook.prescan()
    hook.confirm()
    hook.recheck()
except mod.Blocked as exc:
    sys.stderr.write(mod.blocked_line(p, exc.reason))
    sys.exit(126)
except Exception as exc:
    sys.stderr.write(f"hook error: {exc!r}\n")
    sys.exit(126)
finally:
    hook.close()
print("allowed")
sys.exit(0)
"""


_DBUS_STATUS_SNIPPET = r"""
import asyncio, json, sys
from dbus_next import BusType, Message, MessageType
from dbus_next.aio import MessageBus

async def main():
    bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
    try:
        rep = await bus.call(Message(
            destination="org.wcos.Security1",
            path="/org/wcos/Security1",
            interface="org.wcos.Security1",
            member="GetStatus",
        ))
        if rep.message_type == MessageType.ERROR or not rep.body:
            print(json.dumps({"error": getattr(rep, "error_name", "unknown")}))
            return 2
        def _unwrap(x):
            if hasattr(x, "value") and hasattr(x, "signature"):
                return _unwrap(x.value)
            if isinstance(x, dict):
                return {k: _unwrap(v) for k, v in x.items()}
            if isinstance(x, (list, tuple)):
                return [_unwrap(v) for v in x]
            return x
        status = _unwrap(rep.body[0])
        print(json.dumps({"status": status}))
        return 0
    finally:
        bus.disconnect()

sys.exit(asyncio.run(main()))
"""


def unwrap_variant(obj: Any) -> Any:
    """Recursively unwrap dbus-next Variant values (including aa{sv} arrays) for JSON serialization."""
    if hasattr(obj, "value") and hasattr(obj, "signature"):
        return unwrap_variant(obj.value)
    if isinstance(obj, dict):
        return {k: unwrap_variant(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [unwrap_variant(v) for v in obj]
    return obj


def parse_status_reply(status: dict[str, Any]) -> tuple[bool, Any, Any]:
    """Validate broker GetStatus fields per docs/contracts/security-broker.md."""
    engine = status.get("engine")
    defs_version = status.get("defs_version")
    ok = engine == "ready" and isinstance(defs_version, str) and bool(defs_version.strip())
    return ok, engine, defs_version


def build_scan_cli_cmd(
    target: pathlib.Path,
    *,
    scan_cli: pathlib.Path = SCAN_CLI,
    rules_dir: pathlib.Path = RULES_DIR,
) -> list[str]:
    """Build the standalone wcos_scan.py CLI invocation (`wcos_scan.py scan ...`)."""
    return [
        sys.executable,
        "-B",
        str(scan_cli),
        "scan",
        "--rules",
        str(rules_dir),
        "--hashes",
        str(rules_dir / "hashes.json"),
        "--json",
        str(target),
    ]


def _dbus_get_status_as_root() -> tuple[int, dict[str, Any], str]:
    cp = subprocess.run(
        [sys.executable, "-B", "-c", _DBUS_STATUS_SNIPPET],
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    raw = cp.stdout.strip()
    try:
        data = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        data = {"raw_stdout": raw, "raw_stderr": cp.stderr.strip()}
    return cp.returncode, data, cp.stderr.strip()


def _dbus_scan_as_app(path: pathlib.Path) -> tuple[int, dict[str, Any], str]:
    cp = _run_as_wcos_app(_DBUS_SCAN_SNIPPET, str(path))
    raw = cp.stdout.strip()
    try:
        data = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        data = {"raw_stdout": raw, "raw_stderr": cp.stderr.strip()}
    return cp.returncode, data, cp.stderr.strip()


def _hook_scan_as_app(path: pathlib.Path) -> subprocess.CompletedProcess[str]:
    return _run_as_wcos_app(_SCAN_HOOK_SNIPPET, str(path))


def _emit(name: str, passed: bool, detail: str, results: dict[str, bool]) -> None:
    results[name] = passed
    status = "PASS" if passed else "FAIL"
    print(f"PHASE4-EXITS: CHECK {name} {status} - {detail}", flush=True)


def run_guest_suite() -> int:
    results: dict[str, bool] = {}
    work = pathlib.Path(tempfile.mkdtemp(prefix="wcos-phase4-exits-"))
    os.chmod(work, 0o755)
    clean_file = work / "clean.exe"
    eicar_file = work / "eicar.com"
    clean_file.write_bytes(b"MZ harmless phase4 guest test payload\n")
    eicar_file.write_bytes(make_eicar_bytes())
    os.chmod(clean_file, 0o644)
    os.chmod(eicar_file, 0o644)

    try:
        # --- Exit 2a: D-Bus broker Scan (as wcos-app) + GetStatus (as root, per status_gids) ---
        rc_c, data_c, err_c = _dbus_scan_as_app(clean_file)
        rc_e, data_e, err_e = _dbus_scan_as_app(eicar_file)
        rc_st, data_st, err_st = _dbus_get_status_as_root()
        st = data_st.get("status") or {}
        st_ok, st_engine, st_defs = parse_status_reply(st)
        v_c = (data_c.get("result") or {}).get("verdict")
        v_e = (data_e.get("result") or {}).get("verdict")
        ok_2a = (
            rc_c == 0
            and rc_e == 0
            and rc_st == 0
            and v_c == "clean"
            and v_e == "malicious"
            and st_ok
        )
        _emit(
            "exit2_dbus_broker_and_status",
            ok_2a,
            f"clean={v_c} eicar={v_e} engine={st_engine} defs={st_defs} err={err_c or err_e or err_st or 'none'}",
            results,
        )

        # --- Exit 2b: Standalone CLI wcos_scan.py ---
        cp_cli_c = subprocess.run(build_scan_cli_cmd(clean_file), text=True, capture_output=True, check=False, timeout=60)
        cp_cli_e = subprocess.run(build_scan_cli_cmd(eicar_file), text=True, capture_output=True, check=False, timeout=60)
        ok_2b = cp_cli_c.returncode == 0 and cp_cli_e.returncode == 1
        _emit(
            "exit2_cli_clean_and_eicar",
            ok_2b,
            f"clean_rc={cp_cli_c.returncode} eicar_rc={cp_cli_e.returncode}",
            results,
        )

        # --- Exit 2c: Launcher scan hook (/usr/libexec/wcos/wcos_scan.py) ---
        cp_hk_c = _hook_scan_as_app(clean_file)
        cp_hk_e = _hook_scan_as_app(eicar_file)
        ok_2c = cp_hk_c.returncode == 0 and cp_hk_e.returncode == 126
        _emit(
            "exit2_scan_hook_clean_and_eicar",
            ok_2c,
            f"clean_rc={cp_hk_c.returncode} eicar_rc={cp_hk_e.returncode}",
            results,
        )

        # --- Exit 4: Live engine worker UID/GID/NoNewPrivs/Seccomp/CapEff + unit hardening ---
        broker_pid = _broker_main_pid()
        workers = _find_engine_worker_pids(broker_pid)
        unit_slice = _systemctl("show", "-p", "Slice", "--value", BROKER_UNIT).stdout.strip()
        unit_ptmp = _systemctl("show", "-p", "PrivateTmp", "--value", BROKER_UNIT).stdout.strip()
        if not workers:
            _emit(
                "exit4_worker_unprivileged_and_seccomp",
                False,
                f"no engine_worker.py child found under broker MainPID={broker_pid}",
                results,
            )
        else:
            wpid = workers[0]
            st_text = pathlib.Path(f"/proc/{wpid}/status").read_text(encoding="utf-8", errors="replace")
            parsed = parse_proc_status(st_text)
            ok_4 = parsed["ok"] and unit_slice == "system.slice" and unit_ptmp in ("disconnected", "yes")
            detail_4 = (
                f"worker_pid={wpid} uids={parsed['uids']} gids={parsed['gids']} "
                f"NoNewPrivs={parsed['no_new_privs']} Seccomp={parsed['seccomp']} "
                f"CapEff={parsed['cap_eff']} slice={unit_slice} PrivateTmp={unit_ptmp}"
            )
            if parsed["reasons"]:
                detail_4 += " reasons=" + ";".join(parsed["reasons"])
            _emit("exit4_worker_unprivileged_and_seccomp", ok_4, detail_4, results)

        # --- Exit 1a: Worker SIGKILL crash fails closed / respawns cleanly and still blocks EICAR ---
        broker_pid = _broker_main_pid()
        before_workers = _find_engine_worker_pids(broker_pid)
        if not before_workers:
            _emit("exit1_worker_crash_fail_closed", False, "no worker pid to kill", results)
        else:
            killed_pid = before_workers[0]
            os.kill(killed_pid, signal.SIGKILL)
            time.sleep(0.3)
            # Scan EICAR immediately after worker crash: must either block (error) or detect malicious on respawn.
            rc_after, data_after, _ = _dbus_scan_as_app(eicar_file)
            verdict_after = (data_after.get("result") or {}).get("verdict")
            err_after = data_after.get("error")
            after_workers = _find_engine_worker_pids(_broker_main_pid())
            # Also verify a follow-up scan on EICAR is malicious (recovered cleanly).
            rc_rec, data_rec, _ = _dbus_scan_as_app(eicar_file)
            verdict_rec = (data_rec.get("result") or {}).get("verdict")
            ok_1a = (
                verdict_after != "clean"
                and (verdict_after == "malicious" or bool(err_after) or rc_after != 0)
                and rc_rec == 0
                and verdict_rec == "malicious"
                and killed_pid not in after_workers
            )
            _emit(
                "exit1_worker_crash_fail_closed",
                ok_1a,
                f"killed={killed_pid} after_verdict={verdict_after} after_err={err_after} recovered={verdict_rec} new_workers={after_workers}",
                results,
            )

        # --- Exit 1b: Bad YARA rules fail closed ---
        ok_1b, detail_1b = check_bad_rules_fail_closed(SECURITY_DIR)
        _emit("exit1_bad_rules_fail_closed", ok_1b, detail_1b, results)

        # --- Exit 1c: IPC loss (broker stopped & masked) leaves file blocked by ScanHook ---
        ok_1c = False
        detail_1c = ""
        try:
            _systemctl("mask", "--runtime", BROKER_UNIT)
            _systemctl("stop", BROKER_UNIT)
            time.sleep(0.3)
            cp_ipc = _hook_scan_as_app(clean_file)
            blocked_while_down = cp_ipc.returncode == 126
        finally:
            _systemctl("unmask", "--runtime", BROKER_UNIT)
            _systemctl("start", BROKER_UNIT)
            time.sleep(0.5)
        cp_rec_hook = _hook_scan_as_app(eicar_file)
        active_now = _systemctl("is-active", BROKER_UNIT).stdout.strip()
        ok_1c = blocked_while_down and active_now == "active" and cp_rec_hook.returncode == 126
        detail_1c = f"down_hook_rc={cp_ipc.returncode} recovered_active={active_now} eicar_hook_rc={cp_rec_hook.returncode}"
        _emit("exit1_ipc_loss_fail_closed", ok_1c, detail_1c, results)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    passed_n = sum(1 for v in results.values() if v)
    failed_n = sum(1 for v in results.values() if not v)
    summary = {
        "phase4_exits_1_2_4": failed_n == 0 and len(results) == len(REQUIRED_CHECKS),
        "passed": passed_n,
        "failed": failed_n,
        "total": len(results),
    }
    print(f"PHASE4-EXITS: SUMMARY {json.dumps(summary, sort_keys=True, allow_nan=False)}", flush=True)
    return 0 if summary["phase4_exits_1_2_4"] else 1


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(run_guest_suite())
