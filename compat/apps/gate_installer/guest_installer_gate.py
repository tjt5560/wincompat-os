#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Guest runner for the DN-0005 real-installer scan-on-open gate test.

Runs the pinned official 7-Zip x64 installer (7z2606-x64.exe) through wcos-run
across four scenarios required by DN-0005:
  1. baseline   - open gate off; silent install + 7z.exe add/extract/verify
  2. gate-on    - open gate on; silent install + 7z.exe add/extract/verify + overhead
  3. gate-delay - open gate on with a simulated slow scan; records wait & outcome
  4. gate-deny  - open gate on with a denied open; records installer reaction &
                  verifies a logged gate denial reason (malicious / deadline_passed /
                  scanner_down)

Never commits raw EICAR: when generating a test PE for the deny case at runtime,
the test string is assembled from fragments in memory.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import pathlib
import pwd
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable

DENY_REASONS = frozenset({"malicious", "deadline_passed", "scanner_down"})
DEFAULT_INSTALL_ROOT = pathlib.Path("/var/lib/wcos-app/.wcos/prefix/drive_c")
GATE_EXEC_BASE = "/usr/bin/python3 /usr/lib/wcos/security/wcos_open_gate.py run --config /etc/wcos/security/open-gate.json"
GATE_LINE_RE = re.compile(r"WCOS-GATE\s+(\{.*\})")
REQUIRED_PHASES = ("baseline", "gate-on", "gate-delay", "gate-deny")
REQUIRED_CHECKS = (
    "fixture-sha256",
    "app-data-partition",
    "phase-baseline",
    "phase-gate-on",
    "phase-gate-delay",
    "phase-gate-deny",
)

# Runtime-only EICAR test string assembly (never stored verbatim in the repo).
_EICAR_PARTS = (
    b"X5O!P%@AP[4\\PZX54(P^)",
    b"7CC)7}$EICAR-STANDARD-",
    b"ANTIVIRUS-TEST-FILE!$H+H*",
)



_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")
_USR_MERGE_SYMLINKS = frozenset({"/bin", "/sbin", "/lib", "/lib64"})
_UNIT_RE = re.compile(r"^[A-Za-z0-9@._-]{1,128}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_DENY_LOG_BYTES = 16 * 1024 * 1024
MAX_INSTALLER_BYTES = 512 * 1024 * 1024


def _is_forbidden_sys_path(raw: str) -> bool:
    collapsed = re.sub(r"/+", "/", raw)
    norm = os.path.normpath(collapsed)
    return any(
        cand == p or cand.startswith(p + "/")
        for cand in (collapsed, norm)
        for p in _FORBIDDEN_SYS_PREFIXES
    )


def _assert_safe_path(path: pathlib.Path | str, *, label: str = "path", allow_usr_merge: bool = False, allow_final_symlink: bool = False) -> pathlib.Path:
    raw = os.fspath(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"unsafe {label}: empty, whitespace-only, or control character")
    parts = pathlib.PurePosixPath(raw).parts
    if ".." in parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"unsafe {label}: parent traversal not allowed")
    if _is_forbidden_sys_path(raw):
        raise ValueError(f"unsafe {label}: virtual filesystem path refused")
    p = pathlib.Path(raw)
    probe = p if p.is_absolute() else pathlib.Path.cwd() / p
    cur = pathlib.Path("/")
    check_parts = probe.parts[1:-1] if allow_final_symlink else probe.parts[1:]
    for part in check_parts:
        cur = cur / part
        if allow_usr_merge and str(cur) in _USR_MERGE_SYMLINKS:
            continue
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            break
        except NotADirectoryError as exc:
            raise ValueError(f"unsafe {label}: non-directory ancestor at {_scrub_user_paths(cur)}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"unsafe {label}: symlink refused at {_scrub_user_paths(cur)}")
    try:
        resolved = os.path.realpath(probe)
    except OSError:
        resolved = str(probe)
    if _is_forbidden_sys_path(resolved):
        raise ValueError(f"unsafe {label}: resolves into virtual filesystem")
    return p


def _strict_json_loads(text: str) -> Any:
    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _no_nan(tok: str) -> Any:
        raise ValueError(f"non-finite JSON constant: {tok!r}")

    return json.loads(text, object_pairs_hook=_no_dups, parse_constant=_no_nan)


def _read_bounded_text(path: pathlib.Path, *, max_bytes: int = MAX_JSON_BYTES, label: str = "file") -> str:
    p = _assert_safe_path(path, label=label)
    pre_st = os.lstat(str(p))
    if stat.S_ISLNK(pre_st.st_mode) or not stat.S_ISREG(pre_st.st_mode):
        raise ValueError(f"expected regular file for {label}: {_scrub_user_paths(p)}")
    if (pre_st.st_mode & 0o444) == 0:
        raise PermissionError(f"{label} is unreadable")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0)
    fd = os.open(p, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"expected regular file for {label}: {p}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(f"{label} is unreadable")
        if st.st_size > max_bytes:
            raise ValueError(f"{label} exceeds {max_bytes} bytes: {p}")
        chunks: list[bytes] = []
        total = 0
        with os.fdopen(fd, "rb") as f:
            fd = -1
            while True:
                chunk = f.read(min(65536, max_bytes - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"{label} exceeds {max_bytes} bytes: {p}")
                chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        if fd >= 0:
            os.close(fd)


def _safe_basename(name: Any, *, label: str = "filename") -> str:
    if not isinstance(name, str) or not name or "/" in name or "\\" in name or name in (".", ".."):
        raise ValueError(f"unsafe {label}: {name!r}")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in name):
        raise ValueError(f"unsafe {label}: control character")
    return name


_USER_PATH_RE = re.compile(
    r"(?:/(?:home|Users|run/media|media|mnt)/[^/\s:\x27\x22\)\]]+|[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s:\x27\x22\)\]]+)",
    re.IGNORECASE,
)


def _scrub_user_paths(text: Any) -> str:
    return _USER_PATH_RE.sub("/<user-dir>", str(text))


_scrub_user_path = _scrub_user_paths


def _ensure_dir_writable(d: pathlib.Path, *, label: str = "output directory") -> None:
    probe = pathlib.Path(os.path.abspath(str(d)))
    while not os.path.lexists(str(probe)) and probe != probe.parent:
        probe = probe.parent
    try:
        st = os.lstat(str(probe))
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{label}: parent is not a safe directory")
    fl = None
    try:
        fl = getattr(os.statvfs(str(probe)), "f_flag", None)
    except OSError:
        fl = None
    if isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1)):
        raise PermissionError(f"{label}: read-only filesystem")
    if (st.st_mode & 0o222) == 0 or not os.access(str(probe), os.W_OK | os.X_OK):
        raise PermissionError(f"{label}: read-only directory")


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in (1, 22, 38, 95):  # EPERM, EINVAL, ENOSYS, EOPNOTSUPP/ENOTSUP (FAT32/exFAT)
            raise


def _safe_chmod(path: pathlib.Path | str, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError as exc:
        if exc.errno not in (1, 22, 38, 95):  # EPERM, EINVAL, ENOSYS, EOPNOTSUPP/ENOTSUP (FAT32/exFAT)
            raise


def _atomic_write_text(path: pathlib.Path, text: str, *, mode: int = 0o600) -> None:
    p = _assert_safe_path(path, label="output file")
    if p.exists() and p.is_dir():
        raise ValueError(f"output file is a directory: {p}")
    _ensure_dir_writable(p.parent, label="output directory")
    p.parent.mkdir(parents=True, exist_ok=True)
    _ensure_dir_writable(p.parent, label="output directory")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{p.name}.", dir=str(p.parent))
    try:
        _best_effort_fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            fd = -1
            f.write(text)
            f.flush()
        os.replace(tmp_name, p)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def make_eicar_mz_payload() -> bytes:
    """Build a minimal MZ-prefixed test file containing the EICAR test string."""
    return b"MZ" + b"\x00" * 62 + b"".join(_EICAR_PARTS) + b"\n"


def sha256_file(path: pathlib.Path) -> str:
    """Hash a regular file without following symlinks or blocking on FIFOs."""
    p = _assert_safe_path(path, label="installer", allow_final_symlink=True)
    pre_st = os.lstat(str(p))
    if stat.S_ISREG(pre_st.st_mode) and (pre_st.st_mode & 0o444) == 0:
        raise PermissionError("installer file is unreadable")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0)
    fd = os.open(p, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"expected regular file: {p}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError("installer file is unreadable")
        if st.st_size > MAX_INSTALLER_BYTES:
            raise ValueError(f"file exceeds {MAX_INSTALLER_BYTES} bytes: {p}")
        h = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb") as f:
            fd = -1
            for chunk in iter(lambda: f.read(1 << 20), b""):
                total += len(chunk)
                if total > MAX_INSTALLER_BYTES:
                    raise ValueError(f"file exceeds {MAX_INSTALLER_BYTES} bytes: {p}")
                h.update(chunk)
        return h.hexdigest()
    finally:
        if fd >= 0:
            os.close(fd)


def parse_gate_denials(text: str) -> list[dict[str, Any]]:
    """Parse WCOS-GATE JSON deny records from journal/stderr or deny_log JSONL."""
    denials: list[dict[str, Any]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        payload = None
        m = GATE_LINE_RE.search(line)
        if m:
            payload = m.group(1)
        elif line.startswith("{") and line.endswith("}"):
            payload = line
        if not payload:
            continue
        try:
            rec = _strict_json_loads(payload)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(rec, dict) and rec.get("action") == "deny":
            denials.append(rec)
    return denials


def is_separate_partition(target_dir: pathlib.Path, root_dir: pathlib.Path = pathlib.Path("/")) -> bool:
    """Return True when target_dir resides on a different device than root_dir."""
    probe = target_dir
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    return os.stat(probe).st_dev != os.stat(root_dir).st_dev


def _chown_app_user(path: pathlib.Path, user: str = "wcos-app") -> None:
    """When running as root on a WCOS guest, hand created files/dirs to wcos-app."""
    if os.geteuid() != 0:
        return
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        return
    try:
        os.chown(path, pw.pw_uid, pw.pw_gid)
    except OSError:
        pass


def render_gate_dropin(
    mode: str,
    *,
    deadline_s: float | None = None,
    delay_s: float = 2.0,
) -> str | None:
    """Render the transient systemd drop-in for wcos-open-gate.service.

    open-gate.json ships with enabled=false, so on/delay/deny override ExecStart=
    to pass --enable (and --deadline when requested). Returns None for mode=='off'.
    """
    if mode == "off":
        return None
    if mode not in ("on", "delay", "deny"):
        raise ValueError(f"unsupported gate mode: {mode!r}")
    if deadline_s is not None and (isinstance(deadline_s, bool) or not math.isfinite(deadline_s) or deadline_s <= 0):
        raise ValueError(f"deadline_s must be a finite number > 0: {deadline_s!r}")
    if isinstance(delay_s, bool) or not math.isfinite(delay_s) or delay_s < 0:
        raise ValueError(f"delay_s must be a finite number >= 0: {delay_s!r}")
    cmd = f"{GATE_EXEC_BASE} --enable"
    if deadline_s is not None:
        cmd += f" --deadline {deadline_s}"
    lines = [
        "[Service]",
        "ExecStart=",
        f"ExecStart={cmd}",
    ]
    if mode == "delay":
        lines.append(f"Environment=WCOS_GATE_TEST_DELAY_S={delay_s}")
    elif mode == "deny":
        lines.append("Environment=WCOS_GATE_TEST_DENY=1")
    return "\n".join(lines) + "\n"


class GateController:
    """Controls wcos-open-gate.service and collects its deny log on a real guest."""

    def __init__(
        self,
        unit: str = "wcos-open-gate.service",
        deny_log: pathlib.Path = pathlib.Path("/run/wcos-sec/gate-deny.jsonl"),
        deadline_s: float | None = None,
        delay_s: float = 2.0,
    ) -> None:
        if not _UNIT_RE.match(unit):
            raise ValueError(f"unsafe systemd unit name: {unit!r}")
        self.unit = unit
        self.deny_log = deny_log
        self.deadline_s = deadline_s
        self.delay_s = delay_s
        self._since_ts = ""

    def set_mode(self, mode: str) -> dict[str, Any]:
        """Configure gate state for a phase: off, on, delay, or deny."""
        self._since_ts = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
        dropin_dir = pathlib.Path(f"/run/systemd/system/{self.unit}.d")
        dropin = dropin_dir / "90-installer-gate-test.conf"
        if mode == "off":
            if dropin.exists():
                dropin.unlink()
            subprocess.run(["systemctl", "daemon-reload"], check=False)
            rc = subprocess.run(["systemctl", "stop", self.unit], check=False).returncode
            return {"mode": mode, "systemctl_rc": rc}
        dropin_dir.mkdir(parents=True, exist_ok=True)
        content = render_gate_dropin(mode, deadline_s=self.deadline_s, delay_s=self.delay_s)
        assert content is not None
        _atomic_write_text(dropin, content, mode=0o600)
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        rc = subprocess.run(["systemctl", "restart", self.unit], check=False).returncode
        return {"mode": mode, "systemctl_rc": rc}

    def read_denials(self) -> list[dict[str, Any]]:
        chunks: list[str] = []
        try:
            chunks.append(_read_bounded_text(self.deny_log, max_bytes=MAX_DENY_LOG_BYTES, label="deny_log"))
        except (OSError, ValueError):
            pass
        cmd = ["journalctl", "-u", self.unit, "--no-pager", "-o", "cat"]
        if self._since_ts:
            cmd.extend(["--since", self._since_ts])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.stdout:
            chunks.append(proc.stdout)
        return parse_gate_denials("\n".join(chunks))

    def read_journal_tail(self, max_lines: int = 20) -> list[str]:
        """Return the last max_lines from wcos-open-gate.service journal since mode switch."""
        cmd = ["journalctl", "-u", self.unit, "--no-pager", "-o", "cat", "-n", str(max_lines)]
        if self._since_ts:
            cmd.extend(["--since", self._since_ts])
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return []
        return [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()][-max_lines:]


def _default_emit(line: str) -> None:
    """Emit a single line and flush immediately so console logs survive hard timeouts."""
    print(line, flush=True)


def _default_run_app(
    launcher: str,
    exe_path: pathlib.Path,
    args: list[str],
    timeout_s: float,
) -> tuple[int, float, str, str, bool]:
    """Run launcher in its own session with file-backed stdio so a stuck child cannot hang capture."""
    t0 = time.monotonic()
    with tempfile.TemporaryFile(mode="w+b") as out_f, tempfile.TemporaryFile(mode="w+b") as err_f:
        proc = subprocess.Popen(
            [launcher, str(exe_path), *args],
            stdin=subprocess.DEVNULL,
            stdout=out_f,
            stderr=err_f,
            start_new_session=True,
        )
        timed_out = False
        try:
            rc = proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
            rc = 124
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                pass
        elapsed = round(time.monotonic() - t0, 3)
        out_f.seek(0)
        err_f.seek(0)
        out = out_f.read().decode("utf-8", "replace")
        err = err_f.read().decode("utf-8", "replace")
        return rc, elapsed, out, err, timed_out


def _verify_installed_7z(
    launcher: str,
    install_dir: pathlib.Path,
    work_dir: pathlib.Path,
    run_app: Callable[[str, pathlib.Path, list[str], float], tuple[int, float, str, str, bool]],
    timeout_s: float,
) -> dict[str, Any]:
    exe = install_dir / "7z.exe"
    dll = install_dir / "7z.dll"
    info: dict[str, Any] = {
        "has_7z_exe": exe.is_file(),
        "has_7z_dll": dll.is_file(),
        "roundtrip_ok": False,
    }
    if not (exe.is_file() and dll.is_file()):
        return info

    work_dir.mkdir(parents=True, exist_ok=True)
    _chown_app_user(work_dir)
    src = work_dir / "payload.txt"
    payload = b"wcos-dn0005-real-installer-roundtrip-check\n"
    src.write_bytes(payload)
    _chown_app_user(src)
    want_sha = hashlib.sha256(payload).hexdigest()
    archive = work_dir / "test.7z"
    out_dir = work_dir / "out"
    out_dir.mkdir(exist_ok=True)
    _chown_app_user(out_dir)

    rc_add, _, _, err_add, to_add = run_app(launcher, exe, ["a", str(archive), str(src)], timeout_s)
    info["add_rc"] = rc_add
    info["add_timed_out"] = to_add
    if rc_add != 0 or not archive.is_file():
        info["add_stderr"] = err_add[-200:]
        return info

    rc_ext, _, _, err_ext, to_ext = run_app(launcher, exe, ["x", str(archive), f"-o{out_dir}", "-y"], timeout_s)
    info["extract_rc"] = rc_ext
    info["extract_timed_out"] = to_ext
    extracted = out_dir / "payload.txt"
    if rc_ext == 0 and extracted.is_file() and sha256_file(extracted) == want_sha:
        info["roundtrip_ok"] = True
    else:
        info["extract_stderr"] = err_ext[-200:]
    return info


def run_suite(
    fixture_dir: pathlib.Path,
    install_root: pathlib.Path,
    *,
    launcher: str = "/usr/bin/wcos-run",
    gate: GateController | Any = None,
    run_app: Callable[[str, pathlib.Path, list[str], float], tuple[int, float, str, str, bool]] = _default_run_app,
    root_dir: pathlib.Path = pathlib.Path("/"),
    require_separate_partition: bool = True,
    timeout_s: float = 180.0,
    emit: Callable[[str], None] = _default_emit,
) -> dict[str, Any]:
    """Run all four DN-0005 real-installer phases and emit structured markers."""
    fixture_dir = _assert_safe_path(fixture_dir, label="fixture_dir")
    install_root = _assert_safe_path(install_root, label="install_root")
    _assert_safe_path(launcher, label="launcher", allow_usr_merge=True)
    meta = _strict_json_loads(_read_bounded_text(fixture_dir / "expected.json", max_bytes=MAX_JSON_BYTES, label="expected.json"))
    if not isinstance(meta, dict):
        raise ValueError("expected.json must be a JSON object")
    installer_name = _safe_basename(meta.get("file"), label="installer file")
    want_sha = str(meta.get("sha256", "")).lower()
    if not _SHA256_RE.match(want_sha):
        raise ValueError("expected.json has invalid sha256")
    installer = _assert_safe_path(fixture_dir / installer_name, label="installer")
    gate = gate or GateController()

    suite_t0 = time.monotonic()

    def step(phase: str, event: str, detail: str = "") -> None:
        dt = round(time.monotonic() - suite_t0, 2)
        suffix = f" {detail}" if detail else ""
        emit(f"INST-GATE: STEP t={dt}s phase={phase} event={event}{suffix}")

    def check(name: str, ok: bool, detail: str) -> bool:
        emit(f"INST-GATE: CHECK {name} {'PASS' if ok else 'FAIL'} - {detail}")
        return ok

    step("init", "suite-start", f"app={meta['id']} timeout={timeout_s}s")

    results: dict[str, Any] = {
        "app_id": meta["id"],
        "installer_file": meta["file"],
        "expected_sha256": want_sha,
        "phases": {},
        "all_ok": True,
    }

    if not installer.is_file():
        check("fixture-sha256", False, f"missing installer {installer}")
        results["all_ok"] = False
        emit(f"INST-GATE: SUMMARY {json.dumps(results, sort_keys=True, allow_nan=False)}")
        return results

    got_sha = sha256_file(installer)
    sha_ok = got_sha == want_sha
    check("fixture-sha256", sha_ok, f"got={got_sha[:12]} want={want_sha[:12]}")
    results["all_ok"] = results["all_ok"] and sha_ok

    install_root.mkdir(parents=True, exist_ok=True)
    _chown_app_user(install_root)
    separate_fs = is_separate_partition(install_root, root_dir=root_dir)
    results["separate_app_data_partition"] = separate_fs
    part_ok = separate_fs or not require_separate_partition
    check(
        "app-data-partition",
        part_ok,
        f"separate_fs={separate_fs} require={require_separate_partition} target={install_root}",
    )
    results["all_ok"] = results["all_ok"] and part_ok

    baseline_elapsed: float | None = None

    for phase, gate_mode in (
        ("baseline", "off"),
        ("gate-on", "on"),
        ("gate-delay", "delay"),
        ("gate-deny", "deny"),
    ):
        phase_dir = install_root / f"wcos-inst-{phase}"
        work_dir = install_root / f"wcos-work-{phase}"
        if phase_dir.exists():
            shutil.rmtree(phase_dir, ignore_errors=True)
        if work_dir.exists():
            shutil.rmtree(work_dir, ignore_errors=True)
        phase_dir.mkdir(parents=True, exist_ok=True)
        _chown_app_user(phase_dir)

        if phase == "gate-deny":
            # Pre-seed an EICAR-tagged MZ payload inside the target folder so a
            # deny-path open is exercised with zero raw EICAR committed in git.
            eicar_dll = phase_dir / "7z.dll"
            eicar_dll.write_bytes(make_eicar_mz_payload())
            _chown_app_user(eicar_dll)

        step(phase, "gate-mode-start", f"mode={gate_mode}")
        gate_state = gate.set_mode(gate_mode)
        step(phase, "gate-mode-done", f"mode={gate_mode} rc={gate_state.get('systemctl_rc')}")
        win_target = f"C:\\wcos-inst-{phase}"
        step(phase, "installer-start", f"target={win_target}")
        rc, elapsed_s, stdout, stderr, timed_out = run_app(
            launcher, installer, ["/S", f"/D={win_target}"], timeout_s
        )
        step(phase, "installer-done", f"rc={rc} elapsed={elapsed_s}s timed_out={timed_out}")
        leftover = sorted(p.name for p in phase_dir.iterdir()) if phase_dir.exists() else []
        phase_rec: dict[str, Any] = {
            "phase": phase,
            "gate_mode": gate_mode,
            "gate_state": gate_state,
            "install_rc": rc,
            "elapsed_s": elapsed_s,
            "timed_out": timed_out,
            "leftover_files": leftover,
            "stderr_tail": stderr.strip().splitlines()[-1] if stderr.strip() else "",
        }

        if phase in ("baseline", "gate-on"):
            step(phase, "verify-start")
            verify = _verify_installed_7z(launcher, phase_dir, work_dir, run_app, timeout_s)
            step(
                phase,
                "verify-done",
                f"has_exe={verify.get('has_7z_exe')} add_rc={verify.get('add_rc')} "
                f"extract_rc={verify.get('extract_rc')} roundtrip={verify.get('roundtrip_ok')}",
            )
            phase_rec["verify"] = verify
            if phase == "baseline":
                baseline_elapsed = elapsed_s
            elif baseline_elapsed and baseline_elapsed > 0:
                phase_rec["overhead_pct"] = round(((elapsed_s - baseline_elapsed) / baseline_elapsed) * 100.0, 2)
            ok = (rc == 0) and (not timed_out) and bool(verify.get("roundtrip_ok"))
            detail = (
                f"rc={rc} elapsed={elapsed_s}s roundtrip={verify.get('roundtrip_ok')}"
                + (f" overhead={phase_rec['overhead_pct']}%" if "overhead_pct" in phase_rec else "")
            )
            check(f"phase-{phase}", ok, detail)
            results["all_ok"] = results["all_ok"] and ok
        elif phase == "gate-delay":
            step(phase, "verify-start")
            verify = _verify_installed_7z(launcher, phase_dir, work_dir, run_app, timeout_s)
            step(phase, "verify-done", f"roundtrip={verify.get('roundtrip_ok')}")
            phase_rec["verify"] = verify
            # Record installer reaction to a slow scan; fail only if it hung past timeout.
            ok = not timed_out
            detail = f"rc={rc} elapsed={elapsed_s}s timed_out={timed_out} roundtrip={verify.get('roundtrip_ok')}"
            check("phase-gate-delay", ok, detail)
            results["all_ok"] = results["all_ok"] and ok
        else:  # gate-deny
            denials = gate.read_denials()
            valid_reasons = sorted({d.get("reason", "") for d in denials if d.get("reason") in DENY_REASONS})
            phase_rec["deny_count"] = len(denials)
            phase_rec["deny_reasons"] = valid_reasons
            # DN-0005: must record installer behaviour after a denied open AND log a valid denial reason.
            ok = (not timed_out) and bool(valid_reasons)
            detail = (
                f"rc={rc} elapsed={elapsed_s}s deny_count={len(denials)} "
                f"reasons={','.join(valid_reasons) or 'none'} files={len(leftover)}"
            )
            check("phase-gate-deny", ok, detail)
            results["all_ok"] = results["all_ok"] and ok

        if (not ok) or timed_out:
            read_tail = getattr(gate, "read_journal_tail", None)
            if callable(read_tail):
                tail_lines = read_tail(20)
                if tail_lines:
                    phase_rec["gate_journal_tail"] = tail_lines
                    for jline in tail_lines:
                        emit(f"INST-GATE: GATE-LOG phase={phase} {jline}")

        results["phases"][phase] = phase_rec
        emit(f"INST-GATE: RESULT {json.dumps(phase_rec, sort_keys=True, allow_nan=False)}")

    # Always restore gate to off at the end of the test run.
    step("cleanup", "gate-off-start")
    gate.set_mode("off")
    step("cleanup", "suite-done", f"all_ok={results['all_ok']}")
    emit(f"INST-GATE: SUMMARY {json.dumps(results, sort_keys=True, allow_nan=False)}")
    return results


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Guest runner for DN-0005 real-installer gate test")
    ap.add_argument("--fixture-dir", type=pathlib.Path, required=True)
    ap.add_argument(
        "--install-root",
        type=pathlib.Path,
        default=DEFAULT_INSTALL_ROOT,
    )
    ap.add_argument("--launcher", default="/usr/bin/wcos-run")
    ap.add_argument("--deadline", type=float, default=None, help="Optional gate open deadline override in seconds")
    ap.add_argument("--delay", type=float, default=2.0, help="Simulated slow-scan delay in seconds")
    ap.add_argument("--timeout", type=float, default=180.0)
    ap.add_argument("--allow-same-partition", action="store_true")
    args = ap.parse_args(argv)
    try:
        _assert_safe_path(args.fixture_dir, label="--fixture-dir")
        _assert_safe_path(args.install_root, label="--install-root")
        _assert_safe_path(args.launcher, label="--launcher", allow_usr_merge=True)
    except (OSError, ValueError) as exc:
        print(f"error: {_scrub_user_paths(exc)}", file=sys.stderr)
        return 2
    if args.deadline is not None and (not math.isfinite(args.deadline) or args.deadline <= 0):
        print("error: --deadline must be a finite number > 0", file=sys.stderr)
        return 2
    if not math.isfinite(args.delay) or args.delay < 0:
        print("error: --delay must be a finite number >= 0", file=sys.stderr)
        return 2
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        print("error: --timeout must be a finite number > 0", file=sys.stderr)
        return 2

    try:
        gate = GateController(deadline_s=args.deadline, delay_s=args.delay)
        res = run_suite(
            args.fixture_dir,
            args.install_root,
            launcher=args.launcher,
            gate=gate,
            require_separate_partition=not args.allow_same_partition,
            timeout_s=args.timeout,
        )
    except (OSError, ValueError) as exc:
        print(f"error: {_scrub_user_paths(exc)}", file=sys.stderr)
        return 2
    return 0 if res["all_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
