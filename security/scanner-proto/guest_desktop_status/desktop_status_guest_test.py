#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host driver and verdict judge for desktop security status guest checks (A7, A8, L7, L11, L16).

Usage:
    python3 security/scanner-proto/guest_desktop_status/desktop_status_guest_test.py --stage-only DIR
    python3 security/scanner-proto/guest_desktop_status/desktop_status_guest_test.py --verdict-only DIR
    python3 security/scanner-proto/guest_desktop_status/desktop_status_guest_test.py --image IMAGE

Exits 77 when --image is omitted without --stage-only or --verdict-only.
"""
from __future__ import annotations

import argparse
import json
import errno
import os
import pathlib
import re
import secrets
import stat
import subprocess
import sys
import tempfile
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RUN_UEFI_QEMU = ROOT / "kernel/systemd-image/run-uefi-qemu.sh"
DEFAULT_RESULTS_DIR = ROOT / "testing/results/desktop-status-guest"

sys.path[:0] = [str(HERE)]
import guest_desktop_status as guest  # noqa: E402

CHECK_RE = re.compile(r"DESKTOP-STATUS: CHECK (\S+) (PASS|FAIL) - (.*)")
SUMMARY_RE = re.compile(r"DESKTOP-STATUS: SUMMARY (\{.*\})")


MAX_SERIAL_LOG_BYTES = 16 * 1024 * 1024  # 16 MiB cap on guest serial logs
MAX_STAGE_FILE_BYTES = 4 * 1024 * 1024   # 4 MiB cap on staged guest scripts/units
MIN_TIMEOUT_S = 1
MAX_TIMEOUT_S = 86400
_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")
_OPEN_RO_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_NOCTTY", 0)
)
_OPEN_WO_EXCL_FLAGS = (
    os.O_WRONLY
    | os.O_CREAT
    | os.O_EXCL
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_NOCTTY", 0)
)


def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_constant(tok: str) -> Any:
    raise ValueError(f"non-finite JSON constant not allowed: {tok!r}")


_PII_PATH_RE = re.compile(
    r"(?:[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/))[^\\/\s'\"`:;,\)\]]+"
    r"|(?:/home|/Users|/run/media|/media|/mnt)/[^/\s'\"`:;,\)\]]+"
    r"|(?:(?<=file://localhost)|(?<![A-Za-z0-9_.-]))/root(?:[/\\][^/\s'\"`:;,\)\]]*)?(?![A-Za-z0-9_-])",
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


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        return _PII_PATH_RE.sub("/<user-dir>", str(text))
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


def _safe_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in _FAT_CHMOD_ERRNOS:
            raise


def _assert_writable_dir(path: pathlib.Path, *, label: str = "directory") -> None:
    cur = path
    while True:
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            parent = cur.parent
            if parent == cur:
                raise PermissionError(f"no existing ancestor for {label}: {_scrub_user_path(path)}") from None
            cur = parent
            continue
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink ancestor in {label}: {_scrub_user_path(cur)}")
        if not stat.S_ISDIR(st.st_mode) or (st.st_mode & 0o222) == 0:
            raise PermissionError(f"read-only {label}: {_scrub_user_path(cur)}")
        is_ro = False
        if hasattr(os, "statvfs"):
            try:
                sv = os.statvfs(cur)
                fl = getattr(sv, "f_flag", None)
                if isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1)):
                    is_ro = True
            except OSError:
                pass
        if is_ro:
            raise PermissionError(f"read-only filesystem for {label}: {_scrub_user_path(cur)}")
        if not os.access(str(cur), os.W_OK | os.X_OK):
            raise PermissionError(f"{label} is not writable: {_scrub_user_path(cur)}")
        return


def _assert_safe_host_path(path: str | os.PathLike[str], *, label: str = "path") -> pathlib.Path:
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
    for cand in (norm_lead, os.path.normpath(os.path.abspath(raw)), os.path.realpath(raw)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise ValueError(f"refusing system path in {label}: {_scrub_user_path(raw)}")
    p = pathlib.Path(os.path.abspath(raw))
    cur = pathlib.Path(p.anchor)
    for part in p.parts[1:]:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink component in {label}: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"refusing special file in {label}: {_scrub_user_path(cur)}")
        if cur != p and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}")
        if cur == p and not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise ValueError(f"refusing special file in {label}: {_scrub_user_path(cur)}")
    return p


def _read_regular_bytes_bounded(path: pathlib.Path, *, max_bytes: int, label: str = "file") -> bytes:
    safe = _assert_safe_host_path(path, label=label)
    lst = os.lstat(str(safe))
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError(f"{label} must be a regular file: {_scrub_user_path(safe)}")
    if (lst.st_mode & 0o444) == 0:
        raise PermissionError(f"{label} is not readable: {_scrub_user_path(safe)}")
    fd = os.open(str(safe), _OPEN_RO_FLAGS)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} must be a regular file: {_scrub_user_path(safe)}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label} exceeds {max_bytes} byte cap: {_scrub_user_path(safe)}")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ValueError(f"{label} exceeds {max_bytes} byte cap while reading: {_scrub_user_path(safe)}")
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _read_regular_text_bounded(path: pathlib.Path, *, max_bytes: int = MAX_SERIAL_LOG_BYTES, label: str = "serial.log") -> str:
    return _read_regular_bytes_bounded(path, max_bytes=max_bytes, label=label).decode("utf-8", errors="replace")


def _write_bytes_atomic(path: pathlib.Path, data: bytes, *, mode: int = 0o600, label: str = "output") -> None:
    safe = _assert_safe_host_path(path, label=label)
    _assert_writable_dir(safe.parent, label=f"{label} parent")
    safe.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = safe.parent / f".{safe.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    fd = os.open(str(tmp), _OPEN_WO_EXCL_FLAGS, mode)
    try:
        _safe_fchmod(fd, mode)
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(f"short write for {_scrub_user_path(safe)}")
            written += n
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(str(tmp), str(safe))


def _write_json_atomic(path: pathlib.Path, obj: dict[str, Any], *, label: str = "verdict.json") -> None:
    payload = (json.dumps(obj, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    _write_bytes_atomic(path, payload, mode=0o600, label=label)


def _copy_regular_file_atomic(src: pathlib.Path, dst: pathlib.Path, *, mode: int) -> None:
    data = _read_regular_bytes_bounded(src, max_bytes=MAX_STAGE_FILE_BYTES, label="staged source")
    _write_bytes_atomic(dst, data, mode=mode, label="staged destination")


def _verify_regular_file(path: pathlib.Path, *, label: str) -> pathlib.Path:
    safe = _assert_safe_host_path(path, label=label)
    fd = os.open(str(safe), _OPEN_RO_FLAGS)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} must be a regular file: {_scrub_user_path(safe)}")
    finally:
        os.close(fd)
    return safe


def _validate_timeout(timeout: int) -> int:
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not (MIN_TIMEOUT_S <= timeout <= MAX_TIMEOUT_S):
        raise ValueError(f"timeout must be between {MIN_TIMEOUT_S} and {MAX_TIMEOUT_S} seconds")
    return timeout


def stage_extra_units(dest: pathlib.Path) -> pathlib.Path:
    """Stage the guest-root --extra-units tree expected by run-uefi-qemu.sh."""
    safe_dest = _assert_safe_host_path(dest, label="stage dest")
    sbin_dir = safe_dest / "usr/local/sbin"
    unit_dir = safe_dest / "etc/systemd/system"
    wants_dir = unit_dir / "multi-user.target.wants"
    for d in (sbin_dir, unit_dir, wants_dir):
        d.mkdir(parents=True, exist_ok=True)

    script_src = HERE / "guest_desktop_status.py"
    unit_src = HERE / "wcos-desktop-status-test.service"
    _copy_regular_file_atomic(script_src, sbin_dir / "wcos-desktop-status-guest", mode=0o755)
    _copy_regular_file_atomic(unit_src, unit_dir / "wcos-desktop-status-test.service", mode=0o644)

    link = wants_dir / "wcos-desktop-status-test.service"
    if link.exists() or link.is_symlink():
        link.unlink()
    link.symlink_to("/etc/systemd/system/wcos-desktop-status-test.service")
    return safe_dest


def judge_serial_log(serial_text: str) -> dict[str, Any]:
    if not isinstance(serial_text, str) or len(serial_text.encode("utf-8", errors="replace")) > MAX_SERIAL_LOG_BYTES:
        return {
            "passed": False,
            "missing_checks": list(guest.REQUIRED_CHECKS),
            "failed_checks": [],
            "checks": {},
            "summary": None,
        }
    checks: dict[str, dict[str, Any]] = {}
    for m in CHECK_RE.finditer(serial_text):
        checks[m.group(1)] = {"passed": m.group(2) == "PASS", "detail": m.group(3).strip()}

    summary: dict[str, Any] | None = None
    for m in SUMMARY_RE.finditer(serial_text):
        try:
            parsed = json.loads(m.group(1), object_pairs_hook=_no_dups, parse_constant=_reject_constant)
            summary = parsed if isinstance(parsed, dict) else None
        except (json.JSONDecodeError, ValueError):
            summary = None

    missing = [name for name in guest.REQUIRED_CHECKS if name not in checks]
    failed = [name for name, info in checks.items() if not info["passed"]]
    overall = (
        summary is not None
        and summary.get('desktop_status_guest') is True
        and summary.get("failed") == 0
        and summary.get("passed") == len(guest.REQUIRED_CHECKS)
        and not missing
        and not failed
    )
    return {
        "passed": overall,
        "missing_checks": missing,
        "failed_checks": failed,
        "checks": checks,
        "summary": summary,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--stage-only", type=str, help="Stage --extra-units tree into DIR and exit")
    ap.add_argument("--verdict-only", type=str, help="Judge serial.log inside DIR and write verdict.json")
    ap.add_argument("--image", type=str, help="Guest disk image to boot in QEMU")
    ap.add_argument("--results-dir", type=str, default=str(DEFAULT_RESULTS_DIR))
    ap.add_argument("--timeout", type=int, default=360)
    args = ap.parse_args(argv)

    try:
        timeout = _validate_timeout(args.timeout)
        if args.stage_only is not None:
            stage_dir = _assert_safe_host_path(args.stage_only, label="stage-only")
            stage_extra_units(stage_dir)
            print(f"staged desktop status guest test into {stage_dir}")
            return 0

        if args.verdict_only is not None:
            verdict_dir = _assert_safe_host_path(args.verdict_only, label="verdict-only")
            if not verdict_dir.is_dir():
                raise ValueError(f"verdict-only must be an existing directory: {_scrub_user_path(verdict_dir)}")
            if (os.lstat(str(verdict_dir)).st_mode & 0o555) == 0:
                raise PermissionError(f"verdict-only directory is not readable: {_scrub_user_path(verdict_dir)}")
            log_path = verdict_dir / "serial.log"
            verdict = judge_serial_log(_read_regular_text_bounded(log_path, label="serial.log"))
            _write_json_atomic(verdict_dir / "verdict.json", verdict, label="verdict.json")
            print(json.dumps(verdict, sort_keys=True, allow_nan=False))
            return 0 if verdict["passed"] else 1

        if args.image is None:
            print("desktop_status_guest_test: --image not provided (skipping guest boot)", file=sys.stderr)
            return 77

        image_path = _verify_regular_file(pathlib.Path(args.image), label="image")
        runner_path = _verify_regular_file(RUN_UEFI_QEMU, label="QEMU runner")
        results_dir = _assert_safe_host_path(args.results_dir, label="results-dir")
        results_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    except (OSError, ValueError) as exc:
        print(f"desktop_status_guest_test: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix='wcos-desktop-status-stage-') as tmp:
        stage_dir = stage_extra_units(pathlib.Path(tmp) / "extra-units")
        log_path = results_dir / "serial.log"
        env = dict(os.environ)
        env["QEMU_LOG"] = str(log_path)
        env["QEMU_TIMEOUT"] = str(timeout)
        cp = subprocess.run(
            [str(runner_path), "--extra-units", str(stage_dir), str(image_path)],
            env=env,
            timeout=timeout + 30,
            check=False,
        )
        try:
            text = _read_regular_text_bounded(log_path, label="serial.log") if log_path.exists() else ""
        except (OSError, ValueError) as exc:
            print(f"desktop_status_guest_test: {_scrub_user_path(exc)}", file=sys.stderr)
            return 2
        verdict = judge_serial_log(text)
        verdict["qemu_rc"] = cp.returncode
        try:
            _write_json_atomic(results_dir / "verdict.json", verdict, label="verdict.json")
        except (OSError, ValueError) as exc:
            print(f"desktop_status_guest_test: {_scrub_user_path(exc)}", file=sys.stderr)
            return 2
        print(json.dumps(verdict, sort_keys=True, allow_nan=False))
        return 0 if verdict["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
