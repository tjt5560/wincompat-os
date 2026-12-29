#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""M2 post-activation crash-loop automatic rollback guard for WCOS definitions.

Tracks sandboxed engine crashes within the post-activation probation window
(default 300 s / 5 min, matching M2 reliability gate) and automatically rolls
back the A/B definitions Store to its previous valid slot when the crash
threshold is reached. Highest sequence number remains monotonic so the faulty
definition set cannot be replayed.

Zero network I/O, zero telemetry, symlink-refusing atomic state persistence.
"""
from __future__ import annotations

import argparse
import errno
import json
import math
import os
import re
import secrets
import stat
import sys
import time
from typing import Any, Callable

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import definitions as defs

SCHEMA_VERSION = "wcos.crash_rollback.state.v1"
DEFAULT_PROBATION_SECONDS = 300.0   # M2 gate: automatic rollback <= 5 min


def _whole_seconds(value: float) -> int:
    """Round a non-negative duration up to whole seconds for published results (no JSON floats)."""
    return int(math.ceil(float(value)))
DEFAULT_CRASH_THRESHOLD = 3
MAX_STATE_BYTES = 64 * 1024
STATE_FILENAME = "crash_guard.json"
MAX_REASON_LEN = 128


def _sanitize_reason(reason: str) -> str:
    cleaned = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in str(reason or "engine_crash"))
    cleaned = " ".join(cleaned.split())
    return (cleaned[:MAX_REASON_LEN] or "engine_crash")


_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")

_USER_PATH_RE = re.compile(r"(/(?:home|Users|run/media|media|mnt)/)[^/\\\s'\"` :;,\)\]]+", re.IGNORECASE)
_ROOT_PATH_RE = re.compile(r"/root(?:[/\\][^/\\\s'\"` :;,\)\]]+)?(?![A-Za-z0-9_-])", re.IGNORECASE)
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"` :;,\)\]]+", re.IGNORECASE)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        s = _USER_PATH_RE.sub(r"\1<redacted>", str(text))
        s = _ROOT_PATH_RE.sub("/<user-dir>", s)
        return _WIN_USER_PATH_RE.sub("<user-path>", s)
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


def _assert_writable_dir(dir_path: str, label: str = "state directory") -> None:
    cur = os.path.abspath(dir_path)
    while True:
        try:
            st = os.lstat(cur)
            break
        except (FileNotFoundError, NotADirectoryError):
            parent = os.path.dirname(cur)
            if parent == cur:
                return
            cur = parent
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise OSError(errno.ENOTDIR, f"{label} ancestor is not a real directory", _scrub_user_path(cur))
    if (st.st_mode & 0o222) == 0:
        raise OSError(errno.EROFS, f"{label} is read-only", _scrub_user_path(cur))
    if hasattr(os, "statvfs"):
        is_ro = False
        try:
            sv = os.statvfs(cur)
            f_flag = getattr(sv, "f_flag", None)
            if isinstance(f_flag, int) and (f_flag & getattr(os, "ST_RDONLY", 1)):
                is_ro = True
        except OSError:
            pass
        if is_ro:
            raise OSError(errno.EROFS, f"{label} is on a read-only filesystem", _scrub_user_path(cur))
    if not os.access(cur, os.W_OK | os.X_OK):
        raise OSError(errno.EROFS, f"{label} is not writable", _scrub_user_path(cur))



def _is_forbidden_system_path(path: str) -> bool:
    raw_norm = path.replace("\\", "/")
    slash_norm = re.sub(r"^/+", "/", raw_norm) if raw_norm.startswith("/") else raw_norm
    for cand in (slash_norm, os.path.normpath(os.path.abspath(path)), os.path.realpath(path)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                return True
    return False


def _check_safe_path(path: str, label: str = "path") -> str:
    if not isinstance(path, str) or not path.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise ValueError(f"invalid {label}: empty or control character")
    if ".." in path.replace("\\", "/").split("/"):
        raise ValueError(f"refusing '..' traversal in {label}: {_scrub_user_path(path)}")
    if _is_forbidden_system_path(path):
        raise ValueError(f"refusing system path in {label}: {_scrub_user_path(path)}")
    abs_p = os.path.abspath(path)
    parts = [p for p in abs_p.split(os.sep) if p]
    cur = os.sep if abs_p.startswith(os.sep) else ""
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part)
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
    return abs_p


def _reject_constant(tok: str):
    raise ValueError(f"non-finite JSON constant not allowed: {tok!r}")


def _read_json_nofollow(path: str) -> dict[str, Any] | None:
    try:
        _check_safe_path(path, "state path")
    except ValueError:
        return None
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o444) == 0 or st.st_size > MAX_STATE_BYTES:
            return None
        chunks: list[bytes] = []
        total = 0
        while True:
            part = os.read(fd, 8192)
            if not part:
                break
            total += len(part)
            if total > MAX_STATE_BYTES:
                return None
            chunks.append(part)
        obj = json.loads(b"".join(chunks).decode("utf-8"), object_pairs_hook=defs._no_dups, parse_constant=_reject_constant)
        return obj if isinstance(obj, dict) else None
    except (OSError, UnicodeDecodeError, ValueError, defs.DefinitionsError):
        return None
    finally:
        os.close(fd)


def _write_json_atomic(path: str, data: dict[str, Any]) -> None:
    try:
        abs_path = _check_safe_path(path, "state path")
    except ValueError as exc:
        raise OSError(errno.ELOOP if "symlink" in str(exc) else errno.EPERM, str(exc), _scrub_user_path(path)) from None
    parent = os.path.dirname(abs_path)
    _assert_writable_dir(parent, "state directory")
    os.makedirs(parent, mode=0o700, exist_ok=True)
    dflags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    dfd = os.open(parent, dflags)
    os.close(dfd)

    tmp = os.path.join(parent, f".{os.path.basename(abs_path)}.{secrets.token_hex(4)}.tmp")
    raw = (json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    wflags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(tmp, wflags, 0o600)
    try:
        try:
            view = memoryview(raw)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("short write")
                written += n
            try:
                os.fchmod(fd, 0o600)
            except OSError as chmod_err:
                if chmod_err.errno not in (
                    errno.EPERM,
                    errno.EOPNOTSUPP,
                    getattr(errno, "ENOTSUP", errno.EOPNOTSUPP),
                    errno.EINVAL,
                ):
                    raise
            os.fsync(fd)
        finally:
            os.close(fd)
        if os.path.islink(abs_path):
            raise OSError(errno.ELOOP, "state file must not be a symlink", _scrub_user_path(abs_path))
        os.replace(tmp, abs_path)
        defs._fsync_dir(parent)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class CrashLoopGuard:
    """Monitors post-update engine crashes and triggers A/B rollback within probation."""

    def __init__(
        self,
        store: defs.DefinitionStore,
        *,
        probation_seconds: float = DEFAULT_PROBATION_SECONDS,
        crash_threshold: int = DEFAULT_CRASH_THRESHOLD,
        now_fn: Callable[[], float] | None = None,
    ):
        if isinstance(probation_seconds, bool) or not math.isfinite(probation_seconds) or probation_seconds <= 0:
            raise ValueError("probation_seconds must be a finite number > 0")
        if isinstance(crash_threshold, bool) or not isinstance(crash_threshold, int) or crash_threshold < 1:
            raise ValueError("crash_threshold must be an int >= 1")
        self.store = store
        self.probation_seconds = float(probation_seconds)
        self.crash_threshold = int(crash_threshold)
        self.now_fn = now_fn or store.now
        self.state_path = os.path.join(store.root, STATE_FILENAME)

    def _load_guard_state(self) -> dict[str, Any]:
        obj = _read_json_nofollow(self.state_path)
        if not isinstance(obj, dict) or obj.get("schema") != SCHEMA_VERSION:
            return {
                "schema": SCHEMA_VERSION,
                "tracked_slot": None,
                "tracked_sequence": None,
                "crash_count": 0,
                "crash_timestamps": [],
                "stabilized_slot": None,
                "stabilized_sequence": None,
                "last_rollback": None,
            }
        return {
            "schema": SCHEMA_VERSION,
            "tracked_slot": obj.get("tracked_slot"),
            "tracked_sequence": obj.get("tracked_sequence"),
            "crash_count": obj["crash_count"]
            if (not isinstance(obj.get("crash_count"), bool) and isinstance(obj.get("crash_count"), int) and obj["crash_count"] >= 0)
            else 0,
            "crash_timestamps": [
                t for t in obj.get("crash_timestamps", [])
                if not isinstance(t, bool) and isinstance(t, (int, float)) and math.isfinite(t)
            ][-self.crash_threshold * 4:]
            if isinstance(obj.get("crash_timestamps"), list) else [],
            "stabilized_slot": obj.get("stabilized_slot"),
            "stabilized_sequence": obj.get("stabilized_sequence"),
            "last_rollback": obj.get("last_rollback") if isinstance(obj.get("last_rollback"), dict) else None,
        }

    def _save_guard_state(self, gs: dict[str, Any]) -> None:
        _write_json_atomic(self.state_path, gs)

    def _active_meta(self) -> tuple[str | None, str | None, dict[str, Any] | None]:
        st = self.store.load_state()
        active = st.get("active")
        previous = st.get("previous")
        slots = st.get("slots", {})
        meta = slots.get(active) if active and isinstance(slots, dict) else None
        return active, previous, meta if isinstance(meta, dict) else None

    def _elapsed_since_applied(self, meta: dict[str, Any], now: float) -> float | None:
        applied_at = meta.get("applied_at")
        if not isinstance(applied_at, str):
            return None
        try:
            applied_ts = defs.parse_ts(applied_at)
        except defs.DefinitionsError:
            return None
        return max(0.0, float(now) - float(applied_ts))

    def record_engine_crash(self, reason: str = "engine_crash") -> dict[str, Any]:
        """Record one engine crash; auto-rollback if crash_threshold is hit inside probation."""
        now = float(self.now_fn())
        clean_reason = _sanitize_reason(reason)
        gs = self._load_guard_state()
        active, previous, meta = self._active_meta()

        if not active or meta is None:
            return {
                "action": "none",
                "rolled_back": False,
                "reason": "no_active_definitions",
                "active_slot": active,
                "crash_count": 0,
                "telemetry_enabled": False,
                "network_io": False,
            }

        seq = meta.get("sequence")
        ver = meta.get("version")
        elapsed = self._elapsed_since_applied(meta, now)

        # Reset crash counter if active slot/sequence changed since last observation.
        if gs["tracked_slot"] != active or gs["tracked_sequence"] != seq:
            gs["tracked_slot"] = active
            gs["tracked_sequence"] = seq
            gs["crash_count"] = 0
            gs["crash_timestamps"] = []

        if not previous and not self.store.builtin_fallback:
            gs["crash_count"] += 1
            gs["crash_timestamps"].append(int(now))
            self._save_guard_state(gs)
            return {
                "action": "none",
                "rolled_back": False,
                "reason": "no_previous_slot",
                "active_slot": active,
                "sequence": seq,
                "version": ver,
                "crash_count": gs["crash_count"],
                "telemetry_enabled": False,
                "network_io": False,
            }

        if elapsed is None or elapsed > self.probation_seconds:
            return {
                "action": "none",
                "rolled_back": False,
                "reason": "outside_probation_window",
                "active_slot": active,
                "sequence": seq,
                "version": ver,
                "elapsed_seconds": _whole_seconds(elapsed),
                "probation_seconds": _whole_seconds(self.probation_seconds),
                "crash_count": gs["crash_count"],
                "telemetry_enabled": False,
                "network_io": False,
            }

        gs["crash_count"] += 1
        gs["crash_timestamps"].append(int(now))

        if gs["crash_count"] < self.crash_threshold:
            self._save_guard_state(gs)
            return {
                "action": "recorded",
                "rolled_back": False,
                "reason": "below_threshold",
                "active_slot": active,
                "sequence": seq,
                "version": ver,
                "crash_count": gs["crash_count"],
                "crash_threshold": self.crash_threshold,
                "elapsed_seconds": _whole_seconds(elapsed),
                "probation_remaining_seconds": _whole_seconds(max(0.0, self.probation_seconds - elapsed)),
                "telemetry_enabled": False,
                "network_io": False,
            }

        # Threshold reached inside probation window -> automatic rollback!
        rb_reason = f"crash_loop:{gs['crash_count']}_in_{int(elapsed)}s:{clean_reason}"
        try:
            rb = self.store.rollback(reason=rb_reason)
        except defs.DefinitionsError as exc:
            self._save_guard_state(gs)
            return {
                "action": "rollback_failed",
                "rolled_back": False,
                "reason": exc.code,
                "error": str(exc),
                "active_slot": active,
                "sequence": seq,
                "crash_count": gs["crash_count"],
                "telemetry_enabled": False,
                "network_io": False,
            }

        new_st = self.store.load_state()
        to_slot = rb["slot"]
        to_meta = new_st.get("slots", {}).get(to_slot, {})
        audit = {
            "at": defs.fmt_ts(now),
            "from_slot": active,
            "from_sequence": seq,
            "from_version": ver,
            "to_slot": to_slot,
            "to_sequence": to_meta.get("sequence"),
            "to_version": to_meta.get("version"),
            "crash_count": gs["crash_count"],
            "elapsed_seconds": _whole_seconds(elapsed),
            "reason": rb_reason,
        }
        gs["tracked_slot"] = to_slot
        gs["tracked_sequence"] = to_meta.get("sequence")
        gs["crash_count"] = 0
        gs["crash_timestamps"] = []
        gs["last_rollback"] = audit
        self._save_guard_state(gs)

        return {
            "action": "rolled_back",
            "rolled_back": True,
            "from_slot": active,
            "from_sequence": seq,
            "from_version": ver,
            "to_slot": to_slot,
            "to_sequence": to_meta.get("sequence"),
            "to_version": to_meta.get("version"),
            "crash_count": audit["crash_count"],
            "elapsed_seconds": audit["elapsed_seconds"],
            "reason": rb_reason,
            "telemetry_enabled": False,
            "network_io": False,
        }

    def record_healthy_scan(self) -> dict[str, Any]:
        """Mark the active slot stabilized once it has survived the probation window."""
        now = float(self.now_fn())
        gs = self._load_guard_state()
        active, _previous, meta = self._active_meta()
        if not active or meta is None:
            return {"stabilized": False, "reason": "no_active_definitions", "telemetry_enabled": False, "network_io": False}
        seq = meta.get("sequence")
        elapsed = self._elapsed_since_applied(meta, now)
        if elapsed is not None and elapsed >= self.probation_seconds:
            gs["tracked_slot"] = active
            gs["tracked_sequence"] = seq
            gs["crash_count"] = 0
            gs["crash_timestamps"] = []
            gs["stabilized_slot"] = active
            gs["stabilized_sequence"] = seq
            self._save_guard_state(gs)
            return {
                "stabilized": True,
                "active_slot": active,
                "sequence": seq,
                "elapsed_seconds": _whole_seconds(elapsed),
                "telemetry_enabled": False,
                "network_io": False,
            }
        return {
            "stabilized": False,
            "reason": "in_probation",
            "active_slot": active,
            "sequence": seq,
            "elapsed_seconds": _whole_seconds(elapsed) if elapsed is not None else None,
            "probation_remaining_seconds": _whole_seconds(max(0.0, self.probation_seconds - elapsed))
            if elapsed is not None else None,
            "telemetry_enabled": False,
            "network_io": False,
        }

    def status(self) -> dict[str, Any]:
        """Return current crash-loop guard status for Security Center / operators."""
        now = float(self.now_fn())
        gs = self._load_guard_state()
        active, previous, meta = self._active_meta()
        seq = meta.get("sequence") if meta else None
        elapsed = self._elapsed_since_applied(meta, now) if meta else None
        in_probation = bool(
            active and previous and elapsed is not None and elapsed <= self.probation_seconds
        )
        tracked_match = (gs["tracked_slot"] == active and gs["tracked_sequence"] == seq)
        return {
            "schema": SCHEMA_VERSION,
            "active_slot": active,
            "active_sequence": seq,
            "previous_slot": previous,
            "in_probation": in_probation,
            "probation_seconds": _whole_seconds(self.probation_seconds),
            "probation_remaining_seconds": _whole_seconds(max(0.0, self.probation_seconds - elapsed))
            if in_probation and elapsed is not None else 0,
            "crash_threshold": self.crash_threshold,
            "crash_count": gs["crash_count"] if tracked_match else 0,
            "stabilized": bool(
                active and gs["stabilized_slot"] == active and gs["stabilized_sequence"] == seq
            ),
            "last_rollback": gs["last_rollback"],
            "telemetry_enabled": False,
            "network_io": False,
        }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="WCOS post-activation definition crash-loop rollback guard")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("record-crash", "record-healthy", "status"):
        sp = sub.add_parser(name)
        sp.add_argument("--store", required=True, help="Definitions store root directory")
        sp.add_argument("--keys-dir", required=True, help="Trusted Ed25519 public keys directory")
        sp.add_argument("--probation-seconds", type=float, default=DEFAULT_PROBATION_SECONDS)
        sp.add_argument("--crash-threshold", type=int, default=DEFAULT_CRASH_THRESHOLD)
        if name == "record-crash":
            sp.add_argument("--reason", default="engine_crash")

    os.umask(0o077)
    args = ap.parse_args(argv)
    try:
        _check_safe_path(args.store, "--store")
        _check_safe_path(args.keys_dir, "--keys-dir")
        keys = defs.load_keys(args.keys_dir)
        store = defs.DefinitionStore(args.store, keys)
        guard = CrashLoopGuard(
            store,
            probation_seconds=args.probation_seconds,
            crash_threshold=args.crash_threshold,
        )
        if args.cmd == "record-crash":
            res = guard.record_engine_crash(reason=args.reason)
        elif args.cmd == "record-healthy":
            res = guard.record_healthy_scan()
        else:
            res = guard.status()
    except (OSError, ValueError, defs.DefinitionsError) as exc:
        msg = _scrub_user_path(exc)
        print(f"crash-rollback: {msg}", file=sys.stderr)
        return 2
    print(json.dumps(res, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
