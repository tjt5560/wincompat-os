# SPDX-License-Identifier: MPL-2.0
"""M2 AMSI-compatible broker-side stub (clean-room, local-only, fail-closed).

Implements public AMSI scan semantics (standard AMSI_RESULT_* values) on the broker side
per docs/security/ENGINE_BROKER_IPC.md and security/M2_M4_ROADMAP.md:
  - Accepts an in-memory buffer (sealed into an immutable memfd) or a caller-supplied
    UNIX_FD (regular file / memfd), enforcing strict size bounds (default 4 MiB).
  - Forwards the read-only fd to the sandboxed scanner engine (wcos_broker.Broker / Engine).
  - Fail-closed on every error path: engine unavailable, crash, timeout, protocol error,
    malformed verdict, oversized buffer, invalid fd, or degraded state -> BLOCKED (never clean).
  - Local-only, zero upload, zero vendor code/headers/signatures.
"""
from __future__ import annotations

import dataclasses
import errno
import fcntl
import os
import re
import stat
import tempfile
from typing import Callable

# Public AMSI result codes (standard documented numeric values).
AMSI_RESULT_CLEAN = 0
AMSI_RESULT_NOT_DETECTED = 1
AMSI_RESULT_BLOCKED_BY_ADMIN_START = 16384  # 0x4000
AMSI_RESULT_BLOCKED_BY_ADMIN_END = 20479    # 0x4FFF
AMSI_RESULT_DETECTED = 32768                # 0x8000

MAX_AMSI_BUFFER_BYTES = 4 * 1024 * 1024     # 4 MiB default cap
MAX_CONFIGURABLE_BUFFER_BYTES = 64 * 1024 * 1024  # 64 MiB hard ceiling
MAX_AMSI_DETECTIONS = 256
MAX_SHA256_LEN = 128
MAX_LABEL_LEN = 256

# Linux memfd sealing constants (fallback-safe if kernel/stdlib lacks them).
_F_ADD_SEALS = getattr(fcntl, "F_ADD_SEALS", 1033)
_F_SEAL_SEAL = getattr(fcntl, "F_SEAL_SEAL", 0x0001)
_F_SEAL_SHRINK = getattr(fcntl, "F_SEAL_SHRINK", 0x0002)
_F_SEAL_GROW = getattr(fcntl, "F_SEAL_GROW", 0x0004)
_F_SEAL_WRITE = getattr(fcntl, "F_SEAL_WRITE", 0x0008)
_ALL_IMMUTABLE_SEALS = _F_SEAL_WRITE | _F_SEAL_SHRINK | _F_SEAL_GROW | _F_SEAL_SEAL


def amsi_result_is_malware(result: int) -> bool:
    """Public AMSI semantics: result >= AMSI_RESULT_DETECTED means malware."""
    return isinstance(result, int) and not isinstance(result, bool) and result >= AMSI_RESULT_DETECTED


def amsi_result_is_blocked(result: int) -> bool:
    """WCOS fail-closed policy: any result >= AMSI_RESULT_BLOCKED_BY_ADMIN_START blocks execution."""
    return (
        isinstance(result, int)
        and not isinstance(result, bool)
        and result >= AMSI_RESULT_BLOCKED_BY_ADMIN_START
    )


_USER_PATH_RE = re.compile(r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s\'\"`:;,)\]]+|/root(?:[/\\][^/\\\s\'\"`:;,)\]]+)?(?![A-Za-z0-9_-]))", re.IGNORECASE)
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s\'\"`:;,)\]]+", re.IGNORECASE)
_FAT_CHMOD_ERRNOS = frozenset(
    e for e in (
        errno.EPERM,
        getattr(errno, "EOPNOTSUPP", errno.EPERM),
        getattr(errno, "ENOTSUP", errno.EPERM),
        errno.EINVAL,
    )
)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        out = _USER_PATH_RE.sub("/<user-dir>", str(text))
        return _WIN_USER_PATH_RE.sub("/<user-dir>", out)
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


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as e:
        if e.errno not in _FAT_CHMOD_ERRNOS:
            raise


def _sanitize_label(raw: object, fallback: str = "amsi") -> str:
    if not isinstance(raw, str):
        return fallback
    cleaned = "".join(ch for ch in raw if ch >= " " and ch != "\x7f")
    cleaned = _scrub_user_path(cleaned).strip()[:MAX_LABEL_LEN]
    return cleaned or fallback


def _create_sealed_memfd(data: bytes) -> tuple[int, bool]:
    """Write bytes into an immutable sealed memfd (or unlinked temp file fallback).

    Returns (fd, sealed_bool). Caller owns fd and must close it.
    """
    if hasattr(os, "memfd_create"):
        flags = getattr(os, "MFD_CLOEXEC", 0) | getattr(os, "MFD_ALLOW_SEALING", 0)
        try:
            fd = os.memfd_create("wcos-amsi-buf", flags)
            try:
                view = memoryview(data)
                written = 0
                while written < len(view):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError("short write to memfd")
                    written += n
                os.lseek(fd, 0, os.SEEK_SET)
                sealed = False
                if getattr(os, "MFD_ALLOW_SEALING", 0):
                    try:
                        fcntl.fcntl(fd, _F_ADD_SEALS, _ALL_IMMUTABLE_SEALS)
                        sealed = True
                    except OSError:
                        sealed = False
                return fd, sealed
            except BaseException:
                os.close(fd)
                raise
        except OSError:
            pass

    # Fallback: unlinked temporary regular file.
    tf = tempfile.TemporaryFile(mode="w+b")
    dup_fd = -1
    try:
        tf.write(data)
        tf.flush()
        os.lseek(tf.fileno(), 0, os.SEEK_SET)
        dup_fd = os.dup(tf.fileno())
        os.set_inheritable(dup_fd, False)
        _best_effort_fchmod(dup_fd, 0o600)
        out_fd = dup_fd
        dup_fd = -1
        return out_fd, False
    finally:
        if dup_fd >= 0:
            try:
                os.close(dup_fd)
            except OSError:
                pass
        tf.close()


@dataclasses.dataclass(frozen=True)
class AmsiScanVerdict:
    """Structured broker-side AMSI verdict returned to Wine / D-Bus callers."""
    amsi_result: int
    allowed: bool
    verdict: str
    reason_code: str
    detections: tuple[str, ...] = ()
    sha256: str = ""
    app_name: str = ""
    content_name: str = ""
    session_id: str = ""
    degraded: bool = False
    sealed_memfd: bool = False

    def to_dict(self) -> dict:
        return {
            "amsi_result": self.amsi_result,
            "allowed": self.allowed,
            "verdict": self.verdict,
            "reason_code": self.reason_code,
            "detections": list(self.detections),
            "sha256": self.sha256,
            "app_name": self.app_name,
            "content_name": self.content_name,
            "session_id": self.session_id,
            "degraded": self.degraded,
            "sealed_memfd": self.sealed_memfd,
        }


class AmsiBrokerStub:
    """Broker-side AMSI-compatible buffer/memfd scanner backed by the sandboxed engine."""

    def __init__(
        self,
        scan_fn: Callable[[int, str], dict] | None = None,
        max_buffer_bytes: int = MAX_AMSI_BUFFER_BYTES,
    ):
        if (
            isinstance(max_buffer_bytes, bool)
            or not isinstance(max_buffer_bytes, int)
            or max_buffer_bytes < 1
            or max_buffer_bytes > MAX_CONFIGURABLE_BUFFER_BYTES
        ):
            raise ValueError(f"max_buffer_bytes must be an int in 1..{MAX_CONFIGURABLE_BUFFER_BYTES}")
        if scan_fn is not None and not callable(scan_fn):
            raise TypeError("scan_fn must be callable or None")
        self._scan_fn = scan_fn
        self.max_buffer_bytes = max_buffer_bytes
        self.degraded = False
        self.last_error = ""

    @classmethod
    def from_broker(cls, broker, max_buffer_bytes: int = MAX_AMSI_BUFFER_BYTES) -> "AmsiBrokerStub":
        scan_fn = getattr(broker, "scan_client_fd", None)
        if not callable(scan_fn):
            raise TypeError("broker must provide a callable scan_client_fd")
        return cls(scan_fn=scan_fn, max_buffer_bytes=max_buffer_bytes)

    def _fail_closed(
        self,
        reason_code: str,
        app_name: str,
        content_name: str,
        session_id: str,
        *,
        mark_degraded: bool = True,
        sealed_memfd: bool = False,
    ) -> AmsiScanVerdict:
        if mark_degraded:
            self.degraded = True
            self.last_error = reason_code
        return AmsiScanVerdict(
            amsi_result=AMSI_RESULT_BLOCKED_BY_ADMIN_START,
            allowed=False,
            verdict="error",
            reason_code=reason_code,
            app_name=app_name,
            content_name=content_name,
            session_id=session_id,
            degraded=self.degraded,
            sealed_memfd=sealed_memfd,
        )

    def _map_engine_reply(
        self,
        reply: object,
        app_name: str,
        content_name: str,
        session_id: str,
        sealed_memfd: bool,
    ) -> AmsiScanVerdict:
        if not isinstance(reply, dict):
            return self._fail_closed(
                "protocol_error", app_name, content_name, session_id, sealed_memfd=sealed_memfd
            )
        verdict = reply.get("verdict")
        if not isinstance(verdict, str):
            return self._fail_closed(
                "protocol_error", app_name, content_name, session_id, sealed_memfd=sealed_memfd
            )
        raw_dets = reply.get("detections", [])
        if not isinstance(raw_dets, list) or len(raw_dets) > MAX_AMSI_DETECTIONS:
            return self._fail_closed(
                "protocol_error", app_name, content_name, session_id, sealed_memfd=sealed_memfd
            )
        norm_dets: list[str] = []
        for item in raw_dets:
            if isinstance(item, str) and item:
                norm_dets.append(_sanitize_label(item, "detection"))
            elif isinstance(item, dict) and isinstance(item.get("name"), str) and item["name"]:
                eng = item.get("engine")
                if eng is not None and not isinstance(eng, str):
                    return self._fail_closed(
                        "protocol_error", app_name, content_name, session_id, sealed_memfd=sealed_memfd
                    )
                det_str = f"{eng}:{item['name']}" if eng else item["name"]
                norm_dets.append(_sanitize_label(det_str, "detection"))
            else:
                return self._fail_closed(
                    "protocol_error", app_name, content_name, session_id, sealed_memfd=sealed_memfd
                )
        raw_sha = reply.get("sha256")
        sha256 = _sanitize_label(raw_sha, "")[:MAX_SHA256_LEN] if isinstance(raw_sha, str) else ""

        if verdict == "clean":
            if norm_dets:
                return self._fail_closed(
                    "protocol_error", app_name, content_name, session_id, sealed_memfd=sealed_memfd
                )
            self.degraded = False
            self.last_error = ""
            return AmsiScanVerdict(
                amsi_result=AMSI_RESULT_CLEAN,
                allowed=True,
                verdict="clean",
                reason_code="",
                detections=(),
                sha256=sha256,
                app_name=app_name,
                content_name=content_name,
                session_id=session_id,
                degraded=False,
                sealed_memfd=sealed_memfd,
            )
        if verdict in ("malicious", "suspicious"):
            self.degraded = False
            self.last_error = ""
            return AmsiScanVerdict(
                amsi_result=AMSI_RESULT_DETECTED,
                allowed=False,
                verdict=verdict,
                reason_code="detected" if verdict == "malicious" else "suspicious",
                detections=tuple(norm_dets),
                sha256=sha256,
                app_name=app_name,
                content_name=content_name,
                session_id=session_id,
                degraded=False,
                sealed_memfd=sealed_memfd,
            )
        if verdict == "skipped":
            return self._fail_closed(
                "skipped_fail_closed", app_name, content_name, session_id,
                mark_degraded=False, sealed_memfd=sealed_memfd,
            )
        if verdict == "error":
            return self._fail_closed(
                "engine_error", app_name, content_name, session_id, sealed_memfd=sealed_memfd
            )
        return self._fail_closed(
            "unknown_verdict", app_name, content_name, session_id, sealed_memfd=sealed_memfd
        )

    def _invoke_engine(
        self,
        fd: int,
        app_name: str,
        content_name: str,
        session_id: str,
        sealed_memfd: bool,
    ) -> AmsiScanVerdict:
        if self._scan_fn is None:
            return self._fail_closed(
                "engine_unavailable", app_name, content_name, session_id, sealed_memfd=sealed_memfd
            )
        label = f"amsi:{app_name}:{content_name}"[:MAX_LABEL_LEN]
        try:
            reply = self._scan_fn(fd, label)
        except TimeoutError:
            return self._fail_closed(
                "engine_timeout", app_name, content_name, session_id, sealed_memfd=sealed_memfd
            )
        except Exception as exc:
            msg = str(exc).lower()
            code = "engine_timeout" if "timeout" in msg else "engine_unavailable"
            return self._fail_closed(
                code, app_name, content_name, session_id, sealed_memfd=sealed_memfd
            )
        return self._map_engine_reply(reply, app_name, content_name, session_id, sealed_memfd)

    def scan_buffer(
        self,
        data: bytes | bytearray | memoryview,
        app_name: str,
        content_name: str = "",
        session_id: str = "",
    ) -> AmsiScanVerdict:
        """Scan an in-memory buffer via a sealed memfd forwarded to the sandboxed engine."""
        s_app = _sanitize_label(app_name, "amsi-app")
        s_content = _sanitize_label(content_name, "buffer")
        s_sess = _sanitize_label(session_id, "")

        if not isinstance(data, (bytes, bytearray, memoryview)):
            return self._fail_closed(
                "invalid_buffer_type", s_app, s_content, s_sess, mark_degraded=False
            )
        nbytes = data.nbytes if isinstance(data, memoryview) else len(data)
        if nbytes > self.max_buffer_bytes:
            return self._fail_closed(
                "buffer_too_large", s_app, s_content, s_sess, mark_degraded=False
            )
        raw = bytes(data)
        if len(raw) > self.max_buffer_bytes:
            return self._fail_closed(
                "buffer_too_large", s_app, s_content, s_sess, mark_degraded=False
            )
        try:
            fd, sealed = _create_sealed_memfd(raw)
        except OSError:
            return self._fail_closed(
                "memfd_create_failed", s_app, s_content, s_sess, mark_degraded=True
            )
        try:
            return self._invoke_engine(fd, s_app, s_content, s_sess, sealed_memfd=sealed)
        finally:
            os.close(fd)

    def scan_memfd(
        self,
        fd: int,
        app_name: str,
        content_name: str = "",
        session_id: str = "",
    ) -> AmsiScanVerdict:
        """Scan a caller-supplied UNIX_FD (regular file or sealed memfd) without closing caller's fd."""
        s_app = _sanitize_label(app_name, "amsi-app")
        s_content = _sanitize_label(content_name, "memfd")
        s_sess = _sanitize_label(session_id, "")

        if isinstance(fd, bool) or not isinstance(fd, int) or fd < 0:
            return self._fail_closed(
                "invalid_fd", s_app, s_content, s_sess, mark_degraded=False
            )
        try:
            st = os.fstat(fd)
        except OSError:
            return self._fail_closed(
                "invalid_fd", s_app, s_content, s_sess, mark_degraded=False
            )
        if not stat.S_ISREG(st.st_mode):
            return self._fail_closed(
                "not_regular_file", s_app, s_content, s_sess, mark_degraded=False
            )
        if st.st_size < 0 or st.st_size > self.max_buffer_bytes:
            return self._fail_closed(
                "buffer_too_large", s_app, s_content, s_sess, mark_degraded=False
            )
        try:
            accmode = fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE
            if accmode == os.O_WRONLY:
                return self._fail_closed(
                    "invalid_fd", s_app, s_content, s_sess, mark_degraded=False
                )
        except OSError:
            return self._fail_closed(
                "invalid_fd", s_app, s_content, s_sess, mark_degraded=False
            )
        try:
            os.lseek(fd, 0, os.SEEK_SET)
        except OSError:
            return self._fail_closed(
                "invalid_fd", s_app, s_content, s_sess, mark_degraded=False
            )
        return self._invoke_engine(fd, s_app, s_content, s_sess, sealed_memfd=False)
