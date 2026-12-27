#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""wcos-broker prototype: owns every privileged action; the scan engine is a sandboxed child.

  wcos_broker.py scan PATH... [--quarantine] [--store DIR] [--json]    one-shot, spawns a worker
  wcos_broker.py serve --socket PATH [--allow-uid N]...                 local service for UI clients
  wcos_broker.py status                                                  what the sandbox enforces

The broker opens files, hands the engine an open read-only fd, validates the engine's reply against
a strict schema, and performs quarantine itself. If the engine crashes, hangs, speaks out of
protocol or cannot be sandboxed, the file gets an "unscannable" verdict (never "clean") and a
fresh worker is started. The protocol is documented in docs/security/ENGINE_BROKER_IPC.md.

Exit codes of scan: as wcos_scan.py (0 clean, 1 detections, 2 error, 3 unscannable).
"""
from __future__ import annotations

import argparse
import collections
import errno
import json
import math
import os
import re
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ipc  # noqa: E402
import quarantine as qmod  # noqa: E402
import sandbox  # noqa: E402

WORKER = os.path.join(HERE, "engine_worker.py")
DEFAULT_STORE = os.path.join(os.environ.get("XDG_STATE_HOME", os.path.expanduser("~/.local/state")),
                             "wcos-sec", "quarantine")
VERDICTS = {"clean", "malicious", "unscannable", "skipped", "error"}
ENGINES = {"yara", "sha256"}
# Same list as archive_scan.NOT_INSPECTED (a test compares them). Kept here so the broker imports no parser for it.
NOT_INSPECTED = ("nsis", "inno", "msi", "upx", "tar", "rar", "iso", "gzip", "xz", "zstd")
HEX = re.compile(r"^[0-9a-f]{64}$")
REQUIRED_SANDBOX = ("rlimits", "no_new_privs", "seccomp")
STDERR_LINES_LOGGED = 50        # per engine process: a worker that spews cannot flood the journal
STDERR_LINE_MAX = 300
_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")
_USER_PATH_RE = re.compile(
    r"(?:/(?:home|Users|run/media|media|mnt)/[^/\s\'\"\):,\]]+|/root(?:[/\\][^/\\\s\'\"`:;,\)\]]+)?(?![A-Za-z0-9_-]))",
    re.IGNORECASE,
)
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s\'\"\):,\]]+", re.IGNORECASE)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        return _WIN_USER_PATH_RE.sub("<user-dir>", _USER_PATH_RE.sub("/<user-dir>", str(text)))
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


def _is_readonly_dir(path: str) -> bool:
    try:
        st = os.lstat(path)
        if stat.S_ISDIR(st.st_mode) and (st.st_mode & 0o222) == 0:
            return True
    except OSError:
        pass
    try:
        st_vfs = os.statvfs(path)
        if st_vfs.f_flag & getattr(os, "ST_RDONLY", 0):
            return True
    except OSError:
        pass
    return not os.access(path, os.W_OK | os.X_OK)


def _assert_writable_dir(path: str, label: str) -> None:
    cur = os.path.abspath(path)
    while True:
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            parent = os.path.dirname(cur)
            if not parent or parent == cur:
                return
            cur = parent
            continue
        except OSError as e:
            raise BrokerError(f"cannot inspect {label} {_scrub_user_path(cur)}: {_scrub_user_path(e)}") from None
        if stat.S_ISLNK(st.st_mode):
            raise BrokerError(f"{label} ancestor must not be a symlink: {_scrub_user_path(cur)}")
        if not stat.S_ISDIR(st.st_mode):
            raise BrokerError(f"{label} ancestor is not a directory: {_scrub_user_path(cur)}")
        if _is_readonly_dir(cur):
            raise BrokerError(f"{label} is read-only: {_scrub_user_path(cur)}")
        return


def _check_safe_path(path: str, label: str = "path", *, check_final_symlink: bool = False, allow_socket: bool = False) -> str:
    if not isinstance(path, str) or not path.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        raise BrokerError(f"invalid {label}: empty, whitespace-only, or control character")
    if ".." in path.replace("\\", "/").split("/"):
        raise BrokerError(f"refusing '..' traversal in {label}: {_scrub_user_path(path)}")
    absp = os.path.abspath(path)
    for cand in (os.path.normpath(absp), os.path.realpath(absp)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise BrokerError(f"refusing system path in {label}: {cand}")
    parts = [p for p in absp.split(os.sep) if p]
    check_parts = parts if check_final_symlink else parts[:-1]
    cur = os.sep if absp.startswith(os.sep) else ""
    for idx, part in enumerate(check_parts):
        cur = os.path.join(cur, part) if cur else part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(st.st_mode):
            raise BrokerError(f"refusing symlink component in {label}: {_scrub_user_path(cur)}")
        is_final = idx == len(parts) - 1
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode) or (stat.S_ISSOCK(st.st_mode) and not (allow_socket and is_final)):
            raise BrokerError(f"refusing special file component in {label}: {_scrub_user_path(cur)}")
        if not is_final and not stat.S_ISDIR(st.st_mode):
            raise BrokerError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}")
    return absp


def log(msg: str) -> None:
    """One line on the broker's stderr (the journal when run as the systemd unit)."""
    try:
        print(f"wcos-broker: {_scrub_user_path(msg)}", file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass


def log_startup_caps() -> None:
    """One CAPS line (euid, CapInh/Prm/Eff/Bnd/Amb, and whether CAP_SETUID, CAP_SETGID and CAP_SYS_ADMIN are
    really held) at broker start, so a missing capability shows in the journal before any scan is asked for.
    A root broker without CAP_SETUID cannot start the engine (it must drop to an unprivileged uid), so that
    case also gets a WARNING line naming the usual cause."""
    try:
        ps = sandbox.proc_status()
        log("CAPS " + sandbox.caps_line(ps))
        if os.geteuid() == 0:
            miss = [n for n, b in (("CAP_SETUID", sandbox.CAP_SETUID), ("CAP_SETGID", sandbox.CAP_SETGID),
                                   ("CAP_SYS_ADMIN", sandbox.CAP_SYS_ADMIN))
                    if not (sandbox.has_cap(b, ps, "CapPrm") and sandbox.has_cap(b, ps))]
            if miss:
                log("CAPS WARNING: root without " + ", ".join(miss) + ": the engine cannot drop its uid or unshare and will "
                    "refuse to start (systemd drops CAP_SETUID from a unit that sets User= together with seccomp options)")
    except Exception as e:      # diagnostics only: never stop the broker
        log(f"CAPS unavailable: {type(e).__name__}")


def printable(s, limit: int = STDERR_LINE_MAX) -> str:
    """Engine output is untrusted: ASCII printable only, bounded, so it cannot forge log lines."""
    return "".join(c if " " <= c <= "~" else "?" for c in str(s)[:limit])


class BrokerError(Exception):
    pass


def _s(v, n):
    return v[:n] if isinstance(v, str) else ""


def validate_result(res, label: str) -> dict:
    """The engine is untrusted: rebuild the verdict from known fields with bounded sizes."""
    if not isinstance(res, dict):
        raise ipc.IpcError("result is not an object")
    verdict = res.get("verdict")
    if verdict not in VERDICTS:
        raise ipc.IpcError("unknown verdict")
    out = {"path": label, "verdict": verdict, "detections": [], "sha256": None}
    dets = res.get("detections", [])
    if not isinstance(dets, list) or len(dets) > 1000:
        raise ipc.IpcError("bad detections")
    for d in dets:
        if not isinstance(d, dict) or d.get("engine") not in ENGINES or not isinstance(d.get("name"), str):
            raise ipc.IpcError("bad detection entry")
        e = {"engine": d["engine"], "name": _s(d["name"], 256)}
        if isinstance(d.get("member"), str):
            e["member"] = _s(d["member"], 2048)
        out["detections"].append(e)
    if (verdict == "malicious") != bool(out["detections"]):
        raise ipc.IpcError("verdict and detections disagree")
    sha = res.get("sha256")
    if sha is not None:
        if not isinstance(sha, str) or not HEX.match(sha):
            raise ipc.IpcError("bad sha256")
        out["sha256"] = sha
    for k in ("size", "ms"):
        val = res.get(k)
        if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
            out[k] = val
    for k in ("reason", "reason_code"):
        if isinstance(res.get(k), str):
            out[k] = _s(res[k], 512)
    if verdict == "unscannable" and "reason_code" not in out:
        raise ipc.IpcError("unscannable without reason_code")
    if "not_inspected" in res:                   # DN-0004: known values, each once, and only on a clean result
        formats = res["not_inspected"]
        if (verdict != "clean" or not isinstance(formats, list) or not formats
                or not all(isinstance(f, str) and f in NOT_INSPECTED for f in formats) or len(set(formats)) != len(formats)):
            raise ipc.IpcError("bad not_inspected")
        out["not_inspected"] = list(formats)
    arc = res.get("archive")
    if isinstance(arc, dict):
        a = {k: arc[k] for k in ("format", "members", "expanded_bytes", "max_depth")
             if isinstance(arc.get(k), (str, int)) and not isinstance(arc.get(k), bool)}
        probs = arc.get("problems", [])
        if isinstance(probs, list):
            a["problems"] = [{"code": _s(p.get("code"), 32), "reason": _s(p.get("reason"), 512),
                              **({"member": _s(p["member"], 2048)} if isinstance(p.get("member"), str) else {})}
                             for p in probs[:100] if isinstance(p, dict)]
        out["archive"] = a
    pe = res.get("pe")
    if isinstance(pe, dict) and isinstance(pe.get("machine"), str) and isinstance(pe.get("sections"), int) and not isinstance(pe.get("sections"), bool) and pe.get("sections") >= 0:
        out["pe"] = {"machine": _s(pe["machine"], 16), "sections": pe["sections"]}
    return out


def failed(label: str, code: str, reason: str) -> dict:
    """Fail-closed verdict when the engine could not produce a trustworthy answer."""
    return {"path": label, "verdict": "unscannable", "detections": [], "sha256": None,
            "reason_code": code, "reason": reason}


class Engine:
    """One sandboxed worker process, restarted on any failure."""

    def __init__(self, rules=None, hashes=None, strict=True, test_probes=False, no_sandbox=False,
                 timeout=90.0, startup_timeout=60.0, max_requests=500, max_file_mb=256, worker=None,
                 require_uid_drop=False, compiled_pack_provider=None):
        self.worker = worker or WORKER
        self.rules, self.hashes, self.strict = rules or [], hashes, strict
        self.test_probes, self.no_sandbox = test_probes, no_sandbox
        self.require_uid_drop = require_uid_drop      # production: a worker that cannot drop its uid must fail
        self.compiled_pack_provider = compiled_pack_provider  # optional () -> (memfd, rule_count, on_result) | None
        self.timeout, self.startup_timeout = timeout, startup_timeout
        self.max_requests, self.max_file_mb = max_requests, max_file_mb
        self.proc = self.sock = None
        self.status: dict = {}
        self.served = 0
        self.restarts = 0
        self._id = 0
        self.stderr_tail = collections.deque(maxlen=20)   # last lines the worker wrote to stderr
        self._drain = None

    # -- lifecycle
    def start(self):
        provider = self.compiled_pack_provider
        if provider is not None:
            pack = None
            try:
                pack = provider()
            except Exception as e:
                log(f"compiled pack provider failed, falling back to source rules: {printable(e, 200)}")
            if pack is not None:
                mfd, expected_count, on_result = pack
                try:
                    self._start_once(compiled_fd=mfd, expected_rule_count=expected_count)
                except BrokerError as e:
                    if callable(on_result):
                        try:
                            on_result(False)
                        except Exception:
                            pass
                    log(f"compiled pack worker start failed, falling back to source rules: {printable(e, 200)}")
                else:
                    if callable(on_result):
                        try:
                            on_result(True)
                        except Exception:
                            pass
                    return
        self._start_once()

    def _start_once(self, compiled_fd: int | None = None, expected_rule_count: int | None = None):
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        cmd = [sys.executable, "-I", "-B", self.worker, "--fd", str(child.fileno()), "--max-file-mb", str(self.max_file_mb)]
        pass_fds = [child.fileno()]
        if compiled_fd is not None:
            cmd += ["--compiled-fd", str(compiled_fd)]
            if expected_rule_count is not None:
                cmd += ["--expected-rule-count", str(expected_rule_count)]
            pass_fds.append(compiled_fd)
        else:
            for r in self.rules:
                cmd += ["--rules", r]
        if self.hashes:
            cmd += ["--hashes", self.hashes]
        if self.test_probes:
            cmd.append("--test-probes")
        if self.require_uid_drop and not self.no_sandbox:
            cmd.append("--require-uid-drop")
        if self.no_sandbox:
            cmd.append("--no-sandbox")
        env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}  # no inherited secrets
        # The worker's stderr is drained by a thread into a short tail and logged line by line
        # ("wcos-broker: engine[pid] stderr: ..."), so a worker that dies at start leaves its reason
        # in the journal. WCOS_BROKER_DEBUG=1 lets it write to the broker's own stderr instead.
        debug = bool(os.environ.get("WCOS_BROKER_DEBUG"))
        self.stderr_tail.clear()
        try:
            self.proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                         stderr=None if debug else subprocess.PIPE,
                                         pass_fds=tuple(pass_fds), env=env, cwd="/", start_new_session=True)
        except BaseException:
            parent.close()
            raise
        finally:
            child.close()
            if compiled_fd is not None:
                try:
                    os.close(compiled_fd)
                except OSError:
                    pass
        self._drain = None
        if not debug:
            self._drain = threading.Thread(target=self._drain_stderr, args=(self.proc, self.proc.stderr),
                                           name="wcos-engine-stderr", daemon=True)
            self._drain.start()
        self.sock = parent
        self.sock.settimeout(self.startup_timeout)
        try:
            hello, _ = ipc.recv_msg(self.sock, expect_fds=0)
        except (ipc.IpcError, OSError) as e:
            raise self._start_failed(f"engine failed to start: {printable(e) or type(e).__name__}") from None
        if hello.get("op") != "hello" or hello.get("v") != ipc.PROTO or not hello.get("ok"):
            raise self._start_failed(f"engine refused to start: {printable(hello.get('error', 'bad hello'), 200)}")
        sb = hello.get("sandbox")
        self.status = {"sandbox": sb if isinstance(sb, dict) else {}, "engines": hello.get("engines", []),
                       "rules_source": hello.get("rules_source", "compiled" if compiled_fd is not None else "source")}
        if self.strict and not self.no_sandbox:
            missing = [k for k in REQUIRED_SANDBOX if self.status["sandbox"].get(k) is not True]
            if missing:
                why = printable(self.status["sandbox"].get("seccomp_error", ""), 120)
                raise self._start_failed("engine sandbox incomplete, refusing to scan: missing " + ", ".join(missing)
                                         + (f" (seccomp_error: {why})" if why else ""))
        self.served = 0

    def _drain_stderr(self, proc, pipe):
        logged = 0
        try:
            for raw in iter(pipe.readline, b""):
                line = printable(raw.decode("utf-8", "replace").rstrip("\r\n"))
                self.stderr_tail.append(line)
                if logged < STDERR_LINES_LOGGED:
                    log(f"engine[{proc.pid}] stderr: {line}")
                    logged += 1
                    if logged == STDERR_LINES_LOGGED:
                        log(f"engine[{proc.pid}] stderr: further lines suppressed")
        except (OSError, ValueError):
            pass
        finally:
            try:
                pipe.close()
            except OSError:
                pass

    def _start_failed(self, reason: str) -> "BrokerError":
        """The worker did not come up: collect its exit status and stderr tail, log one line with the
        cause, stop the worker, and return the BrokerError to raise (its text is the short reason)."""
        try:
            rc = self.proc.wait(timeout=0.5)       # a worker that died is reaped at once; one that lives is not
            code = f"killed by signal {-rc}" if rc < 0 else f"exit status {rc}"
        except (subprocess.TimeoutExpired, AttributeError):
            code = "still running"
        if self._drain is not None:
            self._drain.join(2 if code != "still running" else 0.2)
        tail = " | ".join(self.stderr_tail) or "no stderr output"
        log(f"engine start failed: {reason}; worker {code}; stderr: {tail[:600]}")
        self.kill()
        return BrokerError(f"{reason} ({code})")

    def kill(self):
        if self.proc is not None:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        if self.sock is not None:
            self.sock.close()
        self.proc = self.sock = None

    def close(self):
        if self.sock is not None:
            try:
                self.sock.settimeout(2)
                ipc.send_msg(self.sock, {"v": ipc.PROTO, "id": 0, "op": "quit"})
            except OSError:
                pass
        self.kill()

    def _ensure(self):
        if self.proc is None or self.proc.poll() is not None:
            if self.proc is not None:
                self.kill()
                self.restarts += 1
            self.start()
        elif self.served >= self.max_requests:   # recycle: limits the impact of any engine memory leak
            self.close()
            self.restarts += 1
            self.start()

    # -- requests
    def request(self, op: str, fd=None, **fields) -> dict:
        """Send one request; returns the validated raw reply object. Raises on any failure."""
        self._ensure()
        self._id += 1
        msg = {"v": ipc.PROTO, "id": self._id, "op": op, **fields}
        self.sock.settimeout(self.timeout)
        ipc.send_msg(self.sock, msg, [fd] if fd is not None else [])
        rep, _ = ipc.recv_msg(self.sock, expect_fds=0)
        if rep.get("v") != ipc.PROTO or rep.get("id") != self._id:
            raise ipc.IpcError("reply does not match request")
        self.served += 1
        return rep

    def scan_fd(self, fd: int, label: str) -> dict:
        try:
            rep = self.request("scan", fd=fd, name=label)
            if rep.get("ok") is not True:
                err = rep.get("error") if isinstance(rep.get("error"), dict) else {}
                return failed(label, "engine_error", _s(err.get("message"), 300) or "engine reported an error")
            return validate_result(rep.get("result"), label)
        except TimeoutError:
            self.kill()
            return failed(label, "engine_timeout", f"engine did not answer within {self.timeout:g} s; worker killed")
        except ipc.IpcClosed:
            code = self._exit_note()
            self.kill()
            return failed(label, "engine_crash", f"engine died while scanning ({code}); worker restarted")
        except (ipc.IpcError, OSError) as e:
            self.kill()
            return failed(label, "engine_protocol", f"invalid reply from engine: {str(e)[:200]}")

    def _exit_note(self) -> str:
        try:
            rc = self.proc.wait(timeout=2)
        except (subprocess.TimeoutExpired, AttributeError):
            return "no exit status"
        return f"signal {-rc}" if rc < 0 else f"exit {rc}"


class Broker:
    receipts_store = None

    def __init__(self, engine: Engine, store: str = DEFAULT_STORE, max_file_size: int = 256 << 20,
                 *, receipts_store=None):
        self.engine, self.store, self.max_file_size = engine, store, max_file_size
        self.receipts_store = receipts_store

    def open_for_scan(self, path: str):
        """Open read-only without following a final symlink or blocking on a FIFO. -> (fd, stat)."""
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise BrokerError("not a regular file")
            if (st.st_mode & 0o444) == 0:
                raise PermissionError(errno.EACCES, "Permission denied")
            return fd, st
        except BaseException:
            os.close(fd)
            raise

    def scan_path(self, path: str, quarantine: bool = False) -> dict:
        try:
            fd, st = self.open_for_scan(path)
        except BrokerError as e:
            return {"path": path, "verdict": "skipped", "detections": [], "sha256": None, "reason": str(e)}
        except OSError as e:
            return {"path": path, "verdict": "error", "detections": [], "sha256": None,
                    "reason": os.strerror(e.errno) if e.errno else str(e)}
        try:
            if st.st_size > self.max_file_size:
                return {"path": path, "verdict": "skipped", "detections": [], "sha256": None,
                        "reason": "larger than size limit"}
            res = self.engine.scan_fd(fd, path)
        finally:
            os.close(fd)
        if res["verdict"] == "malicious" and quarantine:
            self._quarantine(path, st, res)
        return res

    def _record_denied_quarantine(self, path: str) -> None:
        try:
            qmod._write_quarantine_receipt(
                self.receipts_store, "quarantine", False, self.store,
                [path, os.path.abspath(__file__)])
        except Exception:
            qmod._warn_receipt_failure()

    def _quarantine(self, path: str, scanned: os.stat_result, res: dict) -> None:
        """Quarantine is a broker action. Refuse if the path no longer names the file that was scanned."""
        try:
            try:
                now = os.lstat(path)
            except OSError:
                # The scanned file was removed or became inaccessible before quarantine.
                if self.receipts_store is not None:
                    self._record_denied_quarantine(path)
                raise
            if (now.st_dev, now.st_ino, now.st_size, now.st_mtime_ns) != \
                    (scanned.st_dev, scanned.st_ino, scanned.st_size, scanned.st_mtime_ns):
                res["quarantine_error"] = "file changed after it was scanned; not quarantined"
                if self.receipts_store is not None:
                    self._record_denied_quarantine(path)
                return
            if self.receipts_store is None:
                meta = qmod.quarantine_file(path, self.store, res["detections"], expect_sha256=res.get("sha256"))
            else:
                meta = qmod.quarantine_file(path, self.store, res["detections"], expect_sha256=res.get("sha256"),
                                            receipts_store=self.receipts_store)
            res["quarantined_as"] = meta["id"]
        except (OSError, qmod.QuarantineError) as e:
            res["quarantine_error"] = str(e)

    def scan_client_fd(self, fd: int, label: str) -> dict:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return {"path": label, "verdict": "skipped", "detections": [], "sha256": None, "reason": "not a regular file"}
        return self.engine.scan_fd(fd, label)


# ----------------------------------------------------------------------------- local service

def peer_uid(conn: socket.socket) -> int:
    pid, uid, gid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    return uid


def handle_client(broker: Broker, conn: socket.socket, uid: int) -> None:
    conn.settimeout(30)
    for _ in range(1000):
        try:
            req, fds = ipc.recv_msg(conn, expect_fds=(0, 1))
        except (ipc.IpcClosed, TimeoutError):
            return
        except (ipc.IpcError, OSError):
            return                                 # malformed: drop the connection, say nothing
        rid, op = req.get("id"), req.get("op")
        try:
            if type(req.get("v")) is not int or req.get("v") != ipc.PROTO or type(rid) is not int:
                raise ValueError("bad request header")
            if op == "ping" and not fds:
                rep = {"pong": True, "engine": broker.engine.status, "restarts": broker.engine.restarts}
            elif op == "scan" and len(fds) == 1:   # the client proves it can read the file by passing it
                rep = {"result": broker.scan_client_fd(fds[0], str(req.get("name", "fd"))[:1024])}
            elif op == "scan_path" and not fds:    # path-based: only for the broker's own user
                if uid != os.geteuid():
                    raise PermissionError("scan_path is only allowed for the broker's own uid; pass an fd instead")
                rep = {"result": broker.scan_path(str(req.get("path", "")), bool(req.get("quarantine")))}
            elif op == "quarantine_list" and not fds:
                if uid != os.geteuid():
                    raise PermissionError("not allowed")
                rep = {"items": qmod.list_quarantine(broker.store)}
            else:
                raise ValueError(f"unsupported op or fd count: {str(op)[:40]!r}/{len(fds)}")
            out = {"v": ipc.PROTO, "id": rid, "ok": True, **rep}
        except PermissionError as e:
            out = {"v": ipc.PROTO, "id": rid if type(rid) is int else 0, "ok": False,
                   "error": {"code": "denied", "message": str(e)}}
        except Exception as e:
            out = {"v": ipc.PROTO, "id": rid if type(rid) is int else 0, "ok": False,
                   "error": {"code": "bad_request", "message": f"{type(e).__name__}: {e}"[:200]}}
        finally:
            for fd in fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
        try:
            ipc.send_msg(conn, out)
        except (OSError, ipc.IpcError):
            return


def serve(broker: Broker, sock_path: str, allowed_uids, stop=None, accept_timeout: float = 0.5) -> None:
    sock_path = _check_safe_path(sock_path, "--socket", check_final_symlink=True, allow_socket=True)
    d = os.path.dirname(sock_path)
    if os.path.islink(d):
        raise BrokerError(f"socket directory must not be a symlink: {d}")
    _assert_writable_dir(d, "socket directory")
    if not os.path.exists(d):
        try:
            os.makedirs(d, mode=0o700, exist_ok=True)
        except OSError as e:
            raise BrokerError(f"cannot create socket directory {_scrub_user_path(d)}: {_scrub_user_path(e.strerror or e)}") from None
    try:
        dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC)
    except OSError as e:
        raise BrokerError(f"cannot open socket directory {d}: {e.strerror or e}") from None
    os.close(dfd)
    if _is_readonly_dir(d):
        raise BrokerError(f"socket directory is read-only: {d}")
    if os.path.lexists(sock_path):
        try:
            st = os.lstat(sock_path)
            if not stat.S_ISSOCK(st.st_mode):
                raise BrokerError(f"{sock_path} exists and is not a socket")
            os.unlink(sock_path)
        except OSError as e:
            raise BrokerError(f"cannot replace stale socket {sock_path}: {e.strerror or e}") from None
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old = os.umask(0o177)
    try:
        srv.bind(sock_path)
        srv.listen(8)
    except OSError as e:
        srv.close()
        raise BrokerError(f"cannot bind socket {sock_path}: {e.strerror or e}") from None
    except BaseException:
        srv.close()
        raise
    finally:
        os.umask(old)
    srv.settimeout(accept_timeout)
    allowed = set(allowed_uids)
    try:
        while not (stop is not None and stop.is_set()):
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            with conn:
                try:
                    uid = peer_uid(conn)
                except OSError:
                    continue
                if uid not in allowed:
                    continue                      # not on the allow-list: close without a word
                handle_client(broker, conn, uid)
    finally:
        srv.close()
        try:
            os.unlink(sock_path)
        except OSError:
            pass


def client_request(sock_path: str, op: str, fd=None, timeout=30, **fields) -> dict:
    """Tiny client used by tests and by the future UI."""
    sock_path = _check_safe_path(sock_path, "socket", check_final_symlink=True, allow_socket=True)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise BrokerError(f"invalid client timeout: {timeout!r}")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(sock_path)
        ipc.send_msg(s, {"v": ipc.PROTO, "id": 1, "op": op, **fields}, [fd] if fd is not None else [])
        rep, _ = ipc.recv_msg(s, expect_fds=0)
        return rep
    finally:
        s.close()


# ----------------------------------------------------------------------------- CLI

def iter_paths(paths):
    for p in paths:
        if os.path.islink(p):
            continue
        if os.path.isdir(p):
            for root, _dirs, files in os.walk(p):
                for n in files:
                    fp = os.path.join(root, n)
                    if not os.path.islink(fp):
                        yield fp
        else:
            yield p


def exit_code(results) -> int:
    """Same rule as wcos_scan.exit_code (project-owner decision 2026-12-14, fail-closed): per-file errors and failed quarantines exit 2."""
    if any(r["verdict"] == "error" or "quarantine_error" in r for r in results):
        return 2
    if any(r["verdict"] == "malicious" for r in results):
        return 1
    return 3 if any(r["verdict"] == "unscannable" for r in results) else 0


def _check_cli_receipts_store(a) -> str:
    """Validate an explicitly requested receipt store without creating or changing files."""
    raw = a.receipts_store
    if not isinstance(raw, str) or not raw.startswith("/"):
        raise BrokerError("--receipts-store must be an absolute path")
    _check_safe_path(raw, "--receipts-store", check_final_symlink=True)
    if raw.endswith("/") or os.path.basename(raw) in ("", ".", "..") or "\\" in raw:
        raise BrokerError("--receipts-store must name a file")
    target = "/" + os.path.normpath(raw).lstrip("/")

    def inside(child, parent):
        return child == parent or child.startswith(parent.rstrip("/") + "/")

    def overlaps(other):
        if other is None:
            return False
        for candidate in {os.path.abspath(other), os.path.realpath(other)}:
            if inside(target, candidate) or inside(candidate, target):
                return True
            if os.path.lexists(target) and os.path.lexists(candidate):
                if os.path.samefile(target, candidate):
                    return True
        return False

    protected = [("--store", a.store), ("--hashes", a.hashes),
                 ("broker files", HERE), ("broker files", os.path.realpath(HERE)),
                 ("broker files", WORKER)]
    protected.extend(("--rules", rp) for rp in (a.rules or ()))
    if a.cmd == "serve":
        protected.append(("--socket", a.socket))
    if a.cmd == "scan":
        protected.extend(("scan input", fp) for fp in a.paths)
    if os.path.isdir(a.store):
        for item in qmod.list_quarantine(a.store):
            original = item.get("original_path")
            if isinstance(original, str) and os.path.isabs(original):
                protected.append(("quarantined file", original))

    for label, other in protected:
        if overlaps(other):
            raise BrokerError(f"--receipts-store overlaps {label}")

    _assert_writable_dir(os.path.dirname(target), "--receipts-store directory")
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        st = None
    if st is not None:
        if not stat.S_ISREG(st.st_mode):
            raise BrokerError("--receipts-store must be a regular file")
        if st.st_nlink != 1:
            raise BrokerError("--receipts-store must not be a hard link")
        if not (st.st_mode & 0o222) or not os.access(target, os.R_OK | os.W_OK):
            raise BrokerError("--receipts-store is not readable and writable")

    from pathlib import Path
    try:
        ar = qmod._load_quarantine_receipts()
        for line in ar._read_lines_no_follow(Path(target), max_bytes=ar.DEFAULT_MAX_BYTES):
            if ar.validate_receipt(ar._strict_json_loads(line.decode("utf-8"))):
                raise ValueError("invalid receipt")
    except Exception as e:
        raise BrokerError(f"--receipts-store cannot be used: {_scrub_user_path(e)}") from None
    return target


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="wcos-broker", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("scan", "serve", "status"):
        p = sub.add_parser(name)
        p.add_argument("--store", default=DEFAULT_STORE)
        p.add_argument("--rules", action="append")
        p.add_argument("--hashes")
        p.add_argument("--allow-unsandboxed", action="store_true",
                       help="run the engine even if the sandbox is incomplete (development only)")
        if name in ("scan", "serve"):
            p.add_argument("--receipts-store", metavar="PATH", default=None,
                           help="write optional redacted quarantine receipts to this absolute path (disabled by default)")
        if name == "scan":
            p.add_argument("paths", nargs="+")
            p.add_argument("--quarantine", action="store_true")
            p.add_argument("--json", action="store_true")
        if name == "serve":
            p.add_argument("--socket", required=True)
            p.add_argument("--allow-uid", type=int, action="append", default=[])
    os.umask(0o077)
    a = ap.parse_args(argv)
    try:
        _check_safe_path(a.store, "--store")
        if a.hashes is not None:
            _check_safe_path(a.hashes, "--hashes", check_final_symlink=True)
        for rp in (a.rules or ()):
            _check_safe_path(rp, "--rules", check_final_symlink=True)
        if a.cmd == "serve":
            _check_safe_path(a.socket, "--socket", check_final_symlink=True, allow_socket=True)
            if any(u < 0 for u in a.allow_uid):
                raise BrokerError("--allow-uid must be non-negative")
        receipts = getattr(a, "receipts_store", None)
        if receipts is not None:
            receipts = _check_cli_receipts_store(a)
    except (BrokerError, OSError, ValueError) as e:
        print(f"wcos-broker: {_scrub_user_path(e)}", file=sys.stderr)
        return 2
    eng = Engine(rules=a.rules, hashes=a.hashes, strict=not a.allow_unsandboxed)
    if receipts is None:
        broker = Broker(eng, a.store)
    else:
        broker = Broker(eng, a.store, receipts_store=receipts)
    try:
        if a.cmd in ("status", "serve"):
            log_startup_caps()
        if a.cmd == "status":
            eng.start()
            print(json.dumps(eng.status, indent=2, allow_nan=False))
            return 0
        if a.cmd == "serve":
            eng.start()
            serve(broker, a.socket, {os.geteuid(), *a.allow_uid})
            return 0
        eng.start()
        results = []
        try:
            for fp in iter_paths(a.paths):
                results.append(broker.scan_path(fp, a.quarantine))
        except KeyboardInterrupt:
            return 2
        det = sum(r["verdict"] == "malicious" for r in results)
        uns = sum(r["verdict"] == "unscannable" for r in results)
        if a.json:
            print(json.dumps({"schema_version": 1, "summary": {"files_scanned": len(results), "detected": det,
                                                              "unscannable": uns, "engine": eng.status},
                              "results": results}, indent=2, allow_nan=False))
        else:
            for r in results:
                if r["verdict"] == "malicious":
                    print("DETECTED ", r["path"] + ":", ", ".join(d["name"] for d in r["detections"]),
                          f"-> quarantined as {r['quarantined_as']}" if "quarantined_as" in r else "")
                elif r["verdict"] != "clean":
                    print(f"{r['verdict'].upper():9}", r["path"] + ":", r.get("reason_code", ""), r.get("reason", ""))
            print(f"scanned {len(results)} files, {det} detected, {uns} unscannable (sandboxed engine)")
        return exit_code(results)
    except (BrokerError, OSError, ValueError) as e:
        print(f"wcos-broker: {_scrub_user_path(e)}", file=sys.stderr)
        return 2
    finally:
        eng.close()


if __name__ == "__main__":
    sys.exit(main())
