#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Unprivileged scan-engine worker. Started only by wcos_broker.py, never by users.

Receives requests on an inherited socket (--fd), one file descriptor per scan request, and replies
with a verdict. It loads rules and hashes, warms up every code path that would otherwise import or
open something lazily, applies the sandbox (sandbox.py), and only then touches untrusted data.
After that point it cannot open any path, create sockets, exec, fork or write to the file system.

It has no ability to quarantine, delete or restore: those are broker actions. Its output is
treated as untrusted by the broker and validated against a strict schema.
"""
import argparse
import ctypes
import fcntl
import hashlib
import io
import json
import os
import re
import socket
import stat
import sys
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ipc  # noqa: E402
import sandbox  # noqa: E402
import wcos_scan as ws  # noqa: E402


_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")
_USER_PATH_RE = re.compile(
    r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s'\"`:;,\)\]]+|/root(?:[/\\][^/\\\s'\"`:;,\)\]]+)?(?![A-Za-z0-9_-])|[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"`:;,\)\]]+)",
    re.IGNORECASE,
)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        return _USER_PATH_RE.sub("/<user-dir>", str(text))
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


def _validate_worker_path(path: str, label: str = "path") -> str:
    if not isinstance(path, str) or not path.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise ValueError(f"invalid {label}: empty, whitespace-only, or control character")
    sp = _scrub_user_path(path)
    norm_raw = path.replace("\\", "/")
    if ".." in norm_raw.split("/"):
        raise ValueError(f"refusing '..' traversal in {label}: {sp}")
    lead_norm = "/" + norm_raw.lstrip("/") if norm_raw.startswith("/") else norm_raw
    for cand in (lead_norm, os.path.normpath(os.path.abspath(path)), os.path.realpath(path)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise ValueError(f"refusing system path in {label}: {sp}")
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


def read_fd(fd: int, max_bytes: int):
    """-> (data, None) or (None, reason). Never trusts st_size alone."""
    if isinstance(fd, bool) or not isinstance(fd, int) or fd < 0:
        return None, "invalid file descriptor"
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        return None, "invalid size limit"
    try:
        st = os.fstat(fd)
    except OSError as e:
        return None, f"cannot stat file descriptor: {e.strerror or type(e).__name__}"
    if not stat.S_ISREG(st.st_mode):
        return None, "not a regular file"
    if (st.st_mode & 0o444) == 0:
        return None, "file is not readable"
    if st.st_size > max_bytes:
        return None, "larger than size limit"
    chunks, total = [], 0
    while True:
        try:
            b = os.read(fd, 1 << 20)
        except OSError as e:
            return None, f"read error: {e.strerror or type(e).__name__}"
        if not b:
            break
        total += len(b)
        if total > max_bytes:
            return None, "larger than size limit"
        chunks.append(b)
    return b"".join(chunks), None


def warm_up(rules, hashes, limits):
    """Exercise the scan path so no lazy import or file open happens after the sandbox is applied."""
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as z:
        for i, m in enumerate((zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA)):
            z.writestr(zipfile.ZipInfo(f"w{i}"), b"warm-up " * 50, m)
    for blob in (bio.getvalue(), b"MZ" + bytes(100), b"plain text"):
        ws.scan_data({"path": "warmup", "verdict": "clean", "detections": [], "sha256": None}, blob,
                     time.monotonic(), rules, hashes, limits)
    (b"A\x00").decode("utf-16-le", "replace")
    "n\u00e4me\x07".encode("utf-8", "replace").decode("utf-8", "replace").isprintable()
    json.dumps({"warm": 1})
    hashlib.sha256(b"x").hexdigest()


def probe(name: str) -> dict:
    """Sandbox self-tests, reachable only when the broker started this worker with --test-probes."""
    def attempt(fn):
        try:
            fn()
            return "allowed"
        except OSError as e:
            return os.strerror(e.errno).replace(" ", "_") if e.errno else "oserror"
        except MemoryError:
            return "MemoryError"
    if name == "open_read":
        return {"r": attempt(lambda: os.close(os.open("/etc/passwd", os.O_RDONLY)))}
    if name == "open_write":
        return {"r": attempt(lambda: os.open("/tmp/wcos-engine-probe", os.O_WRONLY | os.O_CREAT))}
    if name == "socket":
        return {"r": attempt(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM))}
    if name == "exec":
        return {"r": attempt(lambda: os.execv("/bin/true", ["true"]))}
    if name == "fork":
        return {"r": attempt(lambda: os.fork())}
    if name == "unlink":
        return {"r": attempt(lambda: os.unlink("/tmp/wcos-engine-probe-none"))}
    if name == "mkdir":
        return {"r": attempt(lambda: os.mkdir("/tmp/wcos-engine-probe-dir"))}
    if name == "tiocsti":                     # on a pipe: EPERM if the filter denies it, ENOTTY if it reached the kernel
        def inject():
            r, w = os.pipe()
            try:
                fcntl.ioctl(r, sandbox.TIOCSTI, b"x")
            finally:
                os.close(r)
                os.close(w)
        return {"r": attempt(inject)}
    if name in ("io_uring_setup", "io_uring_enter", "io_uring_register"):
        nr = {"io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427}[name]

        def uring():                          # invalid arguments: EPERM can only come from the filter
            libc = sandbox._libc()
            if libc.syscall(nr, -1, 0, 0, 0, 0, 0) < 0:
                e = ctypes.get_errno()
                raise OSError(e, os.strerror(e))
        return {"r": attempt(uring)}
    if name == "kill_parent":                 # signal 0: a harmless existence check, still refused
        return {"r": attempt(lambda: os.kill(os.getppid(), 0))}
    if name == "kill_self":
        return {"r": attempt(lambda: os.kill(os.getpid(), 0))}
    if name == "pidfd_open":
        return {"r": attempt(lambda: os.close(os.pidfd_open(os.getppid())))}
    if name == "stat":
        return {"r": attempt(lambda: os.stat("/etc/passwd"))}
    if name == "readlink":
        return {"r": attempt(lambda: os.readlink("/proc/self/exe"))}
    if name == "access":
        return {"r": attempt(lambda: os.access("/etc/passwd", os.R_OK))}
    if name == "tcsets":                      # unlisted ioctl: EPERM from allow-list, not ENOTTY from the kernel
        def set_tty():
            r, w = os.pipe()
            try:
                fcntl.ioctl(r, 0x5402, b"\x00" * 64)
            finally:
                os.close(r)
                os.close(w)
        return {"r": attempt(set_tty)}
    if name == "env":
        return {"env": sorted(os.environ)}
    if name == "memory":
        return {"r": attempt(lambda: bytearray(8 << 30))}
    if name == "crash":
        os.abort()
    if name == "hang":
        time.sleep(3600)
    return {"r": "unknown probe"}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fd", type=int, required=True)
    ap.add_argument("--rules", action="append")
    ap.add_argument("--hashes")
    ap.add_argument("--compiled-fd", type=int, default=None,
                    help="inherited sealed memfd with verified precompiled YARA rules (loaded after sandbox)")
    ap.add_argument("--expected-rule-count", type=int, default=None,
                    help="exact rule count expected when loading --compiled-fd")
    ap.add_argument("--max-file-mb", type=int, default=256)
    ap.add_argument("--as-mb", type=int, default=4096)
    ap.add_argument("--test-probes", action="store_true")
    ap.add_argument("--require-uid-drop", action="store_true",
                    help="fail (exit 4) unless the worker can drop to an unprivileged uid; set by the broker when it runs as the system service")
    ap.add_argument("--no-sandbox", action="store_true", help="tests only; the broker never passes this by default")
    os.umask(0o077)
    a = ap.parse_args(argv)
    if a.fd < 0 or a.max_file_mb < 1 or a.max_file_mb > 4096 or a.as_mb < 64 or a.as_mb > 65536:
        raise SystemExit(2)
    if a.compiled_fd is not None and (a.compiled_fd < 0 or a.compiled_fd == a.fd):
        raise SystemExit(2)
    if a.expected_rule_count is not None and (a.expected_rule_count < 0 or a.expected_rule_count > 1_000_000):
        raise SystemExit(2)
    try:
        if a.hashes is not None:
            _validate_worker_path(a.hashes, "hashes")
        for rp in (a.rules or ()):
            _validate_worker_path(rp, "rules")
    except ValueError as exc:
        print(f"engine-worker: {_scrub_user_path(exc)}", file=sys.stderr)
        raise SystemExit(2) from None
    try:
        sock = socket.socket(fileno=a.fd)
    except OSError as exc:
        print(f"engine-worker: invalid socket fd: {_scrub_user_path(exc)}", file=sys.stderr)
        raise SystemExit(2) from None
    try:
        return _run_worker(a, sock)
    finally:
        sock.close()


def _close_quiet(fd: int | None) -> None:
    if fd is not None and fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass


def _run_worker(a, sock: socket.socket) -> int:
    compiled_fd = getattr(a, "compiled_fd", None)
    expected_rule_count = getattr(a, "expected_rule_count", None)
    limits = ws.ascan.Limits(max_seconds=12.0)     # answer before the broker gives up (20 s) and kills us
    try:
        hashes = ws.load_hashes(a.hashes or ws.DEFAULT_HASHES, required=True)
        if compiled_fd is None:
            rules = ws.compile_rules(a.rules or [ws.DEFAULT_RULES], explicit=bool(a.rules))
            if rules is None and not hashes:
                raise ws.RuleError("no detection engine available")
            rules_source = "source" if rules is not None else "none"
        else:
            rules = None
            rules_source = "compiled"
    except ws.RuleError as e:
        _close_quiet(compiled_fd)
        ipc.send_msg(sock, {"v": ipc.PROTO, "op": "hello", "ok": False, "error": _scrub_user_path(e)})
        return 2
    try:
        warm_up(rules, hashes, limits)
        status = {} if a.no_sandbox else sandbox.apply(address_space_mb=a.as_mb, require_uid_drop=a.require_uid_drop)
    except Exception as e:
        _close_quiet(compiled_fd)
        # Tell the broker why (hello ok=false) and leave the traceback on stderr, which the broker logs.
        # Without this a failure here is only a dead socket, with no reason in the journal.
        import traceback
        traceback.print_exc()
        try:
            ipc.send_msg(sock, {"v": ipc.PROTO, "op": "hello", "ok": False,
                                "error": _scrub_user_path(f"worker setup failed: {type(e).__name__}: {e}")[:200]})
        except (ipc.IpcError, OSError):
            pass
        return 4
    if compiled_fd is not None:
        try:
            # PRECOMPILED_RULES_DESIGN.md: sandbox first, parse compiled bytecode second.
            rules = ws.load_compiled_rules_fd(compiled_fd, expected_rule_count=expected_rule_count)
            if rules is None and not hashes:
                raise ws.RuleError("no detection engine available")
            rules.match(data=b"plain text", timeout=10)
        except Exception as e:
            ipc.send_msg(sock, {"v": ipc.PROTO, "op": "hello", "ok": False,
                                "error": _scrub_user_path(f"compiled pack load failed: {e}")[:200],
                                "compiled_pack_failed": True})
            return 2
        finally:
            _close_quiet(compiled_fd)
    ipc.send_msg(sock, {"v": ipc.PROTO, "op": "hello", "ok": True, "pid": os.getpid(), "sandbox": status,
                        "engines": (["yara"] if rules is not None else []) + (["sha256"] if hashes else []),
                        "rules_source": rules_source})
    max_bytes = a.max_file_mb << 20
    while True:
        try:
            req, fds = ipc.recv_msg(sock, expect_fds=(0, 1))
        except ipc.IpcClosed:
            return 0
        except ipc.IpcError:
            return 3                      # protocol violation: exit, the broker restarts a fresh worker
        rid, op = req.get("id"), req.get("op")
        reply = {"v": ipc.PROTO, "id": rid, "ok": True}
        try:
            if type(req.get("v")) is not int or req.get("v") != ipc.PROTO or type(rid) is not int:
                raise ValueError("bad request header")
            if op == "scan" and len(fds) == 1:
                name = str(req.get("name", "?"))[:1024]
                t0 = time.monotonic()
                res = {"path": name, "verdict": "clean", "detections": [], "sha256": None}
                data, why = read_fd(fds[0], max_bytes)
                if data is None:
                    res.update(verdict="skipped", reason=why)
                else:
                    res = ws.scan_data(res, data, t0, rules, hashes, limits)
                reply["result"] = res
            elif op == "probe" and a.test_probes and not fds:
                reply["result"] = probe(str(req.get("name")))
            elif op == "quit" and not fds:
                ipc.send_msg(sock, reply)
                return 0
            else:
                raise ValueError(f"unsupported op or fd count: {op!r}/{len(fds)}")
        except Exception as e:  # report, stay alive: the broker decides what a failure means
            reply = {"v": ipc.PROTO, "id": rid if type(rid) is int else 0, "ok": False,
                     "error": {"code": "engine_error", "message": _scrub_user_path(f"{type(e).__name__}: {e}")[:300]}}
        finally:
            for fd in fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
        ipc.send_msg(sock, reply)


if __name__ == "__main__":
    sys.exit(main())
