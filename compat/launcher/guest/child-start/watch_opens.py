#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Watch files with fanotify while a command runs, and print which kinds of open each file got.

  watch_opens.py FILE... -- COMMAND [ARG...]      (needs root)

Uses the notify-only events FAN_OPEN and FAN_OPEN_EXEC, so it never blocks anything. They fire at the same
points as the permission events FAN_OPEN_PERM and FAN_OPEN_EXEC_PERM."""
import ctypes
import errno
import os
import pathlib
import re
import select
import stat
import struct
import subprocess
import sys

FAN_NONBLOCK, FAN_CLOEXEC = 0x2, 0x1
FAN_MARK_ADD = 0x1
FAN_OPEN, FAN_OPEN_EXEC = 0x20, 0x1000
AT_FDCWD = -100
META = struct.Struct("=IBBHQii")
_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")
_MAX_WATCH_FILES = 256
_MAX_DRAIN_READS = 4096
_USER_PATH_RE = re.compile(
    r"(?:/(?:home|Users|run/media|media|mnt)/[^/\s:\x27\x22\)\]]+|/root(?:[\\/][^\\/\s:\x27\x22\)\]]*)?(?![A-Za-z0-9_-])|[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s:\x27\x22\)\]]+)",
    re.IGNORECASE,
)



def _scrub_pct_tokens(text: str, scrub_fn) -> str:
    if "%" not in text and "\\" not in text and "&" not in text:
        return text

    def _dec(m):
        tok = m.group(0)
        if "%" not in tok and "\\" not in tok and "&" not in tok:
            return tok
        decoded = tok
        if "%" in tok or "&" in tok:
            for _ in range(3):
                next_dec = decoded
                if "%" in next_dec:
                    next_dec = re.sub(
                        r"%[uU]00([0-9A-Fa-f]{2})",
                        lambda h: chr(int(h.group(1), 16)) if 0x20 <= int(h.group(1), 16) <= 0x7E else h.group(0),
                        next_dec,
                    )
                    next_dec = re.sub(
                        r"%([0-9A-Fa-f]{2})",
                        lambda h: chr(int(h.group(1), 16)) if 0x20 <= int(h.group(1), 16) <= 0x7E else h.group(0),
                        next_dec,
                    )
                if "&" in next_dec:
                    next_dec = re.sub(
                        r"&#(?:(\d{1,7})|[xX]([0-9A-Fa-f]{1,6}));",
                        lambda h: (
                            chr(int(h.group(1), 10) if h.group(1) else int(h.group(2), 16))
                            if 0x20 <= (int(h.group(1), 10) if h.group(1) else int(h.group(2), 16)) <= 0x7E
                            else h.group(0)
                        ),
                        next_dec,
                    )
                    next_dec = re.sub(r"&bsol;", lambda _h: "\\", next_dec, flags=re.IGNORECASE)
                    next_dec = re.sub(r"&sol;", "/", next_dec, flags=re.IGNORECASE)
                if next_dec == decoded:
                    break
                decoded = next_dec
        if decoded != tok:
            scrubbed = scrub_fn(decoded)
            if scrubbed != decoded:
                return scrubbed
        if "\\" in decoded and not (len(decoded) >= 2 and decoded[0].isalpha() and decoded[1] == ":"):
            norm = decoded.replace("\\", "/")
            scrubbed_norm = scrub_fn(norm)
            if scrubbed_norm != norm:
                return scrubbed_norm
        return tok

    return re.sub(r"(?:&#?[A-Za-z0-9]+;|[^\s\"'()\[\]{}<>,;=])+", _dec, text)

def _scrub_user_paths_raw(text) -> str:
    return _USER_PATH_RE.sub("/<user-dir>", str(text))


def _scrub_user_paths(text) -> str:
    return _scrub_user_paths_raw(_scrub_pct_tokens(str(text), _scrub_user_paths_raw))

_scrub_user_path = _scrub_user_paths


def _assert_safe_watch_path(raw: str) -> str:
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError("watch path: empty, whitespace-only, or control-character path")
    p = pathlib.Path(raw)
    safe_raw = _scrub_user_paths(raw)
    if ".." in p.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"watch path: refusing parent traversal {safe_raw}")
    for cand in (raw, os.path.abspath(raw), str(p.resolve(strict=False))):
        cand_norm = re.sub(r"/+", "/", cand.replace("\\", "/"))
        for pref in _FORBIDDEN_SYS_PREFIXES:
            if cand_norm == pref or cand_norm.startswith(pref + "/"):
                raise ValueError(f"watch path: refusing system path {safe_raw}")
    cur = pathlib.Path(os.path.abspath(raw))
    for anc in cur.parents:
        if anc == pathlib.Path(anc.anchor):
            break
        safe_anc = _scrub_user_paths(anc)
        try:
            anc_st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ValueError(f"watch path: refusing inaccessible ancestor {safe_anc}") from exc
        if stat.S_ISLNK(anc_st.st_mode):
            raise ValueError(f"watch path: refusing symlinked ancestor {safe_anc}")
        if not stat.S_ISDIR(anc_st.st_mode):
            raise ValueError(f"watch path: refusing non-directory ancestor {safe_anc}")
    try:
        t_st = os.lstat(raw)
    except NotADirectoryError as exc:
        raise ValueError(f"watch path: refusing non-directory ancestor in {safe_raw}") from exc
    if stat.S_ISLNK(t_st.st_mode):
        raise ValueError(f"watch path: refusing symlink {safe_raw}")
    if stat.S_ISFIFO(t_st.st_mode) or stat.S_ISSOCK(t_st.st_mode) or stat.S_ISBLK(t_st.st_mode) or stat.S_ISCHR(t_st.st_mode):
        raise ValueError(f"watch path: refusing special file {safe_raw}")
    if not stat.S_ISREG(t_st.st_mode):
        raise ValueError(f"watch path: refusing non-regular file {safe_raw}")
    if (t_st.st_mode & 0o444) == 0:
        raise PermissionError(f"watch path: file is unreadable {safe_raw}")
    fd = os.open(
        raw,
        os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0),
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"watch path: refusing non-regular file {raw}")
        if st.st_dev != t_st.st_dev or st.st_ino != t_st.st_ino:
            raise ValueError(f"watch path: TOCTOU path swap detected for {raw}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(f"watch path: file is unreadable {raw}")
    finally:
        os.close(fd)
    return os.path.realpath(raw)


def main(argv=None):
    os.umask(0o077)
    args = sys.argv[1:] if argv is None else list(argv)
    if "--" not in args:
        sys.exit(__doc__)
    cut = args.index("--")
    raw_files, cmd = args[:cut], args[cut + 1:]
    if not raw_files or not cmd or any((not a or any(ord(c) < 0x20 or ord(c) == 0x7F for c in a)) for a in cmd):
        print("watch_opens: error: require safe FILE and COMMAND arguments", file=sys.stderr)
        return 2
    if len(raw_files) > _MAX_WATCH_FILES:
        print(f"watch_opens: error: too many watch files (max {_MAX_WATCH_FILES})", file=sys.stderr)
        return 2
    try:
        files = [_assert_safe_watch_path(f) for f in raw_files]
    except (OSError, ValueError) as exc:
        print(f"watch_opens: error: {_scrub_user_paths(exc)}", file=sys.stderr)
        return 2
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
    libc.fanotify_init.restype = ctypes.c_int
    libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
    libc.fanotify_mark.restype = ctypes.c_int
    fan = libc.fanotify_init(FAN_CLOEXEC | FAN_NONBLOCK, os.O_RDONLY | os.O_CLOEXEC)
    if fan < 0:
        print("fanotify_init: " + os.strerror(ctypes.get_errno()), file=sys.stderr)
        return 1
    try:
        for f in files:
            if libc.fanotify_mark(fan, FAN_MARK_ADD, FAN_OPEN | FAN_OPEN_EXEC, AT_FDCWD, os.fsencode(f)) < 0:
                print(
                    "fanotify_mark %s: %s" % (_scrub_user_paths(f), os.strerror(ctypes.get_errno())),
                    file=sys.stderr,
                )
                return 1
        seen = {f: [0, 0] for f in files}

        def drain(timeout):
            reads = 0
            while reads < _MAX_DRAIN_READS and select.select([fan], [], [], timeout)[0]:
                reads += 1
                try:
                    buf = os.read(fan, 65536)
                except OSError as exc:
                    if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                        break
                    raise
                if not buf:
                    break
                off = 0
                while off + META.size <= len(buf):
                    size, _, _, _, mask, fd, _ = META.unpack_from(buf, off)
                    if size < META.size or off + size > len(buf):
                        break
                    off += size
                    if fd < 0:
                        raise RuntimeError("fanotify: event queue overflow")
                    try:
                        path = os.readlink("/proc/self/fd/%d" % fd)
                    except OSError:
                        path = ""
                    finally:
                        os.close(fd)
                    if path in seen:
                        seen[path][0] += bool(mask & FAN_OPEN)
                        seen[path][1] += bool(mask & FAN_OPEN_EXEC)

        try:
            proc = subprocess.Popen(cmd)
        except OSError as exc:
            print(f"watch_opens: error: {_scrub_user_paths(exc)}", file=sys.stderr)
            return 127 if exc.errno == errno.ENOENT else 126
        try:
            while proc.poll() is None:
                drain(0.1)
            drain(0.2)
        except (OSError, RuntimeError) as exc:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=5)
            except Exception:
                pass
            print(f"watch_opens: error: {_scrub_user_paths(exc)}", file=sys.stderr)
            return 1
        for f in files:
            print("WATCH %s open=%d open_exec=%d" % (os.path.basename(f), *seen[f]))
        return proc.returncode if proc.returncode >= 0 else 128 - proc.returncode
    finally:
        os.close(fan)


if __name__ == "__main__":
    sys.exit(main())
