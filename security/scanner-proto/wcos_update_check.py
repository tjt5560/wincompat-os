#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""wcos-update-check: ask a server whether newer security definitions exist (PHASES.md Phase 4, D-0009).

  wcos_update_check.py run  [--status-file F] [--download-dir D]
                                                the timer's check; asks only in "automatic" mode, or once after "install"
  wcos_update_check.py now                      the user pressed "Check now"; asks unless the mode is "off"
  wcos_update_check.py install                  the user pressed "Update now"; the service then checks and installs
  wcos_update_check.py settings                 print the current setting
  wcos_update_check.py automatic|manual|off     change it ("off": no request at all, not even with "now")
  wcos_update_check.py mirror URL|none          use another server, or go back to the official one

The check is two GETs, for manifest.sig and manifest.json. With --download-dir, a newer set's files are
then fetched, always all of them, so the server can't tell which set this computer had. This program has
no rights to install; wcos_update_install.py does that, as a separate service without network access.
Every request has exactly the bytes request_bytes() returns: no ID, version, cookie, query, body
or cached-copy header. Redirects are errors. The comparison with the installed set happens here, on
this computer. The server still sees the IP address, like any server.

Default: automatic. The default applies only when the setting's directory is there and holds no
setting; a setting that can't be read or understood means no request. OFFICIAL_SOURCE is empty until
the project owner chooses hosting, so as shipped nothing is contacted. Doc: docs/security/UPDATE_CHECK.md

Exit codes: 0 finished (including off / no server chosen), 2 failed. One JSON object on stdout.
"""
from __future__ import annotations

import argparse
import errno
import http.client
import json
import os
import hashlib
import re
import secrets
import shutil
import signal
import ssl
import stat
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import definitions as d  # noqa: E402

OFFICIAL_SOURCE = ""                # owner decision pending; "" = there is nothing to contact
USER_AGENT = "WCOS-Update-Check"    # fixed on purpose: no version, no architecture
FILES = (("manifest.sig", d.MAX_SIG), ("manifest.json", d.MAX_MANIFEST))
MODES = ("automatic", "manual", "off")
SETTING_DIR = "/var/lib/wcos-update-setting"
SETTING_NAME = "setting.json"
REQUEST_NAME = "requested"            # made by "install", removed by "run"
STORE = "/var/lib/wcos/security/definitions"
KEYS = "/usr/lib/wcos/security/keys"
IO_TIMEOUT = 10                     # seconds for one network step
TOTAL_TIMEOUT = 45                  # seconds for the whole check, however slowly a server answers
KEEP_FREE = 200 << 20               # bytes left on the disk after a download and its installed copy
DOWNLOAD_TIMEOUT = 600              # added when files may be downloaded too
URL_RE = re.compile(r"https://([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)(?::([0-9]{1,5}))?((?:/[A-Za-z0-9._-]+)*)/?")


class CheckError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


# ----------------------------------------------------------------------------- setting

def parse_source(url: str):
    """-> (host, port, path prefix). HTTPS only; no user name, query or fragment, which could carry an ID."""
    m = URL_RE.fullmatch(url) if isinstance(url, str) and len(url) <= 512 else None
    port = int(m[2] or 443) if m else 0
    if not m or not 1 <= port <= 65535 or any(p in (".", "..") for p in m[3].split("/")):
        raise CheckError("bad_source", "the server address must be a plain https:// address")
    return m[1].lower(), port, m[3]


def _reject_constant(token: str):
    raise ValueError(f"disallowed JSON constant: {token!r}")


_USER_PATH_RE = re.compile(
    r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s'\"`:;,)]+|/root(?:[/\\][^/\\\s'\"`:;,)]*)?(?![A-Za-z0-9_-])|[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"`:;,)]+)",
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


def _assert_writable_dir(path: str, label: str = "directory") -> None:
    cur = os.path.abspath(path)
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        if os.path.lexists(cur):
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                raise OSError(errno.ELOOP, f"refusing symlinked {label}: {_scrub_user_path(cur)}")
            if not stat.S_ISDIR(st.st_mode):
                raise OSError(errno.ENOTDIR, f"refusing non-directory {label}: {_scrub_user_path(cur)}")
            if (st.st_mode & 0o222) == 0:
                raise OSError(errno.EROFS, f"refusing read-only {label}: {_scrub_user_path(cur)}")
            is_ro = False
            try:
                sv = os.statvfs(cur)
                flag = getattr(sv, "f_flag", None)
                if isinstance(flag, int) and bool(flag & getattr(os, "ST_RDONLY", 1)):
                    is_ro = True
            except OSError:
                pass
            if is_ro:
                raise OSError(errno.EROFS, f"refusing read-only filesystem for {label}: {_scrub_user_path(cur)}")
            if not os.access(cur, os.W_OK | os.X_OK):
                raise OSError(errno.EACCES, f"refusing unwritable {label}: {_scrub_user_path(cur)}")
            return
        parent = os.path.dirname(cur)
        if parent == cur:
            return
        cur = parent


def _check_safe_path(path: str, label: str = "path") -> None:
    if not isinstance(path, str) or not path.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        raise OSError(f"invalid {label}")
    parts = [part for part in path.replace("\\", "/").split("/") if part]
    if ".." in parts:
        raise OSError(f"{label} must not contain '..': {_scrub_user_path(path)}")
    slash_norm = re.sub(r"^/+", "/", path) if path.startswith("/") else path
    for candidate in (path, slash_norm, os.path.normpath(os.path.abspath(path)), os.path.realpath(path)):
        for pref in _FORBIDDEN_SYS_PREFIXES:
            if candidate == pref or candidate.startswith(pref + "/"):
                raise OSError(f"refusing system {label}: {_scrub_user_path(path)}")
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        st = None
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise OSError(f"refusing symlink {label}: {_scrub_user_path(path)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise OSError(f"refusing special file {label}: {_scrub_user_path(path)}")
    cur = os.path.dirname(os.path.abspath(path))
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        try:
            ast = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            ast = None
        if ast is not None:
            if stat.S_ISLNK(ast.st_mode):
                raise OSError(f"refusing symlinked ancestor for {label}: {_scrub_user_path(cur)}")
            if not stat.S_ISDIR(ast.st_mode):
                raise OSError(f"refusing non-directory ancestor for {label}: {_scrub_user_path(cur)}")
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent


def read_setting(directory: str) -> dict:
    """{"mode", "mirror"}. Raises CheckError('setting_unreadable') on any doubt; callers then ask nobody."""
    path = os.path.join(directory, SETTING_NAME)
    try:
        _check_safe_path(directory, "setting directory")
        dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC)
        try:
            fd = os.open(SETTING_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0), dir_fd=dfd)
        except FileNotFoundError:
            return {"mode": "automatic", "mirror": None}
        finally:
            os.close(dfd)
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("not a regular file")
            if (st.st_mode & 0o444) == 0:
                raise ValueError("setting file is not readable")
            raw = f.read(4097)
        if len(raw) > 4096:
            raise ValueError("too large")
        s = json.loads(raw.decode("utf-8"), object_pairs_hook=d._no_dups, parse_constant=_reject_constant)
        if not isinstance(s, dict) or set(s) != {"mode", "mirror"} or s["mode"] not in MODES:
            raise ValueError("unexpected content")
        if s["mirror"] is not None:
            parse_source(s["mirror"])
        return s
    except (OSError, ValueError, TypeError, RecursionError, CheckError) as e:
        raise CheckError("setting_unreadable", f"{_scrub_user_path(path)}: {_scrub_user_path(e)}") from None


_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")


def _is_system_path(path: str) -> bool:
    for candidate in (os.path.normpath(path), os.path.realpath(path)):
        for pref in _FORBIDDEN_SYS_PREFIXES:
            if candidate == pref or candidate.startswith(pref + "/"):
                return True
    return False


def _write_json(path: str, obj: dict, mode: int = 0o640) -> None:
    _check_safe_path(path, "JSON output path")
    if os.path.isdir(path):
        raise OSError(f"refusing directory target: {_scrub_user_path(path)}")
    parent = os.path.dirname(os.path.abspath(path))
    _assert_writable_dir(parent, "JSON output directory")
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp = os.path.join(parent, f".tmp-{secrets.token_hex(4)}")
    try:
        d._write_file(tmp, json.dumps(obj, sort_keys=True, allow_nan=False).encode() + b"\n", mode)
        if os.path.islink(path):
            raise OSError(f"refusing symlink target: {_scrub_user_path(path)}")
        os.replace(tmp, path)
        d._fsync_dir(parent)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def change_setting(directory: str, mode: str | None = None, mirror: str | None = None) -> dict:
    """Set the mode, or the mirror ("none" clears it). Choosing a mode also repairs a damaged setting."""
    try:
        s = read_setting(directory)
    except CheckError:
        if mode is None:
            raise
        s = {"mirror": None}
    if mode is not None:
        if mode not in MODES:
            raise CheckError("bad_setting", f"invalid mode: {mode!r}")
        s["mode"] = mode
    if mirror is not None:
        if mirror != "none":
            parse_source(mirror)
        s["mirror"] = None if mirror == "none" else mirror
    _write_json(os.path.join(directory, SETTING_NAME), s)
    return s


# ----------------------------------------------------------------------------- request

def request_bytes(host: str, port: int, prefix: str, name: str) -> bytes:
    """Everything this program ever says to a server, before encryption."""
    where = host if port == 443 else f"{host}:{port}"
    return (f"GET {prefix}/{name} HTTP/1.1\r\nHost: {where}\r\nUser-Agent: {USER_AGENT}\r\n"
            "Connection: close\r\n\r\n").encode("ascii")


def fetch(source: tuple, name: str, limit: int) -> bytes:
    """One GET on its own connection. No proxy settings, redirects, cookies or authentication."""
    conn = http.client.HTTPSConnection(source[0], source[1], timeout=IO_TIMEOUT, context=ssl.create_default_context())
    try:
        conn.connect()
        conn.sock.sendall(request_bytes(*source, name))
        with http.client.HTTPResponse(conn.sock, method="GET") as r:
            r.begin()
            if r.status != 200:
                raise CheckError("server_answer", f"the server answered {r.status} for {name}")
            data = r.read(limit + 1)
            if len(data) > limit:
                raise CheckError("server_answer", f"{name} is too large")
            if r.length:
                raise CheckError("server_answer", f"{name} is incomplete")
            return data
    except ssl.SSLError as e:
        raise CheckError("not_secure", f"no trusted secure connection: {e.reason or e}") from None
    except (OSError, http.client.HTTPException, ValueError) as e:
        raise CheckError("unreachable", f"{type(e).__name__} while reading {name}") from None
    finally:
        conn.close()


# ----------------------------------------------------------------------------- check

def request_install(setting_dir: str) -> dict:
    """Ask the service to check and install now. In "off" mode nothing is asked for."""
    if read_setting(setting_dir)["mode"] == "off":
        return {"state": "off"}
    try:
        _assert_writable_dir(setting_dir, "setting directory")
    except OSError as e:
        raise CheckError("io", f"cannot write install request marker: {_scrub_user_path(e.strerror or e)}") from None
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_NOFOLLOW
        | os.O_NONBLOCK
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        os.close(os.open(os.path.join(setting_dir, REQUEST_NAME), flags, 0o660))
    except OSError as e:
        raise CheckError("io", f"cannot write install request marker: {_scrub_user_path(e.strerror or e)}") from None
    return {"state": "requested"}


def take_request(setting_dir: str) -> bool:
    try:
        _check_safe_path(setting_dir, "setting directory")
    except OSError as e:
        raise CheckError("setting_unreadable", f"{_scrub_user_path(setting_dir)}: {_scrub_user_path(e)}") from None
    req = os.path.join(setting_dir, REQUEST_NAME)
    if os.path.islink(req):
        raise CheckError("setting_unreadable", f"{_scrub_user_path(req)}: request marker is a symlink")
    try:
        os.remove(req)
        return True
    except FileNotFoundError:
        return False


def clear_download(download_dir: str) -> None:
    """The marker goes first, so the installer never sees it beside a half-written set."""
    if os.path.islink(download_dir):
        return
    try:
        os.remove(os.path.join(download_dir, "ready"))
    except OSError:
        pass
    set_dir = os.path.join(download_dir, "set")
    if os.path.islink(set_dir):
        try:
            os.unlink(set_dir)
        except OSError:
            pass
    else:
        shutil.rmtree(set_dir, ignore_errors=True)


def download(source: tuple, m: dict, got: dict, download_dir: str, may_ask, get=fetch) -> bool:
    """Fetch every file of a verified manifest into DIR/set, then create DIR/ready. False: the setting changed."""
    try:
        _check_safe_path(download_dir, "download directory")
        _assert_writable_dir(download_dir, "download directory")
    except OSError as e:
        raise CheckError("bad_source", _scrub_user_path(e)) from None
    clear_download(download_dir)
    top = os.path.join(download_dir, "set")
    disk = os.statvfs(download_dir)
    if disk.f_bavail * disk.f_frsize < 2 * sum(f["size"] for f in m["files"]) + KEEP_FREE:
        raise CheckError("no_space", "there isn't enough free disk space for the update")
    try:
        os.makedirs(os.path.join(top, "rules"))
        for name, data in got.items():
            d._write_file(os.path.join(top, name), data, 0o640)
        for f in m["files"]:
            if not may_ask():
                clear_download(download_dir)
                return False
            data = get(source, f["path"], f["size"])
            if len(data) != f["size"] or hashlib.sha256(data).hexdigest() != f["sha256"]:
                raise CheckError("file_mismatch", f"{f['path']} is not the file that was signed")
            d._write_file(os.path.join(top, f["path"]), data, 0o640)
        d._write_file(os.path.join(download_dir, "ready"), b"", 0o640)
        return True
    except BaseException:
        clear_download(download_dir)
        raise


def check(setting_dir: str, store: str, keys_dir: str, pressed: bool = False, now=time.time, get=fetch,
          download_dir: str | None = None) -> dict:
    """-> {"state": ...}. Everything that can fail locally is checked before the first connection."""
    def allowed():
        s = read_setting(setting_dir)
        return s, s["mode"] == "automatic" or (pressed and s["mode"] == "manual")

    def unchanged():
        again, ok = allowed()
        return ok and again == setting

    setting, ok = allowed()
    if not ok:
        return {"state": setting["mode"]}
    url = setting["mirror"] or OFFICIAL_SOURCE
    if not url:
        return {"state": "no_server_chosen"}
    source = parse_source(url)
    try:
        _check_safe_path(store, "store directory")
        _check_safe_path(keys_dir, "keys directory")
    except OSError as e:
        raise CheckError("bad_source", _scrub_user_path(e)) from None
    try:
        keys = d.load_keys(keys_dir)        # without a key no answer could be trusted, so don't ask
        state = d.DefinitionStore(store, keys).load_state()
        installed = state["highest_sequence"]
        got = {}
        for name, limit in FILES:
            if not unchanged():             # turned off a moment ago? then stop here
                return {"state": "setting_changed"}
            got[name] = get(source, name, limit)
        m = d.verify_and_parse(got["manifest.json"], got["manifest.sig"], keys)
    except d.DefinitionsError as e:
        raise CheckError(e.code, _scrub_user_path(e)) from None
    if m["expires_ts"] <= now():
        raise CheckError("expired", "the server's list is out of date")
    if m["created_ts"] > now() + d.CLOCK_SKEW:
        raise CheckError("not_yet_valid", "the server's list is dated in the future; check this computer's clock")
    if m["sequence"] < installed:
        raise CheckError("rollback", "the server offers an older set than the one already installed")
    if m["sequence"] == installed:
        in_use = state["slots"].get(state["active"], {}).get("sequence")
        if in_use != installed:             # it was installed, failed, and was undone; a newer one is needed
            return {"state": "waiting_for_fixed_update", "version": m["version"]}
        return {"state": "up_to_date"}
    if download_dir:
        if not download(source, m, got, download_dir, unchanged, get):
            return {"state": "setting_changed"}
        return {"state": "downloaded", "version": m["version"]}
    return {"state": "update_available", "version": m["version"]}


def _too_slow(*_):
    raise CheckError("unreachable", "the server took too long")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="wcos-update-check", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=("run", "now", "install", "settings", "mirror") + MODES)
    ap.add_argument("url", nargs="?")
    ap.add_argument("--setting-dir", default=SETTING_DIR)
    ap.add_argument("--store", default=STORE)
    ap.add_argument("--keys", default=KEYS)
    ap.add_argument("--download-dir", help="run only: fetch a newer set into this folder for the installer")
    ap.add_argument("--status-file", help="also write the result here (run and now)")
    os.umask(0o077)
    a = ap.parse_args(argv)
    if (a.command == "mirror") != (a.url is not None):
        ap.error("an address goes with 'mirror', and only with 'mirror'")
    checking = a.command in ("run", "now")
    try:
        _check_safe_path(a.setting_dir, "--setting-dir")
        if checking:
            _check_safe_path(a.store, "--store")
            _check_safe_path(a.keys, "--keys")
        if a.download_dir is not None:
            _check_safe_path(a.download_dir, "--download-dir")
        if a.status_file is not None:
            _check_safe_path(a.status_file, "--status-file")
        if a.command == "settings":
            out = read_setting(a.setting_dir)
        elif a.command == "install":
            out = request_install(a.setting_dir)
        elif not checking:
            out = change_setting(a.setting_dir, None if a.command == "mirror" else a.command, a.url)
        else:
            signal.signal(signal.SIGALRM, _too_slow)
            signal.alarm(TOTAL_TIMEOUT + (DOWNLOAD_TIMEOUT if a.download_dir else 0))
            try:
                pressed = take_request(a.setting_dir) if a.command == "run" else True
                out = check(a.setting_dir, a.store, a.keys, pressed=pressed,
                            download_dir=a.download_dir if a.command == "run" else None)
            finally:
                signal.alarm(0)
        rc = 0
    except (CheckError, OSError) as e:
        out, rc = {"state": "failed", "code": getattr(e, "code", "io"), "message": _scrub_user_path(e)}, 2
    if checking:
        out["checked_at"] = d.fmt_ts(time.time())
        if a.status_file is not None:
            try:
                _write_json(os.path.abspath(a.status_file), out)
            except OSError as e:
                print(f"wcos-update-check: cannot save the result: {_scrub_user_path(e)}", file=sys.stderr)
                rc = 2
    print(json.dumps(out, sort_keys=True, allow_nan=False))
    return rc


if __name__ == "__main__":
    sys.exit(main())
