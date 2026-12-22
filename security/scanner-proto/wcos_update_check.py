#!/usr/bin/env python3
"""wcos-update-check: ask a server whether newer security definitions exist (PHASES.md Phase 4, D-0009).

  wcos_update_check.py run  [--status-file F]   the timer's check; asks only in "automatic" mode
  wcos_update_check.py now                      the user pressed "Check now"; asks unless the mode is "off"
  wcos_update_check.py settings                 print the current setting
  wcos_update_check.py automatic|manual|off     change it ("off": no request at all, not even with "now")
  wcos_update_check.py mirror URL|none          use another server, or go back to the official one

It reports; it never downloads definition files or installs anything. Two GETs, for manifest.json and
manifest.sig, each with exactly the bytes request_bytes() returns: no ID, version, cookie, query, body
or cached-copy header. Redirects are errors. The comparison with the installed set happens here, on
this computer. The server still sees the IP address, like any server.

Default: automatic. The default applies only when the setting's directory is there and holds no
setting; a setting that can't be read or understood means no request. OFFICIAL_SOURCE is empty until
the project owner chooses hosting, so as shipped nothing is contacted. Doc: docs/security/UPDATE_CHECK.md

Exit codes: 0 finished (including off / no server chosen), 2 failed. One JSON object on stdout.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import secrets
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
STORE = "/var/lib/wcos/security/definitions"
KEYS = "/usr/lib/wcos/security/keys"
IO_TIMEOUT = 10                     # seconds for one network step
TOTAL_TIMEOUT = 45                  # seconds for the whole check, however slowly a server answers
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


def read_setting(directory: str) -> dict:
    """{"mode", "mirror"}. Raises CheckError('setting_unreadable') on any doubt; callers then ask nobody."""
    path = os.path.join(directory, SETTING_NAME)
    try:
        dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            fd = os.open(SETTING_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
        except FileNotFoundError:
            return {"mode": "automatic", "mirror": None}
        finally:
            os.close(dfd)
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("not a regular file")
            raw = f.read(4097)
        if len(raw) > 4096:
            raise ValueError("too large")
        s = json.loads(raw.decode("utf-8"), object_pairs_hook=d._no_dups)
        if not isinstance(s, dict) or set(s) != {"mode", "mirror"} or s["mode"] not in MODES:
            raise ValueError("unexpected content")
        if s["mirror"] is not None:
            parse_source(s["mirror"])
        return s
    except (OSError, ValueError, TypeError, RecursionError, CheckError) as e:
        raise CheckError("setting_unreadable", f"{path}: {e}") from None


def _write_json(path: str, obj: dict) -> None:
    tmp = os.path.join(os.path.dirname(path), f".tmp-{secrets.token_hex(4)}")
    try:
        d._write_file(tmp, json.dumps(obj, sort_keys=True).encode() + b"\n", 0o640)
        os.replace(tmp, path)
        d._fsync_dir(os.path.dirname(path))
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

def check(setting_dir: str, store: str, keys_dir: str, pressed: bool = False, now=time.time, get=fetch) -> dict:
    """-> {"state": ...}. Everything that can fail locally is checked before the first connection."""
    def allowed():
        s = read_setting(setting_dir)
        return s, s["mode"] == "automatic" or (pressed and s["mode"] == "manual")

    setting, ok = allowed()
    if not ok:
        return {"state": setting["mode"]}
    url = setting["mirror"] or OFFICIAL_SOURCE
    if not url:
        return {"state": "no_server_chosen"}
    source = parse_source(url)
    try:
        keys = d.load_keys(keys_dir)        # without a key no answer could be trusted, so don't ask
        installed = d.DefinitionStore(store, keys).load_state()["highest_sequence"]
        got = {}
        for name, limit in FILES:
            again, ok = allowed()           # turned off a moment ago? then stop here
            if not ok or again != setting:
                return {"state": "setting_changed"}
            got[name] = get(source, name, limit)
        m = d.verify_and_parse(got["manifest.json"], got["manifest.sig"], keys)
    except d.DefinitionsError as e:
        raise CheckError(e.code, str(e)) from None
    if m["expires_ts"] <= now():
        raise CheckError("expired", "the server's list is out of date")
    if m["created_ts"] > now() + d.CLOCK_SKEW:
        raise CheckError("not_yet_valid", "the server's list is dated in the future; check this computer's clock")
    if m["sequence"] < installed:
        raise CheckError("rollback", "the server offers an older set than the one already installed")
    if m["sequence"] == installed:
        return {"state": "up_to_date"}
    return {"state": "update_available", "version": m["version"]}


def _too_slow(*_):
    raise CheckError("unreachable", "the server took too long")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="wcos-update-check", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=("run", "now", "settings", "mirror") + MODES)
    ap.add_argument("url", nargs="?")
    ap.add_argument("--setting-dir", default=SETTING_DIR)
    ap.add_argument("--store", default=STORE)
    ap.add_argument("--keys", default=KEYS)
    ap.add_argument("--status-file", help="also write the result here (run and now)")
    a = ap.parse_args(argv)
    if (a.command == "mirror") != (a.url is not None):
        ap.error("an address goes with 'mirror', and only with 'mirror'")
    checking = a.command in ("run", "now")
    try:
        if a.command == "settings":
            out = read_setting(a.setting_dir)
        elif not checking:
            out = change_setting(a.setting_dir, None if a.command == "mirror" else a.command, a.url)
        else:
            signal.signal(signal.SIGALRM, _too_slow)
            signal.alarm(TOTAL_TIMEOUT)
            try:
                out = check(a.setting_dir, a.store, a.keys, pressed=a.command == "now")
            finally:
                signal.alarm(0)
        rc = 0
    except (CheckError, OSError) as e:
        out, rc = {"state": "failed", "code": getattr(e, "code", "io"), "message": str(e)}, 2
    if checking:
        out["checked_at"] = d.fmt_ts(time.time())
        if a.status_file:
            try:
                _write_json(os.path.abspath(a.status_file), out)
            except OSError as e:
                print(f"wcos-update-check: cannot save the result: {e}", file=sys.stderr)
                rc = 2
    print(json.dumps(out, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
