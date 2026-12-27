# SPDX-License-Identifier: MPL-2.0
"""wcos_scan: the launcher's client for the Wine pre-exec scan hook.

Contract: docs/compat/SCAN_HOOK.md (sections 2, 5, 6, 10.2, 10.6.1), agreed with Security.
Used by wcos-run-helper (new-scope and join-scope paths) and by wcos-run (child-exec path).

  hook = ScanHook(exe, {"exe_path": exe, "purpose": PURPOSE})   # no app_id: the broker derives it
  hook.prescan()   # BEFORE the launch lock: open+fstat, State, Scan (+1 retry on Busy), verdict
  hook.confirm()   # UNDER the lock: State re-read, re-stat of the path and the kept fd
  hook.recheck()   # re-stat only (again right before "go")
  hook.close()     # always

Every step raises Blocked(reason) on any problem; only a well-formed "clean" verdict with
State "ok" gets through. Fail closed: there is no flag, config key or variable that skips it.

Bus: always the system bus at SYSTEM_BUS, passed explicitly so DBUS_SYSTEM_BUS_ADDRESS is never
consulted. WCOS_SECURITY_BUS_ADDRESS and WCOS_SCAN_TEST_TIMEOUT are honoured only under the
launcher's explicit test switch (see bus_settings); anywhere else their presence is refused.

D-Bus client: dbus-next (the library Security's broker and reference client use), imported lazily.
If it is missing the launch is blocked ("scan failed"); there is no other fallback.
"""
import re
import asyncio, math, os, pathlib, stat, time

NAME = IFACE = "org.wcos.Security1"
OBJ_PATH = "/org/wcos/Security1"
ERR = IFACE + ".Error."
SYSTEM_BUS = "unix:path=/run/dbus/system_bus_socket"
PURPOSE = "wine-preexec"
SCAN_TIMEOUT = 30.0          # SCAN_HOOK section 5
BUSY_DELAY = 0.5             # one retry after 500 ms on Busy
# NotReady (org.wcos.Security1.Error.NotReady, Security's startup-not-ready error): the engine is still loading. Wait and retry,
# at most NOTREADY_BUDGET seconds in total, then block with "scan engine starting". Never a verdict, never allow.
NOTREADY_BUDGET = 5.0
NOTREADY_DELAY = 0.25
# The client never sends an app_id: the broker derives it from the caller's pid and cgroup
# (peer pid -> /proc/<pid>/cgroup -> app-<id>.scope), so the caller has to be inside the scope.
CONTEXT_KEYS = ("exe_path", "purpose")
REQUIRED = {"verdict": "s", "sha256": "s", "detections": "as", "defs_version": "s", "reason_code": "s"}
VERDICTS = ("clean", "malicious", "unscannable", "skipped", "error")
ADDRESS_VAR = "WCOS_SECURITY_BUS_ADDRESS"
TIMEOUT_VAR = "WCOS_SCAN_TEST_TIMEOUT"
TEST_VARS = (ADDRESS_VAR, TIMEOUT_VAR)
ERROR_REASONS = {ERR + "NotReady": "scan engine starting", ERR + "Busy": "scanner busy", ERR + "EngineUnavailable": "scan engine unavailable",
                 ERR + "Timeout": "scan timed out"}


class Blocked(Exception):
    """The launch must not happen. reason is one of the SCAN_HOOK section 6 texts."""
    def __init__(self, reason, detail="", verdict="", defs_version=""):
        super().__init__(reason)
        self.reason, self.detail, self.verdict, self.defs_version = reason, detail, verdict, defs_version


class NotAllowed(Exception):
    """A test-only variable is set outside the test switch."""
    def __init__(self, var):
        super().__init__(var)
        self.var = var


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

def _scrub_user_path_raw(text: object) -> str:
    return _USER_PATH_RE.sub("/<user-dir>", str(text))


def _scrub_user_path(text: object) -> str:
    return _scrub_user_path_raw(_scrub_pct_tokens(str(text), _scrub_user_path_raw))

def printable(s, limit=512):
    """Escape control characters so a file or detection name cannot forge output lines."""
    out = []
    for ch in str(s)[:limit]:
        o = ord(ch)
        out.append("\\x%02x" % o if o < 0x20 or o == 0x7f else ch)
    return "".join(out)


def blocked_line(path, reason):
    return "wcos-run: blocked: %s: %s\n" % (printable(path, 4096), reason)


def not_allowed_line(var):
    return "wcos-run: blocked: %s not allowed\n" % var


def bus_settings(test_switch, env=None):
    """-> (address, timeout). Outside the test switch any TEST_VARS entry (even empty) raises
    NotAllowed; the system bus and the agreed 30 s are used. Under the switch the address may be
    redirected to a private bus and the client timeout lowered to (0, 30] seconds."""
    env = os.environ if env is None else env
    if not test_switch:
        for v in TEST_VARS:
            if v in env:
                raise NotAllowed(v)
        return SYSTEM_BUS, SCAN_TIMEOUT
    address = env.get(ADDRESS_VAR) or SYSTEM_BUS
    if "\x00" in address or any(ord(c) < 0x20 or ord(c) == 0x7F for c in address):
        raise NotAllowed(ADDRESS_VAR)
    timeout = SCAN_TIMEOUT
    if TIMEOUT_VAR in env:
        try:
            timeout = float(env[TIMEOUT_VAR])
        except ValueError:
            raise NotAllowed(TIMEOUT_VAR)
        if not math.isfinite(timeout) or not 0 < timeout <= SCAN_TIMEOUT:
            raise NotAllowed(TIMEOUT_VAR)
    return address, timeout


def identity(st):
    """What must not change between the scan and the exec: dev, ino, size, mtime_ns and ctime_ns
    (ctime moves on any inode change, including a chmod or a rename of the inode's data)."""
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _check_safe_exe_path(path):
    raw = os.fspath(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise Blocked("scan failed", "refusing empty, whitespace-only, or control-character path")
    p_obj = pathlib.Path(raw)
    if ".." in p_obj.parts or ".." in raw.replace("\\", "/").split("/"):
        raise Blocked("scan failed", "refusing parent traversal path: %s" % _scrub_user_path(printable(raw)))
    norm = os.path.normpath(os.path.abspath(raw))
    resolved = str(p_obj.resolve(strict=False))
    for candidate in (raw, norm, resolved):
        cand_norm = re.sub(r"/+", "/", candidate.replace("\\", "/"))
        for pref in ("/dev", "/proc", "/sys"):
            if cand_norm == pref or cand_norm.startswith(pref + "/"):
                raise Blocked("scan failed", "refusing system path: %s" % _scrub_user_path(printable(raw)))
    cur = pathlib.Path(norm)
    for anc in cur.parents:
        if anc == pathlib.Path(anc.anchor):
            break
        try:
            ast_st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except OSError as e:
            raise Blocked("scan failed", "cannot inspect ancestor path: %s" % _scrub_user_path(e.strerror or e))
        if stat.S_ISLNK(ast_st.st_mode):
            raise Blocked("scan failed", "refusing symlinked ancestor path: %s" % _scrub_user_path(printable(str(anc))))
        if not stat.S_ISDIR(ast_st.st_mode):
            raise Blocked("scan failed", "refusing non-directory ancestor path: %s" % _scrub_user_path(printable(str(anc))))
    try:
        st = os.lstat(raw)
    except FileNotFoundError:
        return
    except OSError as e:
        raise Blocked("scan failed", "cannot inspect target path: %s" % _scrub_user_path(e.strerror or e))
    if stat.S_ISLNK(st.st_mode):
        raise Blocked("scan failed", "refusing symlink path: %s" % _scrub_user_path(printable(raw)))
    if not stat.S_ISREG(st.st_mode):
        raise Blocked("scan failed", "not a regular file: %s" % _scrub_user_path(printable(raw)))
    if (st.st_mode & 0o444) == 0:
        raise Blocked("scan failed", "unreadable file (mode 0000): %s" % _scrub_user_path(printable(raw)))


def open_exe(path):
    """O_RDONLY|O_NOFOLLOW (+O_NONBLOCK so a swapped-in FIFO cannot hang us, +O_CLOEXEC), then fstat.
    -> (fd, identity). A symlink at the last component fails with ELOOP and blocks."""
    _check_safe_exe_path(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
    except OSError as e:
        raise Blocked("scan failed", "cannot open %s: %s" % (_scrub_user_path(printable(path)), e.strerror))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Blocked("scan failed", "not a regular file")
        if (st.st_mode & 0o444) == 0:
            raise Blocked("scan failed", "unreadable file (mode 0000)")
    except BaseException:
        os.close(fd)
        raise
    return fd, identity(st)


def recheck(path, fd, ident):
    """Re-stat the path (lstat, no symlink follow) and the kept fd; dev, ino, size, mtime_ns and
    ctime_ns must all equal the values from open_exe. Any difference blocks; there is no retry."""
    _check_safe_exe_path(path)
    try:
        lst = os.lstat(path)
        fst = os.fstat(fd)
    except OSError as e:
        raise Blocked("file changed before start", "re-stat: %s" % e.strerror)
    if not stat.S_ISREG(lst.st_mode) or identity(lst) != ident or identity(fst) != ident:
        raise Blocked("file changed before start", "path %s / fd %s / scanned %s" % (identity(lst), identity(fst), ident))


def validate(rep, Variant):
    """-> plain dict, or None when malformed (missing key, wrong type, unknown verdict)."""
    if rep.signature != "a{sv}" or len(rep.body) != 1 or not isinstance(rep.body[0], dict):
        return None
    d, out = rep.body[0], {}
    for k, sig in REQUIRED.items():
        v = d.get(k)
        if not isinstance(v, Variant) or v.signature != sig:
            return None
        out[k] = v.value
    if out["verdict"] not in VERDICTS or not all(isinstance(x, str) for x in out["detections"]):
        return None
    if out["verdict"] == "clean" and out["detections"]:
        return None
    return out


class ScanHook:
    def __init__(self, path, context, address=SYSTEM_BUS, timeout=SCAN_TIMEOUT, busy_delay=BUSY_DELAY):
        if not isinstance(context, dict):
            raise Blocked("scan failed", "malformed scan context")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(float(timeout)) or float(timeout) <= 0:
            raise Blocked("scan failed", "invalid scan timeout")
        self.path = path
        self.context = {k: context[k] for k in CONTEXT_KEYS if isinstance(context.get(k), str)}
        self.address, self.timeout, self.busy_delay = address, float(timeout), busy_delay
        self.fd = self.ident = self.loop = self.bus = None
        self.result = None
        self.calls = 0

    # -- plumbing
    def _run(self, coro):
        return self.loop.run_until_complete(coro)

    def _connect(self):
        try:
            from dbus_next import Message, MessageType, Variant
            from dbus_next.aio import MessageBus
        except ImportError as e:
            raise Blocked("scan failed", "D-Bus client library dbus-next not available: %s" % e)
        self._Message, self._MessageType, self._Variant = Message, MessageType, Variant
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)

        async def connect():
            # created inside the loop: dbus-next binds the bus to the running loop
            self.bus = MessageBus(bus_address=self.address, negotiate_unix_fd=True)
            await self.bus.connect()
        try:
            self._run(asyncio.wait_for(connect(), self.timeout))
        except Exception as e:
            why = printable(e, 200)
        else:
            return
        # dbus-next leaves the socket of a failed connect open in a reference cycle; close and free it now
        if self.bus is not None:
            for attr in ("_stream", "_sock"):
                obj = getattr(self.bus, attr, None)
                if obj is not None:
                    try:
                        obj.close()
                    except OSError:
                        pass
            try:
                self.bus.disconnect()
            except Exception:
                pass
            self.bus = None
        import gc
        gc.collect()
        raise Blocked("scan unavailable", "cannot connect to the bus: %s" % _scrub_user_path(why))

    def _call(self, msg):
        return self._run(asyncio.wait_for(self.bus.call(msg), self.timeout))

    # -- steps
    def check_state(self):
        M, MT = self._Message, self._MessageType
        msg = M(destination=NAME, path=OBJ_PATH, interface="org.freedesktop.DBus.Properties", member="Get",
                signature="ss", body=[IFACE, "State"])
        try:
            rep = self._call(msg)
        except Exception as e:
            raise Blocked("scan unavailable", "State read failed: %s" % printable(e, 200))
        if rep is None or rep.message_type != MT.METHOD_RETURN or rep.signature != "v" \
                or not isinstance(rep.body[0], self._Variant) or rep.body[0].signature != "s":
            raise Blocked("scan unavailable", "State unreadable: %s" % (getattr(rep, "error_name", None),))
        state = rep.body[0].value
        if state == "degraded":
            raise Blocked("scanner degraded")
        if state != "ok":
            raise Blocked("scan unavailable", "unknown State %r" % printable(state, 40))

    def scan(self):
        M, MT, V = self._Message, self._MessageType, self._Variant
        ctx = {k: V("s", v) for k, v in self.context.items()}
        rep = None
        busy_used = False
        notready_deadline = None
        while True:
            self.calls += 1
            msg = M(destination=NAME, path=OBJ_PATH, interface=IFACE, member="Scan", signature="ha{sv}",
                    body=[0, ctx], unix_fds=[self.fd])     # 'h' is the index into unix_fds
            try:
                rep = self._call(msg)
            except (asyncio.TimeoutError, TimeoutError):
                raise Blocked("scan timed out")
            except Exception as e:
                raise Blocked("scan failed", printable(e, 200))
            if rep is None:
                raise Blocked("scan failed", "no reply")
            if rep.message_type == MT.ERROR:
                if rep.error_name == ERR + "Busy" and not busy_used:
                    busy_used = True
                    self._run(asyncio.sleep(self.busy_delay))
                    continue
                if rep.error_name == ERR + "NotReady":
                    # bounded wait-and-retry: the budget starts at the first NotReady reply
                    now = time.monotonic()
                    if notready_deadline is None:
                        notready_deadline = now + NOTREADY_BUDGET
                    if now + NOTREADY_DELAY <= notready_deadline:
                        self._run(asyncio.sleep(NOTREADY_DELAY))
                        continue
                    raise Blocked("scan engine starting", "NotReady for more than %g s" % NOTREADY_BUDGET)
                raise Blocked(ERROR_REASONS.get(rep.error_name, "scan failed"), printable(rep.error_name, 200))
            if rep.message_type != MT.METHOD_RETURN:
                raise Blocked("scan failed", "unexpected reply type")
            break
        v = validate(rep, V)
        if v is None:
            raise Blocked("scan failed", "malformed verdict")
        self.result = v
        if v["verdict"] == "clean":
            return v
        if v["verdict"] == "malicious":
            name = printable(v["detections"][0], 128) if v["detections"] else "unknown"
            reason = "detected (%s)" % name
        elif v["verdict"] in ("unscannable", "skipped"):
            reason = "not fully scanned"
        else:
            reason = "scan failed"
        raise Blocked(reason, "verdict %s" % v["verdict"], v["verdict"], v["defs_version"])

    def prescan(self):
        """Steps that run BEFORE the launch lock (SCAN_HOOK 10.6.1)."""
        self.fd, self.ident = open_exe(self.path)
        self._connect()
        self.check_state()
        return self.scan()

    def recheck(self):
        if self.fd is None or self.result is None:
            raise Blocked("scan failed", "recheck without a scan")
        recheck(self.path, self.fd, self.ident)

    def confirm(self):
        """Steps that run UNDER the launch lock, before the firewall apply: State re-read, re-stat."""
        if self.bus is None or self.result is None or self.result.get("verdict") != "clean":
            raise Blocked("scan failed", "confirm without a clean scan")
        self.check_state()
        self.recheck()

    def close(self):
        bus, self.bus = self.bus, None
        if bus is not None:
            try:
                bus.disconnect()
                self._run(asyncio.wait_for(asyncio.shield(bus.wait_for_disconnect()), 5))
            except (Exception, asyncio.CancelledError):
                pass
            for attr in ("_stream", "_sock"):        # dbus-next 0.2.3 leaves the socket open
                try:
                    getattr(bus, attr).close()
                except (AttributeError, OSError):
                    pass
        if self.loop is not None:
            try:
                asyncio.set_event_loop(None)
                self.loop.close()
            except Exception:
                pass
            self.loop = None
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
