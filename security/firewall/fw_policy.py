# SPDX-License-Identifier: MPL-2.0
"""WCOS firewall policy model and strict, fail-closed TOML parser (NEXT_ACTIONS S4).

The policy file is untrusted input as far as the ruleset generator is concerned: every string that can
end up inside nft syntax (app ids, cgroup paths) is checked against a whitelist here, and any unknown
key, wrong type, out-of-range number or duplicate is an error. There is no best-effort mode: parse_policy
either returns a fully validated Policy or raises PolicyError.

Schema (version 1):

    version = 1
    unlisted_apps = "allow"    # optional: "allow" | "deny" for processes in <cgroup_base> not matched by a per-app rule;
                               # when unset it follows outbound.default (so default "deny" also denies unlisted apps)
    cgroup_base = "wcos.slice" # optional: slice that holds the app scopes. System manager (default): "wcos.slice";
                               # user manager: "user.slice/user-1000.slice/user@1000.service/wcos.slice"

    [inbound]                  # optional; inbound is always default-deny
    allow_icmpv6_nd = false    # IPv6 neighbour discovery (both directions)
    allow_dhcp_client = false  # DHCPv4/DHCPv6 client exchange (both directions)

    [outbound]
    default = "allow"          # required: "allow" or "deny" for apps with no rule
    deny_mode = "reject"       # optional: "reject" (fast failure; Security default) or "drop" (silent; TCP connect times out)

    [logging]                  # optional
    log_drops = true
    rate_per_second = 5        # 1..1000
    burst = 10                 # 1..10000 packets

    [wineserver]               # optional
    network = "deny"           # default "deny": no network for <cgroup_base>/wineserver.scope and wineserver-<uid>.scope

    [[app]]                    # zero or more
    id = "browser"             # [a-z0-9][a-z0-9_-]{0,47}; launcher ids come from app_id_for_path()
    action = "deny"            # "allow" | "deny" | "prompt"  (prompt = deny + log for now)
    cgroup = "wcos.slice/app-browser.scope"   # optional; default "<cgroup_base>/app-<id>.scope"
"""
from __future__ import annotations

import hashlib
import os
import stat
import re
import tomllib
from dataclasses import dataclass

VERSION = 1
MAX_POLICY_BYTES = 256 * 1024
MAX_APPS = 256
MAX_CGROUP_DEPTH = 8
MAX_CGROUP_LEN = 256
DEFAULT_CGROUP_BASE = "wcos.slice"
APP_UNIT_PREFIX = "app-"
APP_SCOPE_SUFFIX = ".scope"   # systemd-run --scope --unit=app-<id> creates app-<id>.scope
DEFAULT_DENY_MODE = "reject"  # Security default since 2026-12-14 (was "drop")
ACTIONS = ("allow", "deny", "prompt")
DEFAULTS = ("allow", "deny")
DENY_MODES = ("drop", "reject")

ID_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,47}\Z")
# One cgroup path component. No '.', '..', '/', quotes, backslash, whitespace, control characters or '$'.
CG_COMPONENT_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}\Z")

TOP_KEYS = {"version", "cgroup_base", "unlisted_apps", "inbound", "outbound", "logging", "wineserver", "app"}
WINESERVER_KEYS = {"network"}
WINESERVER_SCOPE_RE_SRC = r"wineserver(-[0-9]+)?\.scope"
INBOUND_KEYS = {"allow_icmpv6_nd", "allow_dhcp_client"}
OUTBOUND_KEYS = {"default", "deny_mode"}
LOGGING_KEYS = {"log_drops", "rate_per_second", "burst"}
APP_KEYS = {"id", "action", "cgroup"}


class PolicyError(Exception):
    """Any reason a policy is rejected. .code is a short stable token; str() is the human message."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class App:
    id: str
    action: str
    cgroup: str  # validated, relative path below the cgroup2 mount, no leading/trailing '/'

    @property
    def level(self) -> int:
        return len(self.cgroup.split("/"))


@dataclass(frozen=True)
class Policy:
    outbound_default: str
    deny_mode: str = DEFAULT_DENY_MODE
    cgroup_base: str = DEFAULT_CGROUP_BASE
    allow_icmpv6_nd: bool = False
    allow_dhcp_client: bool = False
    log_drops: bool = True
    log_rate: int = 5
    log_burst: int = 10
    apps: tuple = ()
    unlisted_apps: str = None   # None = follow outbound_default (resolved in __post_init__)
    wineserver_network: str = "deny"

    def __post_init__(self):
        # unlisted_apps unset -> follows outbound_default, so a "deny" default is never silently undone by a
        # level-1 slice accept placed before it. An explicit value always wins.
        if self.unlisted_apps is None:
            object.__setattr__(self, "unlisted_apps", self.outbound_default)


def validate_app_id(value: object) -> str:
    if type(value) is not str or not ID_RE.match(value):
        raise PolicyError("bad-app-id", f"app id must match {ID_RE.pattern}: {_show(value)}")
    return value


def validate_cgroup_path(value: object) -> str:
    """A relative cgroup2 path such as 'wcos.slice/app-browser'. Whitelist only; see CG_COMPONENT_RE."""
    if type(value) is not str or not value or len(value) > MAX_CGROUP_LEN:
        raise PolicyError("bad-cgroup", f"cgroup path must be a string of 1..{MAX_CGROUP_LEN} characters: {_show(value)}")
    parts = value.split("/")
    if len(parts) > MAX_CGROUP_DEPTH:
        raise PolicyError("bad-cgroup", f"cgroup path deeper than {MAX_CGROUP_DEPTH} levels: {_show(value)}")
    for p in parts:
        if not CG_COMPONENT_RE.match(p) or p in (".", "..") or ".." in p:
            raise PolicyError("bad-cgroup", f"cgroup path component not allowed: {_show(value)}")
    return value


# Per-user manager directories: user-<uid>.slice and user@<uid>.service; the uid must be decimal digits only.
_USER_SLICE_RE = re.compile(r"\Auser-([^.]*)\.slice\Z")
_USER_SERVICE_RE = re.compile(r"\Auser@([^.]*)\.service\Z")
_DIGITS_RE = re.compile(r"\A[0-9]+\Z")


def validate_cgroup_base(value: object) -> str:
    """The slice that holds the app scopes, e.g. 'wcos.slice' or
    'user.slice/user-1000.slice/user@1000.service/wcos.slice'. Same whitelist as cgroup paths, plus:
    the last component must be a slice ('*.slice'), and any user-<x>.slice / user@<x>.service component
    must have x = digits only. The base must leave room for one more level (the app scope)."""
    if type(value) is not str or not value:
        raise PolicyError("bad-cgroup-base", f"cgroup_base must be a non-empty string: {_show(value)}")
    try:
        validate_cgroup_path(value)
    except PolicyError as e:
        raise PolicyError("bad-cgroup-base", f"cgroup_base: {e.message}") from None
    parts = value.split("/")
    if len(parts) >= MAX_CGROUP_DEPTH:
        raise PolicyError("bad-cgroup-base", f"cgroup_base deeper than {MAX_CGROUP_DEPTH - 1} levels: {_show(value)}")
    if not parts[-1].endswith(".slice") or parts[-1] == ".slice":
        raise PolicyError("bad-cgroup-base", f"cgroup_base must end in a slice ('*.slice'): {_show(value)}")
    for p in parts:
        for rx in (_USER_SLICE_RE, _USER_SERVICE_RE):
            m = rx.match(p)
            if m and not _DIGITS_RE.match(m.group(1)):
                raise PolicyError("bad-cgroup-base", f"uid in cgroup_base component must be digits only: {_show(p)}")
    return value


def default_app_cgroup(app_id: str, cgroup_base: str = DEFAULT_CGROUP_BASE) -> str:
    """Canonical cgroup of an app started with systemd-run --scope --slice=<base> --unit=app-<id>."""
    return f"{cgroup_base}/{APP_UNIT_PREFIX}{app_id}{APP_SCOPE_SUFFIX}"


# ---------------------------------------------------------------- app ids for the launcher

APP_ID_HASH_HEX = 16   # 64 bits (was 8 = 32 bits, which can be ground to collide with a trusted app's id)
MAX_APP_ID_LEN = 48
MAX_APP_ID_NAME_LEN = MAX_APP_ID_LEN - 1 - APP_ID_HASH_HEX
_NAME_BAD_RE = re.compile(r"[^a-z0-9_-]+")
_DASHES_RE = re.compile(r"-{2,}")


def app_id_for_path(path) -> str:
    """App id for an executable path, as the launcher and the firewall policy agree on it:

        <name>-<first 16 lowercase hex chars of SHA-256(path as UTF-8)>

    <name> is the lowercase basename. The id whitelist only allows [a-z0-9_-], so (assumption, see
    FIREWALL.md) every run of other characters in the basename (spaces, dots, unicode, ...) becomes one
    '-', leading/trailing '-' are removed, the name is cut to 31 characters, and a name that is empty or
    does not start with [a-z0-9] gets the prefix 'app' (and is re-cut to 31). Total length <= 48.
    The launcher passes the realpath of the executable; the path is hashed exactly as given (UTF-8).
    """
    if isinstance(path, bytes):
        path = path.decode("utf-8", "surrogateescape")
    if type(path) is not str or not path:
        raise PolicyError("bad-app-path", f"app path must be a non-empty string: {_show(path)}")
    if "\x00" in path:
        raise PolicyError("bad-app-path", "NUL byte in app path")
    base = os.path.basename(path)   # same as the launcher (compat/launcher/wcos-run-helper app_id)
    name = _DASHES_RE.sub("-", _NAME_BAD_RE.sub("-", base.lower())).strip("-")
    name = name[:MAX_APP_ID_NAME_LEN].rstrip("-")
    if not name or not ("a" <= name[0] <= "z" or "0" <= name[0] <= "9"):
        name = ("app" + ("-" + name if name else ""))[:MAX_APP_ID_NAME_LEN].rstrip("-")
    digest = hashlib.sha256(path.encode("utf-8", "surrogateescape")).hexdigest()[:APP_ID_HASH_HEX]
    return validate_app_id(f"{name}-{digest}")


def app_unit_for_path(path) -> str:
    """systemd unit name (without type suffix) used by systemd-run --unit=...: 'app-<id>'."""
    return APP_UNIT_PREFIX + app_id_for_path(path)


def app_scope_cgroup(path, cgroup_base: str = DEFAULT_CGROUP_BASE) -> str:
    """Cgroup path (relative to the cgroup2 mount) of the app's scope: '<cgroup_base>/app-<id>.scope'."""
    return default_app_cgroup(app_id_for_path(path), validate_cgroup_base(cgroup_base))


def _show(v: object) -> str:
    s = repr(v)
    return s if len(s) <= 80 else s[:77] + "..."


def _table(parent: dict, key: str, allowed: set, where: str) -> dict:
    v = parent.get(key, {})
    if type(v) is not dict:
        raise PolicyError("bad-type", f"[{key}] must be a table")
    extra = set(v) - allowed
    if extra:
        raise PolicyError("unknown-key", f"unknown key(s) in [{where}]: {', '.join(sorted(map(str, extra)))}")
    return v


def _bool(t: dict, key: str, default: bool, where: str) -> bool:
    v = t.get(key, default)
    if type(v) is not bool:
        raise PolicyError("bad-type", f"{where}.{key} must be true or false")
    return v


def _int(t: dict, key: str, default: int, lo: int, hi: int, where: str) -> int:
    v = t.get(key, default)
    if type(v) is not int or not lo <= v <= hi:  # bool is not accepted: type() is not isinstance()
        raise PolicyError("bad-value", f"{where}.{key} must be an integer in {lo}..{hi}")
    return v


def parse_policy(data: bytes) -> Policy:
    """Parse and validate policy TOML. Returns a Policy or raises PolicyError (nothing else escapes)."""
    if not isinstance(data, (bytes, bytearray)):
        raise PolicyError("bad-input", "policy must be bytes")
    if len(data) > MAX_POLICY_BYTES:
        raise PolicyError("too-large", f"policy larger than {MAX_POLICY_BYTES} bytes")
    if b"\x00" in data:
        raise PolicyError("bad-input", "NUL byte in policy")
    try:
        text = bytes(data).decode("utf-8")
    except UnicodeDecodeError:
        raise PolicyError("bad-encoding", "policy is not valid UTF-8") from None
    try:
        doc = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError, ValueError, OverflowError) as e:
        raise PolicyError("bad-toml", f"not valid TOML: {str(e)[:120]}") from None

    extra = set(doc) - TOP_KEYS
    if extra:
        raise PolicyError("unknown-key", f"unknown top-level key(s): {', '.join(sorted(extra))}")
    if "version" not in doc:
        raise PolicyError("missing-key", "version is required")
    if type(doc["version"]) is not int or doc["version"] != VERSION:
        raise PolicyError("bad-version", f"unsupported policy version (this build reads version {VERSION})")

    cgroup_base = validate_cgroup_base(doc["cgroup_base"]) if "cgroup_base" in doc else DEFAULT_CGROUP_BASE
    unlisted = doc.get("unlisted_apps")          # None (unset) -> follows outbound.default, resolved below
    if "unlisted_apps" in doc and (type(unlisted) is not str or unlisted not in ("allow", "deny")):
        raise PolicyError("bad-value", 'unlisted_apps must be "allow" or "deny"')
    ws = _table(doc, "wineserver", WINESERVER_KEYS, "wineserver")
    ws_net = ws.get("network", "deny")
    if type(ws_net) is not str or ws_net not in ("allow", "deny"):
        raise PolicyError("bad-value", 'wineserver.network must be "deny" or "allow"')

    inb = _table(doc, "inbound", INBOUND_KEYS, "inbound")
    outb = _table(doc, "outbound", OUTBOUND_KEYS, "outbound")
    log = _table(doc, "logging", LOGGING_KEYS, "logging")
    if "default" not in outb:
        raise PolicyError("missing-key", "outbound.default is required (\"allow\" or \"deny\")")
    if type(outb["default"]) is not str or outb["default"] not in DEFAULTS:
        raise PolicyError("bad-value", 'outbound.default must be "allow" or "deny"')

    deny_mode = outb.get("deny_mode", DEFAULT_DENY_MODE)
    if type(deny_mode) is not str or deny_mode not in DENY_MODES:
        raise PolicyError("bad-value", 'outbound.deny_mode must be "drop" or "reject"')

    raw_apps = doc.get("app", [])
    if type(raw_apps) is not list:
        raise PolicyError("bad-type", "app must be an array of tables ([[app]])")
    if len(raw_apps) > MAX_APPS:
        raise PolicyError("too-many-apps", f"more than {MAX_APPS} apps")
    apps, ids, cgs = [], set(), set()
    for i, a in enumerate(raw_apps):
        if type(a) is not dict:
            raise PolicyError("bad-type", f"app #{i + 1} must be a table")
        extra = set(a) - APP_KEYS
        if extra:
            raise PolicyError("unknown-key", f"unknown key(s) in app #{i + 1}: {', '.join(sorted(map(str, extra)))}")
        for req in ("id", "action"):
            if req not in a:
                raise PolicyError("missing-key", f"app #{i + 1}: {req} is required")
        aid = validate_app_id(a["id"])
        if type(a["action"]) is not str or a["action"] not in ACTIONS:
            raise PolicyError("bad-value", f'app {aid}: action must be one of {", ".join(ACTIONS)}')
        cg = validate_cgroup_path(a["cgroup"]) if "cgroup" in a else default_app_cgroup(aid, cgroup_base)
        validate_cgroup_path(cg)  # the default must also pass (id length + prefix)
        if aid in ids:
            raise PolicyError("duplicate", f"duplicate app id: {aid}")
        if cg in cgs:
            raise PolicyError("duplicate", f"two apps share cgroup path {cg}")
        ids.add(aid)
        cgs.add(cg)
        if cg.rsplit("/", 1)[-1] == "wineserver.scope" or (cg.rsplit("/", 1)[-1].startswith("wineserver-") and cg.endswith(".scope")):
            # wineserver scopes are governed by [wineserver]; an app entry must not be able to re-allow them
            tail = cg.rsplit("/", 1)[-1]
            if re.fullmatch(WINESERVER_SCOPE_RE_SRC, tail):
                raise PolicyError("reserved-cgroup", f"app {aid}: {cg} is a wineserver scope, governed by [wineserver]")
        apps.append(App(aid, a["action"], cg))

    return Policy(
        outbound_default=outb["default"],
        deny_mode=deny_mode,
        cgroup_base=cgroup_base,
        allow_icmpv6_nd=_bool(inb, "allow_icmpv6_nd", False, "inbound"),
        allow_dhcp_client=_bool(inb, "allow_dhcp_client", False, "inbound"),
        log_drops=_bool(log, "log_drops", True, "logging"),
        log_rate=_int(log, "rate_per_second", 5, 1, 1000, "logging"),
        log_burst=_int(log, "burst", 10, 1, 10000, "logging"),
        unlisted_apps=unlisted,
        wineserver_network=ws_net,
        apps=tuple(apps),
    )


_USER_PATH_RE = re.compile(
    r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s'\"`:;,\)\]]+"
    r"|(?:(?<=file://localhost)|(?<![A-Za-z0-9_.-]))/root(?:[/\\][^/\\\s'\"`:;,\)\]]*)?(?![A-Za-z0-9_-])"
    r"|[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"`:;,\)\]]+)",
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


def _check_safe_path(path: str) -> None:
    if (
        not isinstance(path, str)
        or not path.strip()
        or "\x00" in path
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path)
    ):
        raise PolicyError("unreadable", "invalid policy path")
    sp = _scrub_user_path(path)
    parts = [part for part in path.replace("\\", "/").split("/") if part]
    if ".." in parts:
        raise PolicyError("unreadable", f"policy path must not contain '..': {sp}")
    norm_slash = path.replace("\\", "/")
    slash_norm = re.sub(r"^/+", "/", norm_slash) if norm_slash.startswith("/") else norm_slash
    for candidate in (slash_norm, path, os.path.normpath(os.path.abspath(path)), os.path.realpath(path)):
        if candidate in ("/dev", "/proc", "/sys") or candidate.startswith(("/dev/", "/proc/", "/sys/")):
            raise PolicyError("unreadable", f"policy path must not point into /dev, /proc, or /sys: {sp}")
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        st = None
    except OSError as e:
        raise PolicyError("unreadable", f"cannot stat policy {sp}: {e.strerror}") from None
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise PolicyError("unreadable", f"policy {sp} must not be a symlink")
        if not stat.S_ISREG(st.st_mode):
            raise PolicyError("unreadable", f"policy {sp} is not a regular file")
        if (st.st_mode & 0o444) == 0:
            raise PolicyError("unreadable", f"policy {sp} is not readable")
    cur = os.path.dirname(os.path.abspath(path))
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        try:
            ast = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            ast = None
        except OSError as e:
            raise PolicyError("unreadable", f"cannot stat policy ancestor {_scrub_user_path(cur)}: {e.strerror}") from None
        if ast is not None:
            if stat.S_ISLNK(ast.st_mode):
                raise PolicyError("unreadable", f"policy path has symlinked ancestor: {_scrub_user_path(cur)}")
            if not stat.S_ISDIR(ast.st_mode):
                raise PolicyError("unreadable", f"policy path has non-directory ancestor: {_scrub_user_path(cur)}")
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent


def load_policy(path: str) -> Policy:
    _check_safe_path(path)
    sp = _scrub_user_path(path)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as e:
        raise PolicyError("unreadable", f"cannot read policy {sp}: {e.strerror}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PolicyError("unreadable", f"policy {sp} is not a regular file")
        if (st.st_mode & 0o444) == 0:
            raise PolicyError("unreadable", f"policy {sp} is not readable")
        if st.st_size > MAX_POLICY_BYTES:
            raise PolicyError("too-large", f"policy exceeds {MAX_POLICY_BYTES} bytes")
        with os.fdopen(fd, "rb") as f:
            fd = -1
            data = f.read(MAX_POLICY_BYTES + 1)
    except PolicyError:
        raise
    except OSError as e:
        raise PolicyError("unreadable", f"cannot read policy {sp}: {e.strerror}") from None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    return parse_policy(data)
