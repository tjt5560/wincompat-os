"""WCOS firewall policy model and strict, fail-closed TOML parser (NEXT_ACTIONS S4).

The policy file is untrusted input as far as the ruleset generator is concerned: every string that can
end up inside nft syntax (app ids, cgroup paths) is checked against a whitelist here, and any unknown
key, wrong type, out-of-range number or duplicate is an error. There is no best-effort mode: parse_policy
either returns a fully validated Policy or raises PolicyError.

Schema (version 1):

    version = 1

    [inbound]                  # optional; inbound is always default-deny
    allow_icmpv6_nd = false    # IPv6 neighbour discovery (both directions)
    allow_dhcp_client = false  # DHCPv4/DHCPv6 client exchange (both directions)

    [outbound]
    default = "allow"          # required: "allow" or "deny" for apps with no rule
    deny_mode = "drop"         # optional: "drop" (silent; TCP connect times out) or "reject" (fast failure)

    [logging]                  # optional
    log_drops = true
    rate_per_second = 5        # 1..1000
    burst = 10                 # 1..10000 packets

    [[app]]                    # zero or more
    id = "browser"             # [a-z0-9][a-z0-9_-]{0,47}
    action = "deny"            # "allow" | "deny" | "prompt"  (prompt = deny + log for now)
    cgroup = "wcos.slice/app-browser"   # optional; default "wcos.slice/app-<id>"
"""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass

VERSION = 1
MAX_POLICY_BYTES = 256 * 1024
MAX_APPS = 256
MAX_CGROUP_DEPTH = 8
MAX_CGROUP_LEN = 256
DEFAULT_CGROUP_PREFIX = "wcos.slice/app-"
ACTIONS = ("allow", "deny", "prompt")
DEFAULTS = ("allow", "deny")
DENY_MODES = ("drop", "reject")

ID_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,47}\Z")
# One cgroup path component. No '.', '..', '/', quotes, backslash, whitespace, control characters or '$'.
CG_COMPONENT_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}\Z")

TOP_KEYS = {"version", "inbound", "outbound", "logging", "app"}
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
    deny_mode: str = "drop"
    allow_icmpv6_nd: bool = False
    allow_dhcp_client: bool = False
    log_drops: bool = True
    log_rate: int = 5
    log_burst: int = 10
    apps: tuple = ()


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

    inb = _table(doc, "inbound", INBOUND_KEYS, "inbound")
    outb = _table(doc, "outbound", OUTBOUND_KEYS, "outbound")
    log = _table(doc, "logging", LOGGING_KEYS, "logging")
    if "default" not in outb:
        raise PolicyError("missing-key", "outbound.default is required (\"allow\" or \"deny\")")
    if type(outb["default"]) is not str or outb["default"] not in DEFAULTS:
        raise PolicyError("bad-value", 'outbound.default must be "allow" or "deny"')

    deny_mode = outb.get("deny_mode", "drop")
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
        cg = validate_cgroup_path(a["cgroup"]) if "cgroup" in a else DEFAULT_CGROUP_PREFIX + aid
        validate_cgroup_path(cg)  # the default must also pass (id length + prefix)
        if aid in ids:
            raise PolicyError("duplicate", f"duplicate app id: {aid}")
        if cg in cgs:
            raise PolicyError("duplicate", f"two apps share cgroup path {cg}")
        ids.add(aid)
        cgs.add(cg)
        apps.append(App(aid, a["action"], cg))

    return Policy(
        outbound_default=outb["default"],
        deny_mode=deny_mode,
        allow_icmpv6_nd=_bool(inb, "allow_icmpv6_nd", False, "inbound"),
        allow_dhcp_client=_bool(inb, "allow_dhcp_client", False, "inbound"),
        log_drops=_bool(log, "log_drops", True, "logging"),
        log_rate=_int(log, "rate_per_second", 5, 1, 1000, "logging"),
        log_burst=_int(log, "burst", 10, 1, 10000, "logging"),
        apps=tuple(apps),
    )


def load_policy(path: str) -> Policy:
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_POLICY_BYTES + 1)
    except OSError as e:
        raise PolicyError("unreadable", f"cannot read policy {path}: {e.strerror}") from None
    return parse_policy(data)
