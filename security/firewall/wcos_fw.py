#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS per-app firewall: ruleset generator, atomic apply with rollback, status, CLI (NEXT_ACTIONS S4).

Owns exactly one nftables table, "inet wcos_fw". It never lists, flushes or deletes any other table.

  wcos_fw.py validate POLICY            parse and validate only
  wcos_fw.py generate POLICY            print the nft script (no nft needed)
  wcos_fw.py check    POLICY            generate + "nft -c -f -" (syntax and kernel-support check, nothing applied)
  wcos_fw.py apply    POLICY            check, snapshot the old table, atomic replace, verify, roll back on failure
  wcos_fw.py apply    POLICY --fallback-on-error
                                        as apply, but if POLICY is missing or invalid, load the built-in
                                        inbound-deny-only fallback instead and exit 3 (warning on stderr)
  wcos_fw.py apply-fallback             always load the built-in inbound-deny-only fallback (exit 0)
  wcos_fw.py generate-fallback          print the fallback nft script
  wcos_fw.py app-id   PATH [--cgroup-base BASE] [--json]
                                        app id, unit name and scope cgroup for an executable path
  wcos_fw.py rollback                   restore the table as it was before the last apply
  wcos_fw.py remove                     delete our table (firewall off)
  wcos_fw.py diagnose POLICY [--json]   read-only, redacted comparison of loaded rules with POLICY
  wcos_fw.py status [--json]            per-rule packet/byte counters, read from "nft -j list ruleset"

Exit codes: 0 ok, 1 runtime/apply failure (state is rolled back), 2 invalid policy or usage,
            3 'apply --fallback-on-error': policy missing/invalid, the fallback baseline was loaded instead.
"""
from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fw_policy as fp  # noqa: E402

TABLE_FAMILY = "inet"
TABLE_NAME = "wcos_fw"
TABLE = f"{TABLE_FAMILY} {TABLE_NAME}"
DEFAULT_CGROUP_ROOT = "/sys/fs/cgroup"
DEFAULT_STATE_DIR = "/var/lib/wcos/fw"
NFT_TIMEOUT = 30
LOG_PREFIX_IN = "WCOS-FW-IN-DROP "
LOG_PREFIX_OUT_DEFAULT = "WCOS-FW-OUT-DEFAULT-DENY "


_USER_PATH_RE = re.compile(
    r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s'\"`:;,\)\]]+"
    r"|(?:(?<=file://localhost)|(?<![A-Za-z0-9_.-]))/root(?:[/\\][^/\\\s'\"`:;,\)\]]*)?(?![A-Za-z0-9_-])"
    r"|[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"`:;,\)\]]+)",
    re.IGNORECASE,
)
_FAT_CHMOD_ERRNOS = frozenset(
    e for e in (
        errno.EPERM,
        getattr(errno, "EOPNOTSUPP", errno.EPERM),
        getattr(errno, "ENOTSUP", errno.EPERM),
        errno.EINVAL,
        getattr(errno, "ENOSYS", errno.EPERM),
    )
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


def _is_readonly_dir(path: str) -> bool:
    cur = os.path.abspath(path)
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            parent = os.path.dirname(cur)
            if parent == cur:
                return False
            cur = parent
            continue
        except OSError:
            return True
        if not stat.S_ISDIR(st.st_mode):
            return True
        if (st.st_mode & 0o222) == 0:
            return True
        try:
            sv = os.statvfs(cur)
            f_flag = getattr(sv, "f_flag", None)
            if isinstance(f_flag, int) and (f_flag & getattr(os, "ST_RDONLY", 1)):
                return True
        except OSError:
            pass
        return not os.access(cur, os.W_OK | os.X_OK)
    return False


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as e:
        if e.errno not in _FAT_CHMOD_ERRNOS:
            raise


class FirewallError(Exception):
    """Runtime failure (nft rejected the script, snapshot unreadable, verification failed ...)."""


# ---------------------------------------------------------------- generator

_SAFE_Q = re.compile(r"\A[A-Za-z0-9_.@/ =:-]*\Z")


def _q(s: str) -> str:
    """Quote for nft. Values are whitelisted by fw_policy; this is the second, independent check."""
    if type(s) is not str or not _SAFE_Q.match(s):
        raise FirewallError(f"refusing to emit unsafe string into ruleset: {s!r}")
    return '"' + s + '"'


def _rule(parts: str, tag: str) -> str:
    """One rule line: <match> [counter] <verdict/statement> comment "<tag>". Every rule has a counter."""
    return f"\t\t{parts} comment {_q(tag)}"


def _limit(p: fp.Policy) -> str:
    return f"limit rate {int(p.log_rate)}/second burst {int(p.log_burst)} packets"


WINESERVER_SCOPE_RE = re.compile(r"\Awineserver(-[0-9]+)?\.scope\Z")


def discover_wineserver_scopes(root: str, base: str) -> list:
    """Existing wineserver scopes directly below <root>/<base>: wineserver.scope and wineserver-<uid>.scope
    (uid = decimal digits). Sorted, 'wineserver.scope' first."""
    d = os.path.join(root, base)
    try:
        names = os.listdir(d)
    except OSError:
        return []
    found = [n for n in names if WINESERVER_SCOPE_RE.match(n) and os.path.isdir(os.path.join(d, n))]
    return [f"{base}/{n}" for n in sorted(found, key=lambda n: (n != "wineserver.scope", n))]


def generate(policy: fp.Policy, existing_cgroups=None, wineserver_scopes=None, slice_exists=True):
    """Return (script, skipped). skipped = [(app id, cgroup)] omitted because the cgroup dir does not exist.

    wineserver_scopes: None = pure generation: emit the canonical '<cgroup_base>/wineserver.scope' rule (golden
    output); otherwise the list of existing wineserver scope paths to match (see discover_wineserver_scopes).
    slice_exists: False = the cgroup_base directory does not exist, so the unlisted_apps slice rule is omitted.

    existing_cgroups: None = trust that every cgroup exists (pure generation, used by golden tests and
    'generate'); otherwise a callable or container answering "does this relative cgroup path exist?".
    nft resolves 'socket cgroupv2' paths at load time and rejects the whole transaction if one is missing.
    """
    p = policy
    skipped = []
    out_verdict = "drop" if p.deny_mode == "drop" else "reject with icmpx type admin-prohibited"
    out = [
        "# WCOS firewall ruleset - generated by wcos_fw.py, do not edit by hand",
        f"add table {TABLE}",
        f"delete table {TABLE}",
        f"table {TABLE} {{",
    ]
    # ---- input: default deny
    out += [
        "\tchain input {",
        f"\t\ttype filter hook input priority 0; policy drop;",
        _rule('iifname "lo" counter accept', "in:loopback"),
        _rule("ct state invalid counter drop", "in:invalid"),
        _rule('iifname != "lo" ip saddr 127.0.0.0/8 counter drop', "in:spoofed-loopback4"),
        _rule('iifname != "lo" ip6 saddr ::1 counter drop', "in:spoofed-loopback6"),
        _rule("ct state established,related counter accept", "in:established"),
    ]
    if p.allow_icmpv6_nd:
        out.append(_rule("meta nfproto ipv6 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 counter accept", "in:icmpv6-nd"))
    if p.allow_dhcp_client:
        out.append(_rule("meta nfproto ipv4 udp sport 67 udp dport 68 counter accept", "in:dhcp4-client"))
        out.append(_rule("meta nfproto ipv6 ip6 daddr fe80::/10 udp sport 547 udp dport 546 counter accept", "in:dhcp6-client"))
    if p.log_drops:
        out.append(_rule(f"{_limit(p)} counter log prefix {_q(LOG_PREFIX_IN)}", "in:log-drop"))
    out += [_rule("counter drop", "in:default-drop"), "\t}"]

    # ---- output: loopback, optional essentials, per-app rules, default policy
    out += [
        "\tchain output {",
        f"\t\ttype filter hook output priority 0; policy {p.outbound_default == 'allow' and 'accept' or 'drop'};",
        _rule('oifname "lo" counter accept', "out:loopback"),
    ]
    if p.allow_icmpv6_nd:
        out.append(_rule("meta nfproto ipv6 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } counter accept", "out:icmpv6-nd"))
    if p.allow_dhcp_client:
        out.append(_rule("meta nfproto ipv4 udp sport 68 udp dport 67 counter accept", "out:dhcp4-client"))
        out.append(_rule("meta nfproto ipv6 udp sport 546 udp dport 547 counter accept", "out:dhcp6-client"))
    # wineserver scopes: before the per-app rules, so no app entry can re-allow them (apps may not name them anyway)
    if p.wineserver_network == "deny":
        scopes = [f"{p.cgroup_base}/wineserver.scope"] if wineserver_scopes is None else list(wineserver_scopes)
        lvl = len(p.cgroup_base.split("/")) + 1
        for cg in scopes:
            name = cg.rsplit("/", 1)[-1][:-len(".scope")]
            m = f"socket cgroupv2 level {lvl} {_q(cg)}"
            if p.log_drops:
                out.append(_rule(f"{m} {_limit(p)} counter log prefix {_q(f'WCOS-FW-OUT-DENY {name} ')}", f"out:{name}:deny:log"))
            out.append(_rule(f"{m} counter {out_verdict}", f"out:{name}:deny"))
    for a in p.apps:
        if existing_cgroups is not None and not _exists(existing_cgroups, a.cgroup):
            skipped.append((a.id, a.cgroup))
            continue
        m = f"socket cgroupv2 level {a.level} {_q(a.cgroup)}"
        if a.action == "allow":
            out.append(_rule(f"{m} counter accept", f"out:app:{a.id}:allow"))
            continue
        label = "DENY" if a.action == "deny" else "PROMPT"
        if p.log_drops:
            out.append(_rule(f"{m} {_limit(p)} counter log prefix {_q(f'WCOS-FW-OUT-{label} app={a.id} ')}", f"out:app:{a.id}:{a.action}:log"))
        out.append(_rule(f"{m} counter {out_verdict}", f"out:app:{a.id}:{a.action}"))
    # slice-wide rule for processes in <cgroup_base> not matched above (after the per-app rules)
    if slice_exists:
        lvl = len(p.cgroup_base.split("/"))
        m = f"socket cgroupv2 level {lvl} {_q(p.cgroup_base)}"
        if p.unlisted_apps == "allow":
            out.append(_rule(f"{m} counter accept", "out:slice:unlisted:allow"))
        else:
            if p.log_drops:
                out.append(_rule(f"{m} {_limit(p)} counter log prefix {_q('WCOS-FW-OUT-DENY unlisted ')}", "out:slice:unlisted:deny:log"))
            out.append(_rule(f"{m} counter {out_verdict}", "out:slice:unlisted:deny"))
    if p.outbound_default == "allow":
        out.append(_rule("counter accept", "out:default-allow"))
    else:
        if p.log_drops:
            out.append(_rule(f"{_limit(p)} counter log prefix {_q(LOG_PREFIX_OUT_DEFAULT)}", "out:default-deny:log"))
        out.append(_rule(f"counter {out_verdict}", "out:default-deny"))
    out += ["\t}", "}", ""]
    script = "\n".join(out)
    lint_script(script)  # never hand nft a script our own grammar check does not accept
    return script, skipped


def _exists(existing, path: str) -> bool:
    return existing(path) if callable(existing) else path in existing


def cgroup_checker(root: str):
    return lambda rel: os.path.isdir(os.path.join(root, rel))


# Lines the generator can emit. Anything else in a script we are about to apply is refused.
_QSTR = r'"[A-Za-z0-9_.@/ =:-]*"'
_LINE_RES = [re.compile(x) for x in (
    r"\A# [A-Za-z0-9 ,._-]*\Z",
    rf"\A(add|delete) table {TABLE}\Z",
    rf"\Atable {TABLE} \{{\Z",
    r"\A\}\Z",
    r"\A\tchain (input|output) \{\Z",
    r"\A\t\ttype filter hook (input|output) priority 0; policy (accept|drop);\Z",
    r"\A\t\t\}\Z|\A\t\}\Z",
    # rule line: fixed vocabulary of tokens, quoted strings only from the whitelist, ends in a comment tag
    rf'\A\t\t(?:[a-z0-9_:./!=,;{{}}<>-]+ |{_QSTR} )+comment "[a-z0-9_:.-]+"\Z',
)]
_FORBIDDEN_TOKENS = re.compile(r"\b(flush|ruleset|include|define|delete|destroy|rename|import|jump|goto|insert|replace|reset|monitor|export|nat|masquerade|dnat|snat|redirect|queue)\b")


def lint_script(script: str) -> None:
    """Defence in depth against injection: structural whitelist of every line we might apply."""
    deletes = 0
    for n, line in enumerate(script.split("\n"), 1):
        if line == "":
            continue
        if not any(r.match(line) for r in _LINE_RES):
            raise FirewallError(f"script line {n} outside the allowed grammar: {line!r}")
        if line.startswith("\t\t") and "type filter" not in line:
            body = re.sub(_QSTR, '""', line)
            if _FORBIDDEN_TOKENS.search(body):
                raise FirewallError(f"script line {n} uses a forbidden nft keyword: {line!r}")
        if line.startswith("delete "):
            deletes += 1
            if line != f"delete table {TABLE}":
                raise FirewallError(f"script line {n}: only our own table may be deleted")
        if line.startswith("add table") and line != f"add table {TABLE}":
            raise FirewallError(f"script line {n}: only our own table may be added")
        if line.startswith("table ") and line != f"table {TABLE} {{":
            raise FirewallError(f"script line {n}: only our own table may be defined")
    if deletes > 1:
        raise FirewallError("more than one delete statement")


def expected_tags(script: str) -> list:
    return re.findall(r'comment "([a-z0-9_:.-]+)"$', script, re.M)


# ---------------------------------------------------------------- boot fallback

FALLBACK_EXIT = 3


def fallback_policy() -> fp.Policy:
    """Built-in inbound-deny-only baseline (Security default, 2026-12-14): inbound default deny
    with loopback and established/related allowed, outbound allow, no per-app rules, counters and
    rate-limited logging. Used when the policy file is missing or invalid at boot."""
    return fp.Policy(outbound_default="allow", apps=())


def fallback_script() -> str:
    script, _ = generate(fallback_policy())
    return script


# ---------------------------------------------------------------- nft runner

class Nft:
    """Thin wrapper around the nft binary. Arguments are fixed lists; no shell; script goes via stdin."""

    def __init__(self, binary: str | None = None, run=subprocess.run):
        self.binary = binary or shutil.which("nft") or "/usr/sbin/nft"
        self._run = run

    def _exec(self, args: list, script: str | None = None):
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
        try:
            return self._run([self.binary] + args, input=script, capture_output=True, text=True, timeout=NFT_TIMEOUT, env=env)
        except (OSError, subprocess.SubprocessError) as e:
            raise FirewallError(f"cannot run {self.binary}: {e}") from None

    def check(self, script: str):
        r = self._exec(["-c", "-f", "-"], script)
        return r.returncode, (r.stderr or "").strip()

    def apply(self, script: str):
        r = self._exec(["-f", "-"], script)
        return r.returncode, (r.stderr or "").strip()

    def ruleset_json(self) -> dict:
        r = self._exec(["-j", "list", "ruleset"])
        if r.returncode != 0:
            raise FirewallError(f"nft -j list ruleset failed: {(r.stderr or '').strip()[:300]}")
        try:
            doc = json.loads(r.stdout, object_pairs_hook=_no_duplicate_keys, parse_constant=_reject_constant)
        except ValueError:
            raise FirewallError("nft -j list ruleset returned invalid JSON") from None
        if type(doc) is not dict or type(doc.get("nftables")) is not list:
            raise FirewallError("nft -j list ruleset: unexpected JSON shape")
        return doc

    def table_text(self):
        """Text of our table as nft would print it (loadable), or None if the table does not exist."""
        if not our_table_exists(self.ruleset_json()):
            return None
        r = self._exec(["list", "table", TABLE_FAMILY, TABLE_NAME])
        if r.returncode != 0:
            raise FirewallError(f"nft list table failed: {(r.stderr or '').strip()[:300]}")
        return r.stdout


def our_table_exists(doc: dict) -> bool:
    for item in doc["nftables"]:
        t = item.get("table") if type(item) is dict else None
        if type(t) is dict and t.get("family") == TABLE_FAMILY and t.get("name") == TABLE_NAME:
            return True
    return False


def same_ruleset(a, b) -> bool:
    """Equal apart from live packet/byte counter values (those move between two listings)."""
    norm = lambda t: None if t is None else re.sub(r"packets \d+ bytes \d+", "packets 0 bytes 0", t)
    return norm(a) == norm(b)


def restore_script(previous_text) -> str:
    """Script that puts our table back to previous_text (None = table absent). Only touches our table."""
    head = f"add table {TABLE}\ndelete table {TABLE}\n"
    return head + (previous_text if previous_text else "")


# ---------------------------------------------------------------- apply / rollback / remove

MAX_SNAPSHOT_BYTES = 1024 * 1024


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict:
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_constant(token: str):
    raise ValueError(f"disallowed JSON constant: {token!r}")


def _has_control_chars(s: str) -> bool:
    return any(ord(c) < 0x20 or ord(c) == 0x7F for c in s)


def _check_safe_path(path: str, label: str = "state path") -> None:
    if not isinstance(path, str) or not path.strip() or "\x00" in path or _has_control_chars(path):
        raise FirewallError(f"invalid {label}")
    sp = _scrub_user_path(path)
    parts = [part for part in path.replace("\\", "/").split("/") if part]
    if ".." in parts:
        raise FirewallError(f"{label} must not contain '..': {sp}")
    for candidate in (path, os.path.normpath(os.path.abspath(path)), os.path.realpath(path)):
        if candidate in ("/dev", "/proc", "/sys") or candidate.startswith(("/dev/", "/proc/", "/sys/")):
            raise FirewallError(f"{label} must not point into /dev, /proc, or /sys: {sp}")
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        st = None
    except OSError as e:
        raise FirewallError(f"cannot inspect {label} {sp}: {e.strerror or e}") from None
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise FirewallError(f"{label} is a symlink; refusing")
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise FirewallError(f"{label} is a special file; refusing")
    cur = os.path.dirname(os.path.abspath(path))
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        try:
            ast = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            ast = None
        except OSError as e:
            raise FirewallError(
                f"cannot inspect {label} ancestor {_scrub_user_path(cur)}: {e.strerror or e}"
            ) from None
        if ast is not None:
            if stat.S_ISLNK(ast.st_mode):
                raise FirewallError(f"{label} has symlinked ancestor: {_scrub_user_path(cur)}")
            if not stat.S_ISDIR(ast.st_mode):
                raise FirewallError(f"cannot write {label}: non-directory ancestor: {_scrub_user_path(cur)}")
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent


def _atomic_write(path: str, data: str, mode: int = 0o600) -> None:
    _check_safe_path(path, "state file")
    sp = _scrub_user_path(path)
    if os.path.isdir(path):
        raise FirewallError(f"state file destination is a directory: {sp}")
    d = os.path.dirname(os.path.abspath(path))
    if _is_readonly_dir(d):
        raise FirewallError(f"cannot write state file {sp}: read-only or unwritable directory")
    tmp = os.path.join(d, f".tmp-{os.getpid()}-{secrets.token_hex(6)}")
    wflags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        os.makedirs(d, mode=0o700, exist_ok=True)
        fd = os.open(tmp, wflags, mode)
    except OSError as e:
        raise FirewallError(f"cannot write state file {sp}: {e.strerror or e}") from None
    try:
        with os.fdopen(fd, "w") as f:
            _best_effort_fchmod(f.fileno(), mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except OSError as e:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise FirewallError(f"cannot write state file {sp}: {e.strerror or e}") from None
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _live_tags(doc: dict) -> list:
    tags = []
    for item in doc["nftables"]:
        r = item.get("rule") if type(item) is dict else None
        if type(r) is dict and r.get("family") == TABLE_FAMILY and r.get("table") == TABLE_NAME and type(r.get("comment")) is str:
            tags.append((r.get("chain"), r["comment"]))
    return tags


def apply_script(nft: Nft, script: str, state_dir: str, skipped=()):
    """Atomically replace our table with script. Returns a result dict; raises FirewallError on failure
    after restoring the previous table. Order: lint -> nft -c -> snapshot -> nft -f -> verify -> record."""
    lint_script(script)
    rc, err = nft.check(script)
    if rc != 0:
        raise FirewallError(f"nft rejected the ruleset (nothing was changed): {err[:400]}")
    try:
        previous = nft.table_text()  # also proves we can read the ruleset; if not, we do not touch anything
    except FirewallError as e:
        raise FirewallError(f"cannot snapshot the current firewall table, not applying: {e}") from None
    prev_path = os.path.join(state_dir, "previous.nft")
    _atomic_write(prev_path, restore_script(previous))
    rc, err = nft.apply(script)
    failure = None
    if rc != 0:
        failure = f"nft -f failed: {err[:400]}"
    else:
        try:
            have = _live_tags(nft.ruleset_json())
            want = expected_tags(script)
            if sorted(t for _, t in have) != sorted(want):
                failure = f"verification failed: live table has {len(have)} rules, expected {len(want)}"
        except FirewallError as e:
            failure = f"verification failed: {e}"
    if failure:
        _restore(nft, previous, failure)  # raises
    _atomic_write(os.path.join(state_dir, "current.nft"), script)
    return {"applied": True, "rules": len(expected_tags(script)), "had_previous": previous is not None,
            "skipped_apps": [{"id": i, "cgroup": c} for i, c in skipped], "sha256": hashlib.sha256(script.encode()).hexdigest()}


def _restore(nft: Nft, previous, reason: str):
    """Put our table back to previous (a failed nft -f is already atomic; this covers verify failures
    and any partial state). Always raises FirewallError describing both the failure and the outcome."""
    try:
        now = nft.table_text()
    except FirewallError:
        now = "<unreadable>"
    if now != "<unreadable>" and same_ruleset(now, previous):
        raise FirewallError(f"{reason}; previous ruleset is unchanged")
    rc, err = nft.apply(restore_script(previous))
    if rc != 0:
        raise FirewallError(f"{reason}; ROLLBACK FAILED: {err[:300]} (previous ruleset saved in the state dir)")
    raise FirewallError(f"{reason}; rolled back to the previous ruleset" if previous else f"{reason}; rolled back (table removed)")


def rollback(nft: Nft, state_dir: str):
    _check_safe_path(state_dir, "state directory")
    path = os.path.join(state_dir, "previous.nft")
    _check_safe_path(path, "previous.nft")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = -1
    try:
        fd = os.open(path, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FirewallError("previous.nft is not a regular file; refusing")
        if (st.st_mode & 0o444) == 0:
            raise FirewallError("previous.nft is not readable; refusing")
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            fd = -1
            text = f.read(MAX_SNAPSHOT_BYTES + 1)
    except FirewallError:
        raise
    except (OSError, UnicodeDecodeError) as e:
        raise FirewallError(f"no previous ruleset recorded ({getattr(e, 'strerror', None) or e})") from None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    if len(text) > MAX_SNAPSHOT_BYTES:
        raise FirewallError("previous.nft exceeds size limit; refusing")
    prefix = f"add table {TABLE}\ndelete table {TABLE}\n"
    if not text.startswith(prefix):
        raise FirewallError("previous.nft is not a wcos_fw restore script; refusing")
    body = text[len(prefix):]
    if body.strip():
        if not body.lstrip().startswith(f"table {TABLE} {{"):
            raise FirewallError("previous.nft does not define our table; refusing")
        if re.search(r"^\s*(flush|delete|destroy|add|include|define|rename|reset|import)\b", body, re.M):
            raise FirewallError("previous.nft contains statements outside our table; refusing")
        if len(re.findall(r"^\s*table\s+", body, re.M)) != 1:
            raise FirewallError("previous.nft defines more than one table; refusing")
    current = nft.table_text()
    rc, err = nft.apply(text)
    if rc != 0:
        raise FirewallError(f"rollback failed: {err[:300]}")
    _atomic_write(path, restore_script(current))  # so a second rollback undoes the rollback
    return {"rolled_back": True, "table_present": bool(body.strip())}


def remove_table(nft: Nft):
    rc, err = nft.apply(f"add table {TABLE}\ndelete table {TABLE}\n")
    if rc != 0:
        raise FirewallError(f"remove failed: {err[:300]}")
    return {"removed": True}


# ---------------------------------------------------------------- status

def counters_from_json(doc: dict) -> list:
    """Per-rule rows [{chain, tag, packets, bytes}] for our table only, in ruleset order."""
    rows = []
    for item in doc.get("nftables", []):
        r = item.get("rule") if type(item) is dict else None
        if type(r) is not dict or r.get("family") != TABLE_FAMILY or r.get("table") != TABLE_NAME:
            continue
        pk = by = None
        for e in r.get("expr", []):
            c = e.get("counter") if type(e) is dict else None
            if type(c) is dict and type(c.get("packets")) is int and type(c.get("bytes")) is int:
                pk, by = c["packets"], c["bytes"]
        rows.append({"chain": r.get("chain"), "tag": r.get("comment"), "packets": pk, "bytes": by})
    return rows


def netfilter_available(nft: Nft) -> dict:
    """Fail-closed bare-metal probe for nft binary and kernel nf_tables module availability."""
    try:
        doc = nft.ruleset_json()
    except FirewallError as e:
        msg = str(e)
        low = msg.lower()
        if "no such file or directory" in low and ("cannot run" in low or nft.binary in msg):
            reason = "nft_binary_missing"
        elif any(tok in low for tok in ("protocol not supported", "operation not supported", "netlink", "nf_tables", "module")):
            reason = "kernel_netfilter_unavailable"
        elif "permission denied" in low or "operation not permitted" in low:
            reason = "permission_denied"
        else:
            reason = "netfilter_unavailable"
        return {"available": False, "table_present": False, "reason": reason, "detail": _scrub_user_path(msg)[:240]}
    return {"available": True, "table_present": our_table_exists(doc), "reason": "ok", "detail": ""}


def status(nft: Nft) -> dict:
    doc = nft.ruleset_json()
    present = our_table_exists(doc)
    return {"table": TABLE, "present": present, "rules": counters_from_json(doc) if present else []}


# ---------------------------------------------------------------- CLI

def _load(args):
    try:
        return fp.load_policy(args.policy)
    except fp.PolicyError as e:
        print(f"wcos_fw: invalid policy: {_scrub_user_path(e)}", file=sys.stderr)
        sys.exit(2)


def _load_or_reason(path):
    """(policy, None) or (None, reason). Missing, unreadable and invalid all count as 'no usable policy'."""
    try:
        return fp.load_policy(path), None
    except fp.PolicyError as e:
        kind = "missing" if e.code == "unreadable" and not os.path.exists(path) else "invalid"
        return None, f"policy {kind}: {e}"


def generate_for_root(pol, root):
    """Generate against the live cgroup tree at root: missing app cgroups are skipped, wineserver rules are
    emitted only for wineserver scopes that exist, the slice rule only if <root>/<cgroup_base> exists."""
    scopes = discover_wineserver_scopes(root, pol.cgroup_base) if pol.wineserver_network == "deny" else []
    slice_exists = os.path.isdir(os.path.join(root, pol.cgroup_base))
    script, skipped = generate(pol, cgroup_checker(root), scopes, slice_exists)
    return script, skipped, scopes, slice_exists


def _apply_generated(args, nft, pol):
    """Shared by apply / apply-fallback. Returns (result, skipped)."""
    script, skipped, scopes, slice_exists = generate_for_root(pol, args.cgroup_root)
    if skipped and args.strict_cgroups:
        raise FirewallError("cgroup missing for: " + ", ".join(f"{i} ({c})" for i, c in skipped))
    for i, c in skipped:
        print(f"wcos_fw: warning: app {i}: cgroup {c} does not exist, rule skipped (re-apply after the app's cgroup is created)", file=sys.stderr)
    res = apply_script(nft, script, args.state_dir, skipped)
    res["wineserver_scopes"] = scopes
    if pol.wineserver_network == "deny" and not scopes:
        print(f"wcos_fw: warning: no wineserver scope exists below {_scrub_user_path(args.cgroup_root)}/{pol.cgroup_base} yet; "
              "wineserver deny rules not loaded (re-apply after the wineserver scope is created)", file=sys.stderr)
    if not slice_exists:
        print(f"wcos_fw: warning: {_scrub_user_path(args.cgroup_root)}/{pol.cgroup_base} does not exist; unlisted_apps slice rule not loaded", file=sys.stderr)
    return res, skipped


def _apply_fallback(args, nft, reason):
    res, _ = _apply_generated(args, nft, fallback_policy())
    res = dict(res, fallback=True, reason=reason)
    print(f"wcos_fw: WARNING: FALLBACK firewall loaded ({_scrub_user_path(reason)}); inet wcos_fw now has the built-in "
          "inbound-deny-only baseline (inbound default deny, loopback + established/related allowed, outbound allow, "
          "no per-app rules). Fix the policy and run 'wcos_fw apply' again.", file=sys.stderr)
    print(json.dumps(res, allow_nan=False) if args.json else f"fallback applied: {res['rules']} rules to {TABLE}")


def _app_id(args):
    try:
        aid = fp.app_id_for_path(args.path)
        base = fp.validate_cgroup_base(args.cgroup_base)
    except fp.PolicyError as e:
        print(f"wcos_fw: {_scrub_user_path(e)}", file=sys.stderr)
        return 2
    cg = fp.default_app_cgroup(aid, base)
    doc = {"path": args.path, "id": aid, "unit": fp.APP_UNIT_PREFIX + aid, "scope_unit": fp.APP_UNIT_PREFIX + aid + fp.APP_SCOPE_SUFFIX,
           "cgroup_base": base, "cgroup": cg, "level": len(cg.split("/"))}
    if args.json:
        print(json.dumps(doc, ensure_ascii=False, allow_nan=False))
    else:
        for k in ("id", "unit", "scope_unit", "cgroup", "level"):
            print(f"{k}={doc[k]}")
    return 0


# ---------------------------------------------------------------- read-only loaded-rule diagnostic

_DIAG_SCHEMA = "wcos.security_firewall_live.v1"
_DIAG_LAST_RESORT = """table inet wcos_fw {
	chain input {
		type filter hook input priority 0; policy drop;
		iifname "lo" accept
		ct state established,related accept
	}
}
"""


def _diag_result(state: str, reason: str, counts=None) -> dict:
    result = {
        "schema": _DIAG_SCHEMA,
        "status": "pass" if state == "matching" else "unknown" if state == "unknown" else "warn",
        "state": state,
        "reason": reason,
    }
    if counts is not None:
        result["counts"] = counts
    return result


def _diag_normalize(line: str) -> str:
    tokens = re.findall(r'"(?:\\.|[^"\\])*"|[^\s"]+', line)
    if '"' in re.sub(r'"(?:\\.|[^"\\])*"', "", line):
        raise ValueError("unterminated quote")
    out = []
    i = 0
    while i < len(tokens):
        if (tokens[i] == "counter" and i + 4 < len(tokens)
                and tokens[i + 1] == "packets" and re.fullmatch(r"[0-9]+", tokens[i + 2])
                and tokens[i + 3] == "bytes" and re.fullmatch(r"[0-9]+", tokens[i + 4])):
            out.append("counter")
            i += 5
            continue
        if tokens[i:i + 2] in (["priority", "filter"], ["priority", "filter;"]):
            out.extend(["priority", "0;" if tokens[i + 1].endswith(";") else "0"])
            i += 2
            continue
        if tokens[i:i + 4] == ["reject", "with", "icmpx", "type"]:
            out.extend(["reject", "with", "icmpx"])
            i += 4
            continue
        if tokens[i:i + 4] == ["meta", "nfproto", "ipv6", "icmpv6"]:
            i += 3
            continue
        if tokens[i:i + 5] == ["meta", "nfproto", "ipv6", "ip6", "daddr"]:
            i += 3
            continue
        out.append(tokens[i])
        i += 1
    return " ".join(out)


def _diag_parse(text: str, generated: bool = False) -> dict:
    if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_SNAPSHOT_BYTES:
        raise ValueError("invalid firewall listing")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if generated:
        lines = [line for line in lines
                 if not line.startswith("#") and line not in (f"add table {TABLE}", f"delete table {TABLE}")]
    if len(lines) < 2 or lines[0] != f"table {TABLE} {{" or lines[-1] != "}":
        raise ValueError("invalid firewall listing")
    chains = {}
    extras = []
    depth = 1
    current = None
    extra = False
    for index, line in enumerate(lines[1:], 1):
        if depth == 0:
            raise ValueError("content after firewall table")
        unquoted = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)
        if depth == 1:
            if line == "}":
                depth = 0
                continue
            match = re.fullmatch(r"chain ([A-Za-z0-9_.-]+) \{", line)
            if match:
                current = match.group(1)
                if current in chains:
                    raise ValueError("duplicate firewall chain")
                chains[current] = {"header": None, "rules": []}
                depth = 2
                extra = False
            elif line.endswith("{"):
                extras.append(_diag_normalize(line))
                depth = 2
                extra = True
            else:
                extras.append(_diag_normalize(line))
            continue
        if extra:
            extras.append(_diag_normalize(line))
            depth += unquoted.count("{") - unquoted.count("}")
            if depth < 1:
                raise ValueError("invalid firewall listing")
            continue
        if line == "}":
            depth = 1
            current = None
            continue
        normalized = _diag_normalize(line)
        if line.startswith("type ") and chains[current]["header"] is None and not chains[current]["rules"]:
            chains[current]["header"] = normalized
        else:
            chains[current]["rules"].append(normalized)
    if depth != 0:
        raise ValueError("incomplete firewall listing")
    return {"chains": chains, "extras": extras}


def _diag_subsequence(small: list, large: list) -> bool:
    it = iter(large)
    return all(any(item == candidate for candidate in it) for item in small)


def _diag_counts(expected: dict, live: dict) -> dict:
    import difflib

    counts = {
        "expected_rules": sum(len(c["rules"]) for c in expected["chains"].values()),
        "loaded_rules": sum(len(c["rules"]) for c in live["chains"].values()),
        "missing_rules": 0,
        "changed_rules": 0,
        "extra_rules": 0,
        "missing_chains": 0,
        "changed_chains": 0,
        "extra_chains": 0,
        "extra_object_lines": len(live["extras"]),
    }
    for name, want in expected["chains"].items():
        have = live["chains"].get(name)
        if have is None:
            counts["missing_chains"] += 1
            counts["missing_rules"] += len(want["rules"])
            continue
        if want["header"] != have["header"]:
            counts["changed_chains"] += 1
        matcher = difflib.SequenceMatcher(None, want["rules"], have["rules"], autojunk=False)
        for tag, a, b, c, d in matcher.get_opcodes():
            removed, added = b - a, d - c
            if tag == "equal":
                continue
            paired = min(removed, added)
            counts["changed_rules"] += paired
            counts["missing_rules"] += removed - paired
            counts["extra_rules"] += added - paired
    for name, have in live["chains"].items():
        if name not in expected["chains"]:
            counts["extra_chains"] += 1
            counts["extra_rules"] += len(have["rules"])
    return counts


def _diag_only_missing(expected: dict, live: dict) -> bool:
    if live["extras"] or not set(live["chains"]).issubset(expected["chains"]):
        return False
    for name, have in live["chains"].items():
        want = expected["chains"][name]
        if have["header"] != want["header"] or not _diag_subsequence(have["rules"], want["rules"]):
            return False
    return True


def _diag_check_cgroups(root: str) -> None:
    if not os.path.isdir(root):
        raise OSError("cgroup root unavailable")
    with os.scandir(root):
        pass


def _diag_generate(policy, root: str) -> dict:
    # The normal generator skips absent cgroups. Don't treat an unreadable cgroup
    # directory as absent, because that could make an incomplete ruleset look correct.
    def exists(rel: str) -> bool:
        try:
            return stat.S_ISDIR(os.stat(os.path.join(root, rel)).st_mode)
        except (FileNotFoundError, NotADirectoryError):
            return False

    scopes = []
    if policy.wineserver_network == "deny":
        try:
            with os.scandir(os.path.join(root, policy.cgroup_base)) as entries:
                names = [entry.name for entry in entries]
        except (FileNotFoundError, NotADirectoryError):
            names = []
        for name in sorted(names, key=lambda n: (n != "wineserver.scope", n)):
            rel = f"{policy.cgroup_base}/{name}"
            if WINESERVER_SCOPE_RE.match(name) and exists(rel):
                scopes.append(rel)
    script, _ = generate(policy, exists, scopes, exists(policy.cgroup_base))
    return _diag_parse(script, generated=True)


def diagnose_loaded(nft: Nft, policy_data: bytes | None, cgroup_root: str = DEFAULT_CGROUP_ROOT) -> dict:
    """Compare the loaded inet wcos_fw table with saved policy bytes. Read-only and redacted."""
    try:
        response = nft._exec(["list", "table", TABLE_FAMILY, TABLE_NAME])
    except (FirewallError, OSError, subprocess.SubprocessError, UnicodeError):
        return _diag_result("unknown", "rules_unreadable")
    if response.returncode != 0:
        error = (response.stderr or "").lower()
        if "operation not permitted" in error or "permission denied" in error:
            return _diag_result("unknown", "permission_denied")
        if error.splitlines() and error.splitlines()[0].strip() == "error: no such file or directory":
            return _diag_result("missing", "table_missing")
        return _diag_result("unknown", "rules_unreadable")
    try:
        live = _diag_parse(response.stdout)
    except (ValueError, UnicodeError):
        return _diag_result("unknown", "rules_unrecognized")

    policy = None
    if policy_data is not None:
        try:
            policy = fp.parse_policy(policy_data)
        except (fp.PolicyError, ValueError, UnicodeError):
            policy = None

    try:
        _diag_check_cgroups(cgroup_root)
        expected = _diag_generate(policy, cgroup_root) if policy is not None else None
        fallback = _diag_generate(fallback_policy(), cgroup_root)
        last_resort = _diag_parse(_DIAG_LAST_RESORT)
    except (OSError, FirewallError, ValueError):
        return _diag_result("unknown", "expected_rules_unavailable")

    if expected is not None and live == expected:
        return _diag_result("matching", "policy_matches", _diag_counts(expected, live))
    counts = _diag_counts(expected, live) if expected is not None else None
    if live == fallback:
        return _diag_result("fallback", "builtin_fallback", counts)
    if live == last_resort:
        return _diag_result("fallback", "last_resort_fallback", counts)
    if not live["extras"] and all(not chain["rules"] for chain in live["chains"].values()):
        return _diag_result("missing", "rules_missing", counts)
    if expected is None:
        return _diag_result("unknown", "policy_unavailable")
    if _diag_only_missing(expected, live):
        return _diag_result("missing", "rules_missing", counts)
    return _diag_result("changed", "rules_changed", counts)


def _diag_read_policy(path: str) -> bytes | None:
    try:
        fp._check_safe_path(path)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o444) == 0 or st.st_size > fp.MAX_POLICY_BYTES:
                return None
            chunks = []
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > fp.MAX_POLICY_BYTES:
                    return None
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            os.close(fd)
    except (fp.PolicyError, OSError, ValueError):
        return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="wcos_fw", description=__doc__.strip().splitlines()[0])
    ap.add_argument("--nft", help="path to the nft binary (default: search PATH, then /usr/sbin/nft)")
    ap.add_argument("--state-dir", default=os.environ.get("WCOS_FW_STATE", DEFAULT_STATE_DIR))
    ap.add_argument("--cgroup-root", default=os.environ.get("WCOS_FW_CGROUP_ROOT", DEFAULT_CGROUP_ROOT))
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("validate", "generate", "check", "apply"):
        s = sub.add_parser(name)
        s.add_argument("policy")
        if name in ("generate", "check", "apply"):
            s.add_argument("--strict-cgroups", action="store_true", help="fail instead of skipping apps whose cgroup does not exist yet")
        if name == "apply":
            s.add_argument("--fallback-on-error", action="store_true",
                           help="if POLICY is missing or invalid, load the built-in inbound-deny-only fallback and exit 3")
    for name in ("rollback", "remove", "status", "apply-fallback", "generate-fallback"):
        s = sub.add_parser(name)
        if name == "apply-fallback":
            s.add_argument("--strict-cgroups", action="store_true", help=argparse.SUPPRESS)
    s = sub.add_parser("diagnose", help="read-only comparison of loaded rules with a saved policy")
    s.add_argument("policy")
    s = sub.add_parser("app-id")
    s.add_argument("path")
    s.add_argument("--cgroup-base", default=fp.DEFAULT_CGROUP_BASE, help="slice holding the app scopes (default: wcos.slice)")
    os.umask(0o077)
    args = ap.parse_args(argv)
    if args.cmd == "diagnose":
        root = args.cgroup_root
        try:
            if (not root.strip() or "\x00" in root or _has_control_chars(root)
                    or ".." in root.replace("\\", "/").split("/")
                    or os.path.islink(root)):
                raise ValueError("invalid cgroup root")
            if args.nft is not None and (not args.nft.strip() or "\x00" in args.nft
                                         or _has_control_chars(args.nft)):
                raise ValueError("invalid nft binary")
            res = diagnose_loaded(Nft(args.nft), _diag_read_policy(args.policy), root)
        except (ValueError, OSError):
            res = _diag_result("unknown", "diagnostic_unavailable")
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
        else:
            print(f"Loaded firewall: {res['state']} ({res['reason']})")
        return 0
    if args.nft is not None:
        if (
            not args.nft.strip()
            or "\x00" in args.nft
            or _has_control_chars(args.nft)
            or ".." in args.nft.replace("\\", "/").split("/")
        ):
            print("wcos_fw: invalid --nft binary path", file=sys.stderr)
            return 2
        nft_norm = re.sub(r"^/+", "/", args.nft.replace("\\", "/"))
        if nft_norm in ("/dev", "/proc", "/sys") or nft_norm.startswith(("/dev/", "/proc/", "/sys/")):
            print(f"wcos_fw: refusing system path in --nft: {_scrub_user_path(args.nft)}", file=sys.stderr)
            return 2
        try:
            nst = os.lstat(args.nft)
        except (FileNotFoundError, NotADirectoryError):
            nst = None
        except OSError as e:
            print(f"wcos_fw: cannot inspect --nft {_scrub_user_path(args.nft)}: {_scrub_user_path(e.strerror or e)}", file=sys.stderr)
            return 2
        if nst is not None and not stat.S_ISREG(nst.st_mode) and not stat.S_ISLNK(nst.st_mode):
            print(f"wcos_fw: --nft must be a regular executable file: {_scrub_user_path(args.nft)}", file=sys.stderr)
            return 2
    if not args.cgroup_root.strip() or "\x00" in args.cgroup_root or _has_control_chars(args.cgroup_root) or ".." in args.cgroup_root.replace("\\", "/").split("/"):
        print("wcos_fw: invalid --cgroup-root path", file=sys.stderr)
        return 2
    try:
        cgst = os.lstat(args.cgroup_root)
    except (FileNotFoundError, NotADirectoryError):
        cgst = None
    except OSError as e:
        print(f"wcos_fw: cannot inspect --cgroup-root {_scrub_user_path(args.cgroup_root)}: {_scrub_user_path(e.strerror or e)}", file=sys.stderr)
        return 2
    if cgst is not None and (stat.S_ISLNK(cgst.st_mode) or not stat.S_ISDIR(cgst.st_mode)):
        print(f"wcos_fw: --cgroup-root must be a directory: {_scrub_user_path(args.cgroup_root)}", file=sys.stderr)
        return 2
    try:
        _check_safe_path(args.state_dir, "--state-dir")
        try:
            sdst = os.lstat(args.state_dir)
        except FileNotFoundError:
            sdst = None
        if sdst is not None and not stat.S_ISDIR(sdst.st_mode):
            raise FirewallError(f"--state-dir must be a directory: {_scrub_user_path(args.state_dir)}")
    except FirewallError as e:
        print(f"wcos_fw: {_scrub_user_path(e)}", file=sys.stderr)
        return 2
    nft = Nft(args.nft)
    try:
        if args.cmd == "app-id":
            return _app_id(args)
        if args.cmd == "generate-fallback":
            sys.stdout.write(fallback_script())
            return 0
        if args.cmd == "apply-fallback":
            _apply_fallback(args, nft, "requested with apply-fallback")
            return 0
        if args.cmd == "validate":
            pol = _load(args)
            print(json.dumps({"valid": True, "apps": len(pol.apps)}, allow_nan=False) if args.json else f"policy OK: {len(pol.apps)} app rule(s), outbound default {pol.outbound_default}")
            return 0
        if args.cmd in ("generate", "check", "apply"):
            if args.cmd == "apply" and args.fallback_on_error:
                pol, reason = _load_or_reason(args.policy)
                if pol is None:
                    try:
                        loaded = nft.table_text() is not None
                    except FirewallError as e:
                        print(f"wcos_fw: {_scrub_user_path(reason)}; cannot tell whether {TABLE} is loaded ({_scrub_user_path(e)}); nothing changed", file=sys.stderr)
                        return 1
                    if loaded:
                        print(f"wcos_fw: WARNING: {_scrub_user_path(reason)}; {TABLE} is already loaded, keeping the current ruleset "
                              "unchanged (the fallback is only loaded at boot, when no table exists)", file=sys.stderr)
                        return 2
                    _apply_fallback(args, nft, reason)
                    return FALLBACK_EXIT
            else:
                pol = _load(args)
            if args.cmd == "generate":
                script, skipped = generate(pol)
            else:
                script, skipped, _scopes, _slice = generate_for_root(pol, args.cgroup_root)
            if args.cmd == "apply":
                res, skipped = _apply_generated(args, nft, pol)
                print(json.dumps(res, allow_nan=False) if args.json else f"applied {res['rules']} rules to {TABLE}" + (f"; skipped {len(skipped)} app(s) with no cgroup" if skipped else ""))
                return 0
            if skipped and args.strict_cgroups:
                raise FirewallError("cgroup missing for: " + ", ".join(f"{i} ({c})" for i, c in skipped))
            for i, c in skipped:
                print(f"wcos_fw: warning: app {i}: cgroup {c} does not exist, rule skipped (re-apply after the app's cgroup is created)", file=sys.stderr)
            if args.cmd == "generate":
                sys.stdout.write(script)
                return 0
            rc, err = nft.check(script)
            if rc != 0:
                raise FirewallError(f"nft rejected the ruleset: {err[:400]}")
            print("ruleset OK (nft -c)")
            return 0
        if args.cmd == "rollback":
            res = rollback(nft, args.state_dir)
        elif args.cmd == "remove":
            res = remove_table(nft)
        else:
            res = status(nft)
            if not args.json:
                if not res["present"]:
                    print(f"{TABLE}: not loaded")
                else:
                    print(f"{'chain':8} {'packets':>10} {'bytes':>12}  rule")
                    for r in res["rules"]:
                        print(f"{r['chain']:8} {r['packets'] if r['packets'] is not None else '-':>10} {r['bytes'] if r['bytes'] is not None else '-':>12}  {r['tag']}")
                return 0
        print(json.dumps(res, allow_nan=False) if args.json or args.cmd in ("rollback", "remove") else res)
        return 0
    except (FirewallError, OSError) as e:
        print(f"wcos_fw: {_scrub_user_path(e)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
