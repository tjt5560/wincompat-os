#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""wcos-scan prototype (M0): on-demand scanner for the WCOS built-in security suite.

Engines: YARA rules (if the `yara` Python module is installed) + a SHA-256 block list.
PE files get basic header info (machine, section count) attached to the verdict.

  wcos_scan.py scan PATH [PATH...] [--quarantine] [--store DIR] [--json] [--rules FILE] [--hashes FILE]
  wcos_scan.py quarantine list|restore|delete [--store DIR] [ID] [--to PATH] [--overwrite]

Archives (zip, 7z, cab, uncompressed POSIX tar, gzip, xz, bzip2) are unpacked in memory under hard limits (see archive_scan.py) and every
member is scanned, including nested archives. An archive that cannot be scanned completely gets the
verdict "unscannable" with a reason_code; it is never reported clean.

Exit codes: 0 = nothing detected and everything scanned, 1 = detections found,
2 = usage or runtime error, 3 = nothing detected but at least one file was unscannable
(archive over a limit, encrypted, unsupported or corrupt). The JSON format is in VERDICT_FORMAT.md.
"""
from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import re
import stat
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import archive_scan as ascan  # noqa: E402
import quarantine as qmod  # noqa: E402

try:
    import yara  # type: ignore
except ImportError:  # hash engine still works without YARA
    yara = None

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_RULES = os.path.join(HERE, "rules", "wcos-test.yar")
DEFAULT_HASHES = os.path.join(HERE, "rules", "hashes.json")
DEFAULT_STORE = os.path.join(os.environ.get("XDG_STATE_HOME", os.path.expanduser("~/.local/state")),
                             "wcos-sec", "quarantine")
MAX_FILE_SIZE = 512 * 1024 * 1024

PE_MACHINES = {0x014C: "i386", 0x8664: "x86-64", 0xAA64: "arm64"}


class RuleError(Exception):
    """A rule or hash file is missing, malformed or unusable. The scan must not proceed on a
    silently weakened rule set, so callers report it and exit 2 (never 1, which means 'detections')."""


HEX64 = set("0123456789abcdef")


# Firm cap on the hash list file, about 300,000 entries. It leaves 8 MiB for rules inside the 32 MiB that
# offline_bundle.py unpacks. A larger list is refused, never cut short.
MAX_HASH_LIST_BYTES = 24 * 1024 * 1024
_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")
_MAX_RULE_FILE_BYTES = 16 * 1024 * 1024
_USER_PATH_RE = re.compile(
    r"(?:/(?:home|Users|run/media|media|mnt)/[^/\s\'\"\):,\]]+"
    r"|(?:(?<=file://localhost)|(?<![A-Za-z0-9_.-]))/root(?:[/\\][^/\s\'\"\):,\]]*)?(?![A-Za-z0-9_-]))",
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


def _no_dup_keys(pairs: list) -> dict:
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key {k!r}")
        out[k] = v
    return out


def _reject_constant(token: str):
    raise ValueError(f"non-finite JSON constant not allowed: {token!r}")


def _check_safe_path(path: str, label: str = "path", *, check_final_symlink: bool = False) -> str:
    if not isinstance(path, str) or not path.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        raise RuleError(f"invalid {label}: empty, whitespace-only, or control character")
    if ".." in path.replace("\\", "/").split("/"):
        raise RuleError(f"refusing '..' traversal in {label}: {_scrub_user_path(path)}")
    absp = os.path.abspath(path)
    for cand in (os.path.normpath(absp), os.path.realpath(absp)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise RuleError(f"refusing system path in {label}: {_scrub_user_path(cand)}")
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
            raise RuleError(f"refusing symlink component in {label}: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise RuleError(f"refusing special file component in {label}: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise RuleError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}")
    return absp


def load_hashes(path: str, required: bool = False) -> dict:
    """Strict loader for the SHA-256 block list. Returns {sha256: name}; raises RuleError."""
    if not path:
        if required:
            raise RuleError(f"hash list not found: {path}")
        return {}
    safe = _check_safe_path(path, "hash list", check_final_symlink=True)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(safe, flags)
    except FileNotFoundError:
        if required:
            raise RuleError(f"hash list not found: {_scrub_user_path(path)}") from None
        return {}
    except OSError as e:
        raise RuleError(f"cannot read hash list {_scrub_user_path(path)}: {_scrub_user_path(e)}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuleError(f"hash list is not a regular file: {_scrub_user_path(path)}")
        if (st.st_mode & 0o444) == 0:
            raise RuleError(f"cannot read hash list {_scrub_user_path(path)}: permission denied")
        with os.fdopen(fd, "rb") as f:
            fd = -1
            raw = f.read(MAX_HASH_LIST_BYTES + 1)
    except RuleError:
        if fd >= 0:
            os.close(fd)
        raise
    except OSError as e:
        if fd >= 0:
            os.close(fd)
        raise RuleError(f"cannot read hash list {_scrub_user_path(path)}: {_scrub_user_path(e)}") from None
    try:
        if len(raw) > MAX_HASH_LIST_BYTES:
            raise RuleError(f"hash list too large: {_scrub_user_path(path)} (limit {MAX_HASH_LIST_BYTES >> 20} MiB)")
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup_keys, parse_constant=_reject_constant)
    except (OSError, ValueError) as e:  # ValueError covers JSONDecodeError and UnicodeDecodeError
        raise RuleError(f"cannot read hash list {_scrub_user_path(path)}: {_scrub_user_path(e)}") from None
    except RecursionError:
        raise RuleError(f"hash list {_scrub_user_path(path)} is nested too deeply") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("sha256", {}), dict):
        raise RuleError(f"hash list {_scrub_user_path(path)}: expected an object with a 'sha256' object")
    out = {}
    for k, v in doc.get("sha256", {}).items():
        key = k.lower()
        if len(key) != 64 or not set(key) <= HEX64 or not isinstance(v, str) or not v:
            raise RuleError(f"hash list {_scrub_user_path(path)}: bad entry {k[:70]!r}")
        out[key] = v
    return out


def compile_rules(paths: list, explicit: bool = False):
    """Compile YARA rules. Fails closed (RuleError) instead of silently scanning with less than was
    asked for: a missing path, a directory without rule files, or explicit --rules without YARA."""
    files = {}
    _rflags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )

    def _verify_rule_regular(fp: str) -> None:
        try:
            rfd = os.open(fp, _rflags)
        except OSError as e:
            raise RuleError(f"cannot open rule file {_scrub_user_path(fp)}: {_scrub_user_path(e.strerror or e)}") from None
        try:
            st = os.fstat(rfd)
            if not stat.S_ISREG(st.st_mode):
                raise RuleError(f"rule entry is not a regular file: {_scrub_user_path(fp)}")
            if (st.st_mode & 0o444) == 0:
                raise RuleError(f"cannot read rule file {_scrub_user_path(fp)}: permission denied")
            if st.st_size > _MAX_RULE_FILE_BYTES:
                raise RuleError(f"rule file too large: {_scrub_user_path(fp)} (limit {_MAX_RULE_FILE_BYTES >> 20} MiB)")
        except OSError as e:
            raise RuleError(f"cannot stat rule file {_scrub_user_path(fp)}: {_scrub_user_path(e.strerror or e)}") from None
        finally:
            os.close(rfd)

    for p in paths:
        safe = _check_safe_path(p, "rules", check_final_symlink=True)
        if os.path.isdir(safe):
            try:
                entries = sorted(os.listdir(safe))
            except OSError as e:
                raise RuleError(f"cannot list rules directory {_scrub_user_path(p)}: {_scrub_user_path(e.strerror or e)}") from None
            found = [n for n in entries if n.endswith((".yar", ".yara"))]
            if not found:
                raise RuleError(f"no .yar/.yara rule files in {_scrub_user_path(p)}")
            for n in found:
                fp = _check_safe_path(os.path.join(safe, n), "rule file", check_final_symlink=True)
                _verify_rule_regular(fp)
                files[n] = fp
        elif os.path.isfile(safe):
            _verify_rule_regular(safe)
            files[os.path.basename(safe)] = safe
        else:
            raise RuleError(f"rule file or directory not found: {_scrub_user_path(p)}")
    if yara is None:
        if explicit:
            raise RuleError("rules were requested but the yara module is not installed")
        return None
    try:
        # includes=False: an included file could lie outside the signed definition set
        return yara.compile(filepaths=files, includes=False) if files else None
    except (yara.Error, OSError, ValueError) as e:  # yara.SyntaxError is a subclass of yara.Error
        raise RuleError(f"cannot compile rules: {_scrub_user_path(e)}") from None


MAX_COMPILED_RULES_BYTES = 128 << 20  # 128 MiB cap per PRECOMPILED_RULES_DESIGN.md


def load_compiled_rules_fd(fd: int, expected_rule_count: int | None = None):
    """Load precompiled YARA rules from an already-open, verified regular fd (such as a sealed memfd).

    Fails closed (raises RuleError) on missing yara module, non-regular or oversized fd,
    corrupt/ABI-mismatched bytes, or unexpected rule count. Never closes caller's fd.
    """
    if yara is None:
        raise RuleError("precompiled rules requested but the yara module is not installed")
    if type(fd) is not int or fd < 0:
        raise RuleError("invalid compiled rules file descriptor")
    if expected_rule_count is not None and (type(expected_rule_count) is not int or expected_rule_count < 0):
        raise RuleError("invalid expected_rule_count")
    try:
        st = os.fstat(fd)
    except OSError as e:
        raise RuleError(f"cannot stat compiled rules fd: {e.strerror or e}") from None
    if not stat.S_ISREG(st.st_mode):
        raise RuleError("compiled rules fd is not a regular file")
    if st.st_size <= 0 or st.st_size > MAX_COMPILED_RULES_BYTES:
        raise RuleError(f"compiled rules size out of bounds ({st.st_size} bytes)")
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        dup_fd = os.dup(fd)
    except OSError as e:
        raise RuleError(f"cannot prepare compiled rules fd: {e.strerror or e}") from None
    try:
        with os.fdopen(dup_fd, "rb") as f:
            rules = yara.load(file=f)
    except (yara.Error, OSError, ValueError) as e:
        raise RuleError(f"cannot load compiled rules: {e}") from None
    if expected_rule_count is not None:
        try:
            actual = sum(1 for _ in rules)
        except (yara.Error, TypeError, ValueError) as e:
            raise RuleError(f"cannot count compiled rules: {e}") from None
        if actual != expected_rule_count:
            raise RuleError(f"compiled rule count mismatch: got {actual}, expected {expected_rule_count}")
    return rules


def load_rules(paths: list, explicit: bool = False,
               compiled_fd: int | None = None,
               expected_rule_count: int | None = None) -> tuple:
    """Load precompiled rules from compiled_fd if given, falling back fail-closed to source compile.

    Returns (rules, source, fallback_reason) where source is 'compiled', 'source', or 'none'.
    If both compiled loading and source compilation fail, raises RuleError.
    """
    fallback_reason = None
    if compiled_fd is not None:
        try:
            rules = load_compiled_rules_fd(compiled_fd, expected_rule_count=expected_rule_count)
            return rules, "compiled", None
        except RuleError as e:
            fallback_reason = str(e)
    rules = compile_rules(paths, explicit=explicit)
    return rules, ("source" if rules is not None else "none"), fallback_reason


def pe_info(data: bytes) -> dict | None:
    """Minimal PE header read: returns None if not a PE file."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    (lfanew,) = struct.unpack_from("<I", data, 0x3C)
    if lfanew + 24 > len(data) or data[lfanew:lfanew + 4] != b"PE\0\0":
        return None
    machine, nsections = struct.unpack_from("<HH", data, lfanew + 4)
    return {"machine": PE_MACHINES.get(machine, hex(machine)), "sections": nsections}


def iter_files(paths: list, store: str):
    store_real = os.path.realpath(store)
    for p in paths:
        if os.path.islink(p):
            continue
        if os.path.isfile(p):
            yield p
        elif os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if os.path.realpath(os.path.join(root, d)) != store_real]
                for n in files:
                    fp = os.path.join(root, n)
                    if not os.path.islink(fp):
                        yield fp
        else:
            raise FileNotFoundError(p)


def detect_blob(data: bytes, rules, hashes: dict) -> list:
    """Hash + rule scan of an in-memory blob (used for archive members)."""
    out = []
    digest = hashlib.sha256(data).hexdigest()
    if digest in hashes:
        out.append({"engine": "sha256", "name": hashes[digest]})
    if rules is not None:
        try:
            out += [{"engine": "yara", "name": m.rule} for m in rules.match(data=data, timeout=30)]
        except yara.Error as e:
            raise ascan.ScanBlobError(f"rule engine: {e}") from None
    return out


def scan_archive_result(res: dict, data: bytes, rules, hashes: dict, limits) -> set:
    """Adds the archive result to res. Returns the NOT_INSPECTED formats found among the members."""
    ar = ascan.scan_archive(data, lambda b: detect_blob(b, rules, hashes), limits)
    if ar is None:                               # not an archive, and none inside it
        return set()
    res["archive"] = {k: ar[k] for k in ("format", "members", "expanded_bytes", "max_depth")}
    if ar["embedded"]:
        res["archive"]["embedded"] = ar["embedded"]
    for d in ar["detections"]:
        res["detections"].append({"engine": d["engine"], "name": d["name"], "member": d["member"]})
    if ar["problems"]:
        res["archive"]["problems"] = ar["problems"]
    return ar["not_inspected"]


def scan_file(path: str, rules, hashes: dict, limits=None) -> dict:
    t0 = time.monotonic()
    res = {"path": path, "verdict": "clean", "detections": [], "sha256": None}
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY)
    except OSError as e:
        if getattr(e, "errno", None) == errno.ELOOP:
            res["verdict"] = "skipped"
            res["reason"] = "symlink"
            return res
        res["verdict"] = "error"
        res["reason"] = _scrub_user_path(e)
        return res
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            res["verdict"] = "skipped"
            res["reason"] = "not a regular file"
            os.close(fd)
            return res
        if (st.st_mode & 0o444) == 0:
            res["verdict"] = "error"
            res["reason"] = "permission denied (unreadable file)"
            os.close(fd)
            return res
        if st.st_size > MAX_FILE_SIZE:
            res["verdict"] = "skipped"
            res["reason"] = "larger than size limit"
            os.close(fd)
            return res
    except OSError as e:
        os.close(fd)
        res["verdict"] = "error"
        res["reason"] = _scrub_user_path(e)
        return res
    try:
        with os.fdopen(fd, "rb") as f:
            data = f.read(MAX_FILE_SIZE + 1)
    except OSError as e:
        res["verdict"] = "error"
        res["reason"] = _scrub_user_path(e)
        return res
    if len(data) > MAX_FILE_SIZE:
        res["verdict"] = "skipped"
        res["reason"] = "larger than size limit"
        return res
    return scan_data(res, data, t0, rules, hashes, limits)


def scan_data(res: dict, data: bytes, t0: float, rules, hashes: dict, limits=None) -> dict:
    """Scan bytes already read. Shared by the CLI (scan_file) and the sandboxed engine worker, which
    receives a file descriptor and never opens paths itself."""
    digest = hashlib.sha256(data).hexdigest()
    res["sha256"] = digest
    res["size"] = len(data)
    pe = pe_info(data)
    if pe:
        res["pe"] = pe
    if digest in hashes:
        res["detections"].append({"engine": "sha256", "name": hashes[digest]})
    if rules is not None:
        try:
            for m in rules.match(data=data, timeout=30):
                res["detections"].append({"engine": "yara", "name": m.rule})
        except yara.Error as e:  # e.g. scan timeout: report, never crash the whole scan
            res["verdict"] = "error"
            res["reason"] = f"rule engine: {e}"
            return res
    unopened = ascan.recognise_unopened(data)
    if ascan.detect_format(data) == "tar":
        unopened.discard("tar")
    elif ascan.detect_format(data) == "gzip":
        unopened.discard("gzip")
    elif ascan.detect_format(data) == "xz":
        unopened.discard("xz")
    unopened |= scan_archive_result(res, data, rules, hashes, limits)
    if res["detections"]:
        res["verdict"] = "malicious"
    elif res.get("archive", {}).get("problems"):
        # fail closed: an archive we could not fully inspect is not clean
        first = res["archive"]["problems"][0]
        res["verdict"] = "unscannable"
        res["reason_code"] = first["code"]
        res["reason"] = first["reason"]
    elif unopened:                               # still clean, but say what we couldn't look inside (DN-0004)
        res["not_inspected"] = [f for f in ascan.NOT_INSPECTED if f in unopened]
    res["ms"] = round((time.monotonic() - t0) * 1000, 2)
    return res


def _prepare_cli_receipts(a) -> bool:
    receipts = getattr(a, "receipts_store", None)
    if receipts is None:
        return True
    try:
        if a.cmd == "scan" and not a.quarantine:
            raise RuleError("--receipts-store requires scan --quarantine")
        if a.cmd == "quarantine" and a.action not in ("restore", "delete"):
            raise RuleError("--receipts-store is only supported for quarantine restore or delete")
        protected = [("--store", a.store), ("scanner files", HERE),
                     ("scanner files", os.path.realpath(HERE)),
                     ("scanner files", DEFAULT_RULES), ("scanner files", DEFAULT_HASHES)]
        if a.cmd == "scan":
            protected.extend(("--rules", rp) for rp in (a.rules or ()))
            for label in ("hashes", "definitions", "keys"):
                protected.append(("--" + label, getattr(a, label, None)))
            protected.extend(("scan input", fp) for fp in a.paths)
        elif a.action == "restore":
            protected.append(("--to", a.to))
        _check_safe_path(a.store, "--store")
        a.receipts_store = qmod.check_cli_receipts_store(receipts, a.store, protected)
    except (RuleError, qmod.QuarantineError, OSError, ValueError) as e:
        print(f"wcos-scan: {_scrub_user_path(e)}", file=sys.stderr)
        return False
    return True


def cmd_scan(a) -> int:
    if not _prepare_cli_receipts(a):
        return 2
    receipts = getattr(a, "receipts_store", None)
    if getattr(a, "definitions", None):          # signed definition set: re-verified on every use
        import definitions as defs
        if a.rules or a.hashes:
            print("wcos-scan: --definitions cannot be combined with --rules or --hashes", file=sys.stderr)
            return 2
        try:
            act = defs.DefinitionStore(a.definitions, defs.load_keys(a.keys)).active()
        except defs.DefinitionsError as e:
            print(f"wcos-scan: definitions: {e.code}: {_scrub_user_path(e)}", file=sys.stderr)
            return 2
        if act["fell_back"]:
            print("wcos-scan: warning: the active definition set failed verification; using the previous one",
                  file=sys.stderr)
        if act["stale"]:
            print(f"wcos-scan: warning: definitions expired at {act['manifest']['expires']}", file=sys.stderr)
        a.rules, a.hashes = act["rules"], act["hashes"]
    try:
        rules = compile_rules(a.rules or [DEFAULT_RULES], explicit=bool(a.rules))
        hashes = load_hashes(a.hashes or DEFAULT_HASHES, required=True)
        if a.quarantine:
            qmod.ensure_store(a.store)   # an unusable store is a setup error (exit 2), found before any scanning
    except RuleError as e:
        print(f"wcos-scan: {_scrub_user_path(e)}", file=sys.stderr)
        return 2
    except (qmod.QuarantineError, OSError, ValueError) as e:
        print(f"wcos-scan: {_scrub_user_path(e)}", file=sys.stderr)
        return 2
    engines = (["yara"] if rules is not None else []) + (["sha256"] if hashes else [])
    if not engines:
        print("wcos-scan: no detection engine available (install python3-yara or provide --hashes)",
              file=sys.stderr)
        return 2
    results, detected = [], 0
    limits = ascan.Limits()
    for opt, attr, mult in (("max_archive_depth", "max_depth", 1), ("max_archive_members", "max_members", 1),
                            ("max_archive_expanded_mb", "max_total_expanded", 1 << 20),
                            ("max_archive_ratio", "max_ratio", 1), ("max_archive_seconds", "max_seconds", 1)):
        val = getattr(a, opt, None)
        if val is not None:
            if val != val or val == float("inf") or val == float("-inf") or val <= 0:
                print(f"wcos-scan: --{opt.replace('_', '-')} must be a positive finite number", file=sys.stderr)
                return 2
            setattr(limits, attr, val * mult)
    t0 = time.monotonic()
    try:
        files = list(iter_files(a.paths, a.store))
    except FileNotFoundError as e:
        print(f"wcos-scan: no such file or directory: {_scrub_user_path(e)}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"wcos-scan: cannot access target path: {_scrub_user_path(e)}", file=sys.stderr)
        return 2
    for fp in files:
        r = scan_file(fp, rules, hashes, limits)
        if r["verdict"] == "malicious":
            detected += 1
            if a.quarantine:
                try:
                    if receipts is None:
                        meta = qmod.quarantine_file(fp, a.store, r["detections"], expect_sha256=r["sha256"])
                    else:
                        meta = qmod.quarantine_file(fp, a.store, r["detections"], expect_sha256=r["sha256"],
                                                    receipts_store=receipts)
                    r["quarantined_as"] = meta["id"]
                except qmod.QuarantineError as e:
                    r["quarantine_error"] = str(e)
        results.append(r)
    unscannable = sum(1 for r in results if r["verdict"] == "unscannable")
    summary = {"files_scanned": len(results), "detected": detected, "unscannable": unscannable,
               "engines": engines,
               "yara_available": yara is not None, "seconds": round(time.monotonic() - t0, 3)}
    if a.json:
        print(json.dumps({"schema_version": 1, "summary": summary, "results": results}, indent=2, allow_nan=False))
    else:
        print(f"wcos-scan prototype: engines={'+'.join(engines)}")
        for r in results:
            if r["verdict"] == "malicious":
                names = ", ".join(f"{d['name']} [{d['engine']}]" + (f" in {d['member']}" if "member" in d else "")
                                 for d in r["detections"])
                extra = f" -> quarantined as {r['quarantined_as']}" if "quarantined_as" in r else ""
                pe = f" (PE {r['pe']['machine']}, {r['pe']['sections']} sections)" if "pe" in r else ""
                print(f"DETECTED  {r['path']}{pe}: {names}{extra}")
                if "quarantine_error" in r:
                    print(f"QUARANTINE FAILED  {r['path']}: {r['quarantine_error']}")
            elif r["verdict"] in ("error", "skipped", "unscannable"):
                code = f" [{r['reason_code']}]" if "reason_code" in r else ""
                print(f"{r['verdict'].upper():9} {r['path']}:{code} {r.get('reason', '')}")
            elif a.verbose:
                print(f"clean     {r['path']}")
        extra = f", {unscannable} unscannable" if unscannable else ""
        print(f"scanned {summary['files_scanned']} files, {detected} detected{extra}, {summary['seconds']} s")
    return exit_code(results)


def exit_code(results) -> int:
    """Project-owner decision 2026-12-14 (fail-closed): a per-file error verdict or a failed quarantine means the scan
    did not do what was asked, so it exits 2 even if something was also detected."""
    if any(r["verdict"] == "error" or "quarantine_error" in r for r in results):
        return 2
    if any(r["verdict"] == "malicious" for r in results):
        return 1
    return 3 if any(r["verdict"] == "unscannable" for r in results) else 0


def cmd_quarantine(a) -> int:
    if not _prepare_cli_receipts(a):
        return 2
    receipts = getattr(a, "receipts_store", None)
    try:
        if a.action == "list":
            items = qmod.list_quarantine(a.store)
            if a.json:
                print(json.dumps(items, indent=2, allow_nan=False))
            else:
                for m in items:
                    names = ", ".join(str(d.get("name", "?")) for d in m["detections"])
                    flag = "  [CORRUPT RECORD]" if m.get("corrupt") else ""
                    print(f"{m['id']}  {m['original_path']}  {m['size']} B  {names}{flag}")
                print(f"{len(items)} item(s) in {a.store}")
        elif a.action == "restore":
            if not a.id:
                print("restore needs an ID", file=sys.stderr)
                return 2
            if receipts is None:
                restored = qmod.restore_file(a.store, a.id, a.to, a.overwrite)
            else:
                restored = qmod.restore_file(a.store, a.id, a.to, a.overwrite, receipts_store=receipts)
            print("restored", restored)
        elif a.action == "delete":
            if not a.id:
                print("delete needs an ID", file=sys.stderr)
                return 2
            if receipts is None:
                qmod.delete_file(a.store, a.id)
            else:
                qmod.delete_file(a.store, a.id, receipts_store=receipts)
            print("deleted", a.id)
    except (qmod.QuarantineError, OSError, ValueError, RecursionError) as e:
        print(f"quarantine: {_scrub_user_path(e)}", file=sys.stderr)
        return 2
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="wcos-scan", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan files or directories")
    s.add_argument("paths", nargs="+")
    s.add_argument("--quarantine", action="store_true", help="move detected files to quarantine")
    s.add_argument("--store", default=DEFAULT_STORE)
    s.add_argument("--rules", action="append", help="YARA rule file or directory (repeatable)")
    s.add_argument("--hashes", help="SHA-256 block list (JSON)")
    s.add_argument("--json", action="store_true")
    s.add_argument("--definitions", metavar="STORE", help="use the active signed definition set in STORE (see wcos_defs.py)")
    s.add_argument("--keys", default="/usr/lib/wcos/security/keys", help="trusted definition-signing keys (with --definitions)")
    s.add_argument("-v", "--verbose", action="store_true")
    s.add_argument("--max-archive-depth", type=int, metavar="N", help="nested archive levels (default 3)")
    s.add_argument("--max-archive-members", type=int, metavar="N", help="members per top-level archive (default 10000)")
    s.add_argument("--max-archive-expanded-mb", type=int, metavar="MB", help="total expanded size (default 256)")
    s.add_argument("--max-archive-ratio", type=int, metavar="N", help="expanded:compressed ratio (default 200)")
    s.add_argument("--max-archive-seconds", type=float, metavar="S", help="time budget per file (default 60)")
    q = sub.add_parser("quarantine", help="manage quarantined files")
    q.add_argument("action", choices=["list", "restore", "delete"])
    q.add_argument("id", nargs="?")
    q.add_argument("--store", default=DEFAULT_STORE)
    q.add_argument("--to", help="restore to this path instead of the original")
    q.add_argument("--overwrite", action="store_true")
    q.add_argument("--json", action="store_true")
    for parser in (s, q):
        parser.add_argument("--receipts-store", metavar="PATH", default=None,
                            help="write optional redacted receipts to this absolute path "
                                 "(scan --quarantine, quarantine restore or delete; disabled by default)")
    os.umask(0o077)
    a = ap.parse_args(argv)
    return cmd_scan(a) if a.cmd == "scan" else cmd_quarantine(a)


if __name__ == "__main__":
    sys.exit(main())
