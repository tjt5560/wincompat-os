#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""wcos-defs: install and manage signed definition sets (prototype). Client side only: no signing.

  wcos_defs.py apply  --source DIR --store DIR --keys DIR [--health-check] [--rust-verifier BIN] [--json]
  wcos_defs.py verify --source DIR --keys DIR [--json]        check signature and file hashes, install nothing
  wcos_defs.py status --store DIR --keys DIR [--json]
  wcos_defs.py rollback --store DIR --keys DIR [--json]

Exit codes: 0 success; 2 any failure (fail closed, one line on stderr: "wcos-defs: <code>: <message>").
Project-owner decision 2026-12-14 (fail-closed): every error exits 2. See docs/security/DEFINITIONS_UPDATE.md.

--rust-verifier BIN (optional): also ask the Rust wcos-verify binary (absolute path) for a verdict on the staged
set. Python stays the default and the reference; the update is installed only if both accept and agree. A missing
or failing binary, or any disagreement, rejects the update (codes verifier_unavailable, verifier_disagree).
"""
import argparse
import json
import os
import re
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import definitions as d  # noqa: E402

DEFAULT_KEYS = "/usr/lib/wcos/security/keys"  # read-only, verified /usr (moved from /etc, Dec 15, 2026)
_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")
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


def _check_safe_path(path: str, label: str = "path") -> str:
    if (
        not isinstance(path, str)
        or not path.strip()
        or "\x00" in path
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path)
    ):
        raise d.DefinitionsError("invalid_path", f"invalid {label}: empty, whitespace-only, NUL, or control character")
    if ".." in path.replace("\\", "/").split("/"):
        raise d.DefinitionsError("invalid_path", f"refusing '..' traversal in {label}: {_scrub_user_path(path)}")
    slash_norm = re.sub(r"^/+", "/", path) if path.startswith("/") else path
    absp = os.path.abspath(path)
    for cand in (slash_norm, os.path.normpath(absp), os.path.realpath(absp)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise d.DefinitionsError("invalid_path", f"refusing system path in {label}: {_scrub_user_path(cand)}")
    parts = [p for p in absp.split(os.sep) if p]
    cur = os.sep if absp.startswith(os.sep) else ""
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part) if cur else part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(st.st_mode):
            raise d.DefinitionsError("invalid_path", f"refusing symlink component in {label}: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise d.DefinitionsError("invalid_path", f"refusing special file in {label}: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise d.DefinitionsError("invalid_path", f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}")
    return absp


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="wcos-defs", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("apply", "verify", "status", "rollback"):
        p = sub.add_parser(name)
        p.add_argument("--keys", default=DEFAULT_KEYS, help="directory of trusted <key_id>.pub files")
        p.add_argument("--json", action="store_true")
        if name in ("apply", "verify"):
            p.add_argument("--source", required=True)
        if name != "verify":
            p.add_argument("--store", required=True)
        if name == "apply":
            p.add_argument("--health-check", action="store_true",
                           help="start the sandboxed engine on the new set; roll back automatically if it fails")
            p.add_argument("--rust-verifier", metavar="BIN",
                           help="absolute path of wcos-verify; both verifiers must accept (fail closed)")
    os.umask(0o077)
    a = ap.parse_args(argv)
    try:
        keys_dir = _check_safe_path(a.keys, "--keys")
        source_dir = _check_safe_path(a.source, "--source") if hasattr(a, "source") else None
        store_dir = _check_safe_path(a.store, "--store") if hasattr(a, "store") else None
        rv = getattr(a, "rust_verifier", None)
        if rv is not None:
            rv = _check_safe_path(rv, "--rust-verifier")
            if os.path.isdir(rv):
                raise d.DefinitionsError("invalid_path", "refusing directory for --rust-verifier")
        keys = d.load_keys(keys_dir)
        if a.cmd == "verify":
            m = d.verify_set(source_dir, keys)
            out = {"valid": True, "sequence": m["sequence"], "version": m["version"], "expires": m["expires"],
                   "files": len(m["files"])}
        else:
            store = d.DefinitionStore(store_dir, keys, health_check=d.engine_health_check if getattr(a, "health_check", False) else None,
                                      rust_verifier=d.RustVerifier(rv, keys_dir) if rv is not None else None)
            if a.cmd == "apply":
                out = store.apply(source_dir)
            elif a.cmd == "rollback":
                out = store.rollback("manual")
            else:
                out = store.status()
    except d.DefinitionsError as e:
        print(f"wcos-defs: {e.code}: {_scrub_user_path(e)}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"wcos-defs: io: {_scrub_user_path(e.strerror or e)}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(out, indent=2, sort_keys=True, allow_nan=False))
    else:
        print(" ".join(f"{k}={v}" for k, v in out.items() if not isinstance(v, (dict, list))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
