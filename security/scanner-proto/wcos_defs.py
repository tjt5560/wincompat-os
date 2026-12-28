#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""wcos-defs: install and manage signed definition sets (prototype). Client side only: no signing.

  wcos_defs.py apply  --source DIR --store DIR --keys DIR [--health-check] [--rust-verifier BIN] [--json]
  wcos_defs.py verify --source DIR --keys DIR [--json]        check signature and file hashes, install nothing
  wcos_defs.py status --store DIR --keys DIR [--json]
  wcos_defs.py rollback --store DIR --keys DIR [--json]
  wcos_defs.py pack-status --store DIR --keys DIR --compiled-pack-dir DIR [--skip-record FILE] [--json]

Exit codes: 0 success; 2 any failure (fail closed, one line on stderr: "wcos-defs: <code>: <message>").
Project-owner decision 2026-12-14 (fail-closed): every error exits 2. See docs/security/DEFINITIONS_UPDATE.md.

--rust-verifier BIN (optional): also ask the Rust wcos-verify binary (absolute path) for a verdict on the staged
set. Python stays the default and the reference; the update is installed only if both accept and agree. A missing
or failing binary, or any disagreement, rejects the update (codes verifier_unavailable, verifier_disagree).
"""
import argparse
import hashlib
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



def _verify_rules_bin_readonly(pack_dir: str, expected_size: int, expected_sha256: str, pr) -> str | None:
    """Verify rules.bin size and SHA-256 read-only without memfd or YARA loading.

    Returns None when valid, or a short reason code when missing/invalid.
    """
    dfd = pr._open_dir_nofollow(pack_dir)
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
        try:
            rfd = os.open("rules.bin", flags, dir_fd=dfd)
        except FileNotFoundError:
            return "rules_missing"
        except OSError:
            return "rules_unreadable"
    finally:
        os.close(dfd)

    try:
        st = os.fstat(rfd)
        if not stat.S_ISREG(st.st_mode):
            return "rules_not_regular"
        if st.st_size > pr.MAX_PACK_RULES_BYTES:
            return "rules_size_limit"
        if st.st_size != expected_size:
            return "rules_size_mismatch"
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(rfd, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > pr.MAX_PACK_RULES_BYTES or total > expected_size:
                return "rules_size_mismatch"
            h.update(chunk)
        if total != expected_size:
            return "rules_size_mismatch"
        if h.hexdigest() != expected_sha256:
            return "rules_sha256_mismatch"
        return None
    except OSError:
        return "rules_unreadable"
    finally:
        os.close(rfd)


def inspect_pack_status(
    store_dir: str,
    keys_dir: str,
    compiled_pack_dir: str,
    *,
    skip_record: str | None = None,
    expected_yara_build: str | None = None,
) -> dict:
    """Inspect an optional precompiled YARA rule pack read-only against the active definition slot.

    Never writes to the store, pack directory, or skip record, and never calls yara.load().
    """
    import precompiled_rules as pr

    keys_path = _check_safe_path(keys_dir, "--keys")
    store_path = _check_safe_path(store_dir, "--store")
    pack_path = _check_safe_path(compiled_pack_dir, "--compiled-pack-dir")
    skip_path = None
    if skip_record is not None:
        skip_path = _check_safe_path(skip_record, "--skip-record")
        if os.path.isdir(skip_path):
            raise d.DefinitionsError("invalid_path", "refusing directory for --skip-record")

    keys = d.load_keys(keys_path)
    store = d.DefinitionStore(store_path, keys)
    state = store.load_state()
    active_slot = state.get("active")
    if not active_slot:
        raise d.DefinitionsError("no_definitions", "no active definition slot")
    manifest = store._try_slot(active_slot)
    if manifest is None:
        raise d.DefinitionsError("no_definitions", f"active definition slot {active_slot!r} failed verification")
    slot_dir = store.slot_path(active_slot)
    manifest_bytes = d.read_exact(slot_dir, "manifest.json", limit=d.MAX_MANIFEST)
    active_defs_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

    local_yara_build = expected_yara_build
    if local_yara_build is None:
        try:
            local_yara_build = pr.current_yara_build()
        except pr.PrecompiledRulesError:
            local_yara_build = None

    base = {
        "schema": "wcos.defs.pack_status.v1",
        "status": "absent",
        "reason": "pack_absent",
        "active_slot": active_slot,
        "active_sequence": manifest["sequence"],
        "active_version": manifest["version"],
        "active_definitions_sha256": active_defs_sha256,
        "local_yara_build": local_yara_build,
        "pack_yara_build": None,
        "yara_build_match": None,
        "rule_count": None,
        "pack_sha256": None,
        "pack_size": None,
        "skip_record_checked": skip_path is not None,
        "skipped": False,
    }

    if not os.path.lexists(pack_path):
        return base
    try:
        st_dir = os.lstat(pack_path)
    except OSError:
        base.update(status="invalid", reason="io")
        return base
    if not stat.S_ISDIR(st_dir.st_mode):
        base.update(status="invalid", reason="not_a_directory")
        return base

    present = [name for name in ("pack.json", "pack.sig", "rules.bin") if os.path.lexists(os.path.join(pack_path, name))]
    if not present:
        return base

    # Verify signature and metadata strictly via precompiled_rules.py
    meta = None
    try:
        meta = pr.verify_pack_metadata(
            pack_path,
            keys,
            active_defs_sha256,
            expected_yara_build=local_yara_build,
        )
    except pr.PrecompiledRulesError as e:
        if e.code in ("mismatch", "build_mismatch"):
            # pack.json + pack.sig already passed Ed25519 signature verification before these checks.
            try:
                dfd = pr._open_dir_nofollow(pack_path)
                try:
                    raw_meta = pr._read_regular_at(dfd, "pack.json", pr.MAX_PACK_META_BYTES)
                finally:
                    os.close(dfd)
                parsed = pr._parse_pack_json(raw_meta)
                yb_match = (parsed["yara_build"] == local_yara_build) if local_yara_build is not None else False
                base.update(
                    status="mismatch",
                    reason="definitions_mismatch" if e.code == "mismatch" else "yara_build_mismatch",
                    pack_yara_build=parsed["yara_build"],
                    yara_build_match=yb_match,
                    rule_count=parsed["rule_count"],
                    pack_sha256=parsed["sha256"],
                    pack_size=parsed["size"],
                )
                return base
            except pr.PrecompiledRulesError:
                base.update(status="invalid", reason="bad_pack")
                return base
        base.update(status="invalid", reason=e.code)
        return base

    base.update(
        pack_yara_build=meta["yara_build"],
        yara_build_match=True,
        rule_count=meta["rule_count"],
        pack_sha256=meta["sha256"],
        pack_size=meta["size"],
    )

    rules_err = _verify_rules_bin_readonly(pack_path, meta["size"], meta["sha256"], pr)
    if rules_err is not None:
        base.update(status="invalid", reason=rules_err)
        return base

    if skip_path is not None:
        guard = pr.BadPackGuard(skip_path)
        if guard.is_skipped(meta["sha256"], active_defs_sha256, local_yara_build or meta["yara_build"]):
            base.update(status="skipped", reason="bad_pack_skipped", skipped=True)
            return base

    base.update(status="valid", reason="ok")
    return base


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="wcos-defs", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("apply", "verify", "status", "rollback", "pack-status"):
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
        if name == "pack-status":
            p.add_argument("--compiled-pack-dir", required=True, metavar="DIR",
                           help="directory holding optional signed compiled YARA pack (pack.json, pack.sig, rules.bin)")
            p.add_argument("--skip-record", metavar="FILE",
                           help="optional persistent bad-pack skip record path to inspect read-only")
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
        elif a.cmd == "pack-status":
            out = inspect_pack_status(
                store_dir,
                keys_dir,
                a.compiled_pack_dir,
                skip_record=a.skip_record,
            )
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
