#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Unified host-only Phase 5 offline compatibility preflight runner.

Zero network imports. Wires together:
  1. compat/launcher/firstboot_migrate.py  (read-only Windows user-data inspection + core 5-app Wine prefix)
  2. compat/launcher/live_compat_check.py  (binfmt_misc, offline Wine prefix & .exe/.msi associations, 3 scenarios)
  3. compat/apps/tester_bundle.py          (compat_gate.py + deterministic Live-USB Tester Bundle + SHA-256 verify)

Emits structured, secret-free, zero-PII evidence JSON (schema: wcos-phase5-compat-preflight-v1)
with atomic 0600 O_NOFOLLOW writes refusing /dev, /proc, /sys, and symlinks.
"""

from __future__ import annotations

import argparse
import errno
import importlib.util
import json
import os
import re
import pathlib
import secrets
import stat
import sys
import tempfile
from typing import Any

SCHEMA_VERSION = "wcos-phase5-compat-preflight-v1"
REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_BINFMT = REPO_ROOT / "kernel" / "systemd-image" / "wine" / "wcos-wine.binfmt.conf"
DEFAULT_COMPAT_CENTER = REPO_ROOT / "compat" / "apps" / "compat_center.json"
DEFAULT_CORPUS = REPO_ROOT / "compat" / "apps" / "corpus.toml"
DEFAULT_STATUS_DOC = REPO_ROOT / "docs" / "compat" / "COMPATIBILITY_STATUS.md"

FORBIDDEN_SYSTEM_PREFIXES = ("/dev", "/proc", "/sys")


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

def _load_module(name: str, path: pathlib.Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _raw_cli_path(raw: str) -> str:
    if not raw or not raw.strip() or "\x00" in raw or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise argparse.ArgumentTypeError("empty, whitespace-only, or control-character path refused")
    return raw


def _check_safe_path_boundary(path: pathlib.Path | str, label: str = "path") -> pathlib.Path:
    raw = str(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"{label}: refusing empty, whitespace-only, or control-character path")
    p = pathlib.Path(raw)
    if ".." in p.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: refusing parent traversal in {_scrub_user_path(raw)}")
    for candidate in (raw, re.sub(r"/+", "/", raw), os.path.abspath(raw), str(p.resolve(strict=False))):
        for prefix in FORBIDDEN_SYSTEM_PREFIXES:
            if candidate == prefix or candidate.startswith(prefix + "/"):
                raise ValueError(f"{label}: refusing system path: {_scrub_user_path(raw)}")
    cur = pathlib.Path(os.path.abspath(raw))
    for anc in cur.parents:
        if anc == pathlib.Path(anc.anchor):
            break
        try:
            ast_st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: refusing non-directory ancestor: {_scrub_user_path(anc)}") from exc
        if stat.S_ISLNK(ast_st.st_mode):
            raise ValueError(f"{label}: refusing symlinked ancestor: {_scrub_user_path(anc)}")
        if not stat.S_ISDIR(ast_st.st_mode):
            raise ValueError(f"{label}: refusing non-directory ancestor: {_scrub_user_path(anc)}")
    try:
        st = os.lstat(raw)
    except FileNotFoundError:
        return p
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: refusing non-directory ancestor in path: {_scrub_user_path(raw)}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"{label}: refusing symlink path: {_scrub_user_path(raw)}")
    if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
        raise ValueError(f"{label}: refusing special file path: {_scrub_user_path(raw)}")
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        raise ValueError(f"{label}: refusing non-regular/non-dir path: {_scrub_user_path(raw)}")
    return p


def _check_safe_output_path(path: pathlib.Path | str) -> pathlib.Path:
    p = _check_safe_path_boundary(path, "output")
    try:
        st = os.lstat(str(p))
    except FileNotFoundError:
        return p
    if stat.S_ISDIR(st.st_mode):
        raise ValueError(f"output path is a directory: {_scrub_user_path(p)}")
    return p


def _make_synthetic_readonly_windows_profile(root: pathlib.Path) -> pathlib.Path:
    """Create a minimal read-only (0o555) synthetic Windows profile fixture for self-contained dry runs."""
    prof = root / "SyntheticProfile"
    for sub in ("Documents", "Pictures", "Downloads"):
        d = prof / sub
        d.mkdir(parents=True, exist_ok=True)
        (d / "sample.dat").write_bytes(b"wcos-fixture")
    for p in sorted(prof.rglob("*"), reverse=True):
        os.chmod(p, 0o444 if p.is_file() else 0o555)
    os.chmod(prof, 0o555)
    return prof


def _restore_writable(root: pathlib.Path) -> None:
    if not root.exists():
        return
    for p in sorted(root.rglob("*")):
        try:
            os.chmod(p, 0o700 if p.is_dir() else 0o600)
        except OSError:
            pass
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass


def run_phase5_compat_preflight(
    *,
    windows_profile_dir: pathlib.Path | None = None,
    bundle_out_dir: pathlib.Path | None = None,
    binfmt_path: pathlib.Path = DEFAULT_BINFMT,
    compat_center_path: pathlib.Path = DEFAULT_COMPAT_CENTER,
    corpus_path: pathlib.Path = DEFAULT_CORPUS,
    status_doc_path: pathlib.Path = DEFAULT_STATUS_DOC,
) -> dict[str, Any]:
    """Run all Phase 5 offline compat checks and return structured evidence JSON."""
    if windows_profile_dir is not None:
        windows_profile_dir = _check_safe_path_boundary(windows_profile_dir, "windows_profile")
    if bundle_out_dir is not None:
        bundle_out_dir = _check_safe_path_boundary(bundle_out_dir, "bundle_dir")
        if os.path.lexists(str(bundle_out_dir)) and not stat.S_ISDIR(os.lstat(str(bundle_out_dir)).st_mode):
            raise ValueError(f"bundle_dir: refusing non-directory path: {_scrub_user_path(bundle_out_dir)}")
    binfmt_path = _check_safe_path_boundary(binfmt_path, "binfmt_path")
    compat_center_path = _check_safe_path_boundary(compat_center_path, "compat_center_path")
    corpus_path = _check_safe_path_boundary(corpus_path, "corpus_path")
    status_doc_path = _check_safe_path_boundary(status_doc_path, "status_doc_path")

    fbm = _load_module("firstboot_migrate", REPO_ROOT / "compat" / "launcher" / "firstboot_migrate.py")
    lcc = _load_module("live_compat_check", REPO_ROOT / "compat" / "launcher" / "live_compat_check.py")
    tb = _load_module("tester_bundle", REPO_ROOT / "compat" / "apps" / "tester_bundle.py")

    errors: list[str] = []

    with tempfile.TemporaryDirectory(prefix="wcos-p5-compat-") as td:
        td_path = pathlib.Path(td)
        synthetic_prof: pathlib.Path | None = None
        try:
            prof_dir = windows_profile_dir
            if prof_dir is None:
                synthetic_prof = _make_synthetic_readonly_windows_profile(td_path / "win")
                prof_dir = synthetic_prof

            # 1. Read-only Windows user-data inspection + core 5-app offline Wine prefix
            migrate_res = fbm.build_firstboot_handoff(
                windows_profile_dir=prof_dir,
                compat_center_path=compat_center_path,
            )
            if not migrate_res.get("ok"):
                errors.extend(f"firstboot_migrate: {e}" for e in migrate_res.get("errors", []))

            # 2. binfmt_misc + offline Wine prefix & .exe/.msi associations + 3 tester scenarios
            live_res = lcc.run_all_checks(
                binfmt_path=binfmt_path,
                compat_center_path=compat_center_path,
            )
            if not live_res.get("ok"):
                errors.extend(f"live_compat_check: {e}" for e in live_res.get("errors", []))

            # 3. compat_gate.py + deterministic Live-USB Tester Bundle staging & SHA-256 verification
            target_bundle_dir = bundle_out_dir if bundle_out_dir is not None else (td_path / "tester-bundle")
            stage_res = tb.stage_tester_bundle(
                target_bundle_dir,
                corpus_path=corpus_path,
                compat_center_path=compat_center_path,
                status_doc_path=status_doc_path,
            )
            if not stage_res.get("ok"):
                errors.extend(f"tester_bundle.stage: {e}" for e in stage_res.get("errors", []))
                verify_res: dict[str, Any] = {"ok": False, "verified_files": [], "errors": ["stage failed"]}
            else:
                verify_res = tb.verify_tester_bundle(target_bundle_dir)
                if not verify_res.get("ok"):
                    errors.extend(f"tester_bundle.verify: {e}" for e in verify_res.get("errors", []))
        finally:
            if synthetic_prof is not None:
                _restore_writable(synthetic_prof)

    win_data = migrate_res.get("windows_user_data", {})
    wine_pfx = migrate_res.get("wine_prefix", {})
    scenarios = live_res.get("scenarios", {})
    folders_present = sorted(
        k for k, v in win_data.get("folders", {}).items() if isinstance(v, dict) and v.get("present")
    )
    suppressed = list(wine_pfx.get("offline_dlls_suppressed", []))
    core_families = sorted(wine_pfx.get("core_apps", {}).keys())

    # Strip local absolute paths from evidence so output stays strictly clean-room / portable.
    return {
        "schema": SCHEMA_VERSION,
        "ok": len(errors) == 0,
        "offline_only": True,
        "checks": {
            "windows_user_data_readonly": {
                "ok": bool(win_data.get("ok")),
                "read_only_verified": bool(win_data.get("read_only")) and not bool(win_data.get("ntfs_modified")),
                "folders_found": folders_present,
                "total_files": int(win_data.get("totals", {}).get("files", 0)),
                "total_bytes": int(win_data.get("totals", {}).get("bytes", 0)),
            },
            "wine_prefix_and_core_corpus": {
                "ok": bool(wine_pfx.get("ok")),
                "network_downloads_suppressed": all(d in suppressed for d in ("mscoree", "mshtml", "winemenubuilder.exe")),
                "core_corpus_verified": core_families,
            },
            "launcher_and_binfmt": {
                "ok": bool(live_res.get("ok")),
                "binfmt_ok": bool(live_res.get("binfmt", {}).get("ok")),
                "firstboot_associations_ok": bool(live_res.get("firstboot", {}).get("ok")),
                "scenarios_passed": sum(
                    1 for v in scenarios.values() if isinstance(v, dict) and v.get("try_anyway_via") == "wcos-run"
                ),
                "scenarios_total": len(scenarios),
            },
            "tester_bundle_integrity": {
                "ok": bool(stage_res.get("ok") and verify_res.get("ok") and verify_res.get("cli_verified")),
                "bundled_cli_verified": bool(verify_res.get("cli_verified")),
                "compat_center_entries": int(stage_res.get("entry_count", 0)),
                "verified_files": sorted(verify_res.get("verified_files", [])),
                "sha256": dict(sorted(stage_res.get("files", {}).items())),
            },
        },
        "errors": errors,
    }


def write_preflight_evidence(evidence: dict[str, Any], out_path: pathlib.Path) -> None:
    """Atomically write evidence JSON with mode 0600 and O_NOFOLLOW."""
    out_path = _check_safe_output_path(out_path)
    probe = out_path.parent
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    if probe.exists():
        try:
            sv = os.statvfs(str(probe))
            if isinstance(sv.f_flag, int) and (sv.f_flag & getattr(os, "ST_RDONLY", 1)):
                raise PermissionError(errno.EROFS, "output directory is read-only", _scrub_user_path(probe))
        except OSError as exc:
            if exc.errno == errno.EROFS:
                raise
        st_par = os.lstat(str(probe))
        if stat.S_ISLNK(st_par.st_mode):
            raise ValueError(f"output: refusing symlinked parent {_scrub_user_path(probe)}")
        if (st_par.st_mode & 0o222) == 0 or not os.access(str(probe), os.W_OK | os.X_OK):
            raise PermissionError(errno.EACCES, "output directory is not writable", _scrub_user_path(probe))
    if not out_path.parent.exists():
        out_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = (json.dumps(evidence, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    tmp = out_path.parent / f".{out_path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(tmp), flags, 0o600)
    try:
        try:
            try:
                os.fchmod(fd, 0o600)
            except OSError as exc:
                if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, getattr(errno, "ENOTSUP", errno.EOPNOTSUPP), errno.EINVAL, getattr(errno, "ENOSYS", errno.EOPNOTSUPP)):
                    raise
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short write while writing preflight evidence")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(str(tmp), str(out_path))
    except Exception:
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Run unified Phase 5 offline compatibility preflight checks.")
    ap.add_argument("--windows-profile", type=_raw_cli_path, default=None, help="Optional Windows profile dir")
    ap.add_argument("--bundle-dir", type=_raw_cli_path, default=None, help="Optional dir to keep staged tester bundle")
    ap.add_argument("--out", type=_raw_cli_path, default=None, help="Write 0600 evidence JSON to this path")
    ap.add_argument("--json", action="store_true", help="Print full evidence JSON to stdout")
    args = ap.parse_args(argv)

    try:
        win_prof = _check_safe_path_boundary(args.windows_profile, "windows_profile") if args.windows_profile is not None else None
        bundle_dir = _check_safe_path_boundary(args.bundle_dir, "bundle_dir") if args.bundle_dir is not None else None
        out_path = _check_safe_output_path(args.out) if args.out is not None else None
        ev = run_phase5_compat_preflight(
            windows_profile_dir=win_prof,
            bundle_out_dir=bundle_dir,
        )
        if out_path is not None:
            write_preflight_evidence(ev, out_path)
    except (OSError, ValueError) as exc:
        print(f"phase5-compat-preflight: error: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(ev, indent=2, sort_keys=True, allow_nan=False))
    else:
        verdict = "PASS" if ev["ok"] else "FAIL"
        c = ev["checks"]
        print(
            f"PHASE5-COMPAT-PREFLIGHT: {verdict} "
            f"(win_ro={c['windows_user_data_readonly']['ok']}, "
            f"prefix={c['wine_prefix_and_core_corpus']['ok']}, "
            f"launcher={c['launcher_and_binfmt']['ok']}, "
            f"bundle={c['tester_bundle_integrity']['ok']}, "
            f"errors={len(ev['errors'])})"
        )
        for err in ev["errors"]:
            print(f"  - {_scrub_user_path(err)}", file=sys.stderr)
    return 0 if ev["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
