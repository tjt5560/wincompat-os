#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 5 first-boot offline Wine-prefix & read-only dual-boot user-data preflight.

Zero network imports. Strictly read-only on Windows / NTFS user-data trees (never
creates, modifies, renames, or deletes anything under the Windows root; never
follows symlinks; bounded depth and entry counts).

Verifies:
  1. Read-only inspection of a Windows Users/<profile> tree (Desktop, Documents,
     Downloads, Pictures, Music, Videos) emitting aggregate counts/bytes only
     (no personal filenames or file contents in the handoff JSON).
  2. Zero-network Wine prefix readiness via wcos_firstboot.py (mscoree, mshtml,
     winemenubuilder.exe suppressed; .wcos-offline marker; validate_prefix_dir()).
  3. Core 5-app corpus readiness in compat_center.json (Notepad++, 7-Zip, PuTTY,
     WinSCP, SumatraPDF): all present, status=="works", valid 64-hex SHA-256.
  4. Emits a structured JSON handoff (schema="wcos-firstboot-migrate-v1"), with
     optional atomic 0600 write refusing symlinks, FIFOs, and /dev|/proc|/sys.
"""

from __future__ import annotations

import argparse
import errno
import importlib.util
import json
import os
import pathlib
import secrets
import re
import stat
import sys
import tempfile
from typing import Any

SCHEMA = "wcos-firstboot-migrate-v1"
REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_COMPAT_CENTER = REPO_ROOT / "compat" / "apps" / "compat_center.json"

STANDARD_USER_FOLDERS = ("Desktop", "Documents", "Downloads", "Pictures", "Music", "Videos")
MAX_SCAN_DEPTH = 4
MAX_ENTRIES_PER_FOLDER = 5000
FORBIDDEN_SYSTEM_PREFIXES = ("/dev", "/proc", "/sys")
REQUIRED_OFFLINE_DLLS = ("mscoree", "mshtml", "winemenubuilder.exe")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

# Core 5 corpus families required for Phase 5 Exits 2 & 3
CORE_CORPUS_IDS: dict[str, tuple[str, ...]] = {
    "notepadpp": ("notepadpp-x64-8.9.9.1", "notepadpp-x86-8.9.9.1"),
    "7zip": ("7zip-7zr-26.06", "7zip-7za-x64-26.06", "7zip-x64-installer-26.06"),
    "putty": ("putty-0.85",),
    "winscp": ("winscp-portable-6.7.2",),
    "sumatrapdf": ("sumatrapdf-3.6.1-x64",),
}


def _load_module(name: str, path: pathlib.Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"disallowed JSON constant: {token}")


def _strict_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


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

def _check_not_system_path(path: pathlib.Path | str, label: str) -> pathlib.Path:
    raw = str(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"{label}: empty, whitespace-only, or control-character path")
    p_obj = pathlib.Path(raw)
    if ".." in p_obj.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: refusing parent traversal {_scrub_user_path(raw)}")
    for candidate in (raw, re.sub(r"/+", "/", raw), os.path.abspath(raw), str(p_obj.resolve(strict=False))):
        for prefix in FORBIDDEN_SYSTEM_PREFIXES:
            if candidate == prefix or candidate.startswith(prefix + "/"):
                raise ValueError(f"{label}: refusing system path {_scrub_user_path(raw)}")
    cur = pathlib.Path(os.path.abspath(raw))
    for anc in cur.parents:
        if anc == pathlib.Path(anc.anchor):
            break
        try:
            ast_st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_path(anc)}") from exc
        if stat.S_ISLNK(ast_st.st_mode):
            raise ValueError(f"{label}: refusing symlinked ancestor {_scrub_user_path(anc)}")
        if not stat.S_ISDIR(ast_st.st_mode):
            raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_path(anc)}")
    try:
        st = os.lstat(raw)
    except FileNotFoundError:
        return p_obj
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_path(raw)}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"{label}: refusing symlink {_scrub_user_path(raw)}")
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        raise ValueError(f"{label}: refusing special file {_scrub_user_path(raw)}")
    return p_obj


def _read_regular_text_bounded(path: pathlib.Path, label: str, max_bytes: int = 4 * 1024 * 1024) -> str:
    _check_not_system_path(path, label)
    lst = os.lstat(str(path))
    if stat.S_ISLNK(lst.st_mode):
        raise ValueError(f"{label}: refusing symlink {_scrub_user_path(path)}")
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError(f"{label}: refusing non-regular file {_scrub_user_path(path)}")
    if (lst.st_mode & 0o444) == 0:
        raise PermissionError(errno.EACCES, f"{label}: file is unreadable", _scrub_user_path(path))
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: refusing non-regular file {_scrub_user_path(path)}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(errno.EACCES, f"{label}: file is unreadable", _scrub_user_path(path))
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: exceeds {max_bytes} byte limit")
        raw = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(raw) > max_bytes:
        raise ValueError(f"{label}: exceeds {max_bytes} byte limit")
    return raw.decode("utf-8")


def _scan_dir_readonly(
    dir_path: pathlib.Path,
    *,
    depth: int = 0,
    max_depth: int = MAX_SCAN_DEPTH,
    budget: list[int],
) -> dict[str, Any]:
    """Bounded, read-only, non-symlink-following directory scan."""
    files = 0
    total_bytes = 0
    exe_count = 0
    msi_count = 0
    skipped_symlinks = 0
    truncated = False

    if depth > max_depth:
        return {
            "files": 0,
            "bytes": 0,
            "exe_count": 0,
            "msi_count": 0,
            "skipped_symlinks": 0,
            "truncated": True,
        }

    try:
        with os.scandir(dir_path) as it:
            for entry in it:
                if budget[0] <= 0:
                    truncated = True
                    break
                budget[0] -= 1
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    skipped_symlinks += 1
                    continue
                if stat.S_ISREG(st.st_mode):
                    files += 1
                    total_bytes += st.st_size
                    low = entry.name.casefold()
                    if low.endswith(".exe"):
                        exe_count += 1
                    elif low.endswith(".msi"):
                        msi_count += 1
                elif stat.S_ISDIR(st.st_mode):
                    sub = _scan_dir_readonly(
                        pathlib.Path(entry.path),
                        depth=depth + 1,
                        max_depth=max_depth,
                        budget=budget,
                    )
                    files += sub["files"]
                    total_bytes += sub["bytes"]
                    exe_count += sub["exe_count"]
                    msi_count += sub["msi_count"]
                    skipped_symlinks += sub["skipped_symlinks"]
                    truncated = truncated or sub["truncated"]
    except OSError:
        pass

    return {
        "files": files,
        "bytes": total_bytes,
        "exe_count": exe_count,
        "msi_count": msi_count,
        "skipped_symlinks": skipped_symlinks,
        "truncated": truncated,
    }


def inspect_windows_user_data(profile_dir: pathlib.Path) -> dict[str, Any]:
    """Strictly read-only inspection of a Windows user profile folder.

    Returns aggregate folder counts and sizes only (no personal filenames or contents).
    Fails closed on missing, symlinked, non-directory, or system paths.
    """
    try:
        _check_not_system_path(profile_dir, "windows_profile")
    except ValueError as exc:
        return {"ok": False, "read_only": True, "folders": {}, "totals": {}, "errors": [str(exc)]}

    try:
        st = os.lstat(str(profile_dir))
    except OSError as exc:
        return {"ok": False, "read_only": True, "folders": {}, "totals": {}, "errors": [f"cannot access profile: {exc.strerror or exc}"]}

    if stat.S_ISLNK(st.st_mode):
        return {"ok": False, "read_only": True, "folders": {}, "totals": {}, "errors": ["refusing symlinked Windows profile root"]}
    if not stat.S_ISDIR(st.st_mode):
        return {"ok": False, "read_only": True, "folders": {}, "totals": {}, "errors": ["Windows profile root is not a directory"]}

    folders: dict[str, Any] = {}
    total_files = 0
    total_bytes = 0
    total_exe = 0
    total_msi = 0
    total_symlinks = 0

    for fname in STANDARD_USER_FOLDERS:
        sub = profile_dir / fname
        try:
            sst = os.lstat(str(sub))
        except FileNotFoundError:
            folders[fname] = {"present": False, "files": 0, "bytes": 0, "exe_count": 0, "msi_count": 0}
            continue
        except OSError:
            folders[fname] = {"present": False, "files": 0, "bytes": 0, "exe_count": 0, "msi_count": 0}
            continue

        if stat.S_ISLNK(sst.st_mode):
            total_symlinks += 1
            folders[fname] = {"present": False, "skipped_symlink": True, "files": 0, "bytes": 0}
            continue
        if not stat.S_ISDIR(sst.st_mode):
            folders[fname] = {"present": False, "files": 0, "bytes": 0}
            continue

        stats = _scan_dir_readonly(sub, budget=[MAX_ENTRIES_PER_FOLDER])
        folders[fname] = {"present": True, **stats}
        total_files += stats["files"]
        total_bytes += stats["bytes"]
        total_exe += stats["exe_count"]
        total_msi += stats["msi_count"]
        total_symlinks += stats["skipped_symlinks"]

    return {
        "ok": True,
        "read_only": True,
        "ntfs_modified": False,
        "folders": folders,
        "totals": {
            "files": total_files,
            "bytes": total_bytes,
            "exe_count": total_exe,
            "msi_count": total_msi,
            "skipped_symlinks": total_symlinks,
        },
        "errors": [],
    }


def verify_core_corpus_prefix(
    work_dir: pathlib.Path,
    *,
    compat_center_path: pathlib.Path = DEFAULT_COMPAT_CENTER,
) -> dict[str, Any]:
    """Verify zero-network Wine prefix setup and core 5-app corpus readiness."""
    errors: list[str] = []
    fb = _load_module("wcos_firstboot", REPO_ROOT / "compat" / "launcher" / "wcos_firstboot.py")

    home = work_dir / "home"
    prefix = home / ".wine"
    template = work_dir / "template-prefix"
    home.mkdir(parents=True, exist_ok=True)
    template.mkdir(parents=True, exist_ok=True)
    (template / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
    (template / "user.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
    (template / "drive_c").mkdir(exist_ok=True)

    env = fb.offline_wine_env(str(home), str(prefix))
    disabled_dlls: set[str] = set()
    for part in env.get("WINEDLLOVERRIDES", "").split(";"):
        if "=" in part:
            names, mode = part.split("=", 1)
            if mode.strip() in ("", "d"):
                for n in names.split(","):
                    if n.strip():
                        disabled_dlls.add(n.strip())
    for dll in REQUIRED_OFFLINE_DLLS:
        if dll not in disabled_dlls:
            errors.append(f"offline_wine_env missing {dll} suppression")

    res_prefix = fb.init_offline_prefix(
        home=str(home),
        prefix=str(prefix),
        template_dir=str(template),
        wine_bin=None,
    )
    fb.validate_prefix_dir(str(home), str(prefix))

    user_reg = (prefix / "user.reg").read_text(encoding="utf-8")
    for dll in REQUIRED_OFFLINE_DLLS:
        if f'"{dll}"=""' not in user_reg:
            errors.append(f"user.reg missing offline suppression for {dll}")
    if not (prefix / ".wcos-offline").is_file():
        errors.append("missing .wcos-offline marker")

    # Verify core 5-app corpus families in compat_center.json
    if not os.path.lexists(str(compat_center_path)):
        errors.append(f"missing compat_center.json at {_scrub_user_path(compat_center_path)}")
        return {"ok": False, "prefix_mode": res_prefix.get("mode"), "core_apps": {}, "errors": errors}

    try:
        cc_text = _read_regular_text_bounded(compat_center_path, "compat_center")
        cc = json.loads(cc_text, parse_constant=_reject_json_constant, object_pairs_hook=_strict_json_pairs)
        if not isinstance(cc, dict) or not isinstance(cc.get("apps"), list):
            raise ValueError("compat_center.json must be a JSON object with an apps list")
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        errors.append(f"invalid compat_center.json: {_scrub_user_path(exc)}")
        return {"ok": False, "prefix_mode": res_prefix.get("mode"), "core_apps": {}, "errors": errors}
    by_id = {a["id"]: a for a in cc.get("apps", []) if isinstance(a, dict) and "id" in a}

    core_summary: dict[str, Any] = {}
    for family, ids in CORE_CORPUS_IDS.items():
        fam_entries = []
        for aid in ids:
            app = by_id.get(aid)
            if app is None:
                errors.append(f"core corpus missing {aid}")
                continue
            if app.get("status") != "works":
                errors.append(f"core corpus app {aid} is not status='works' (got {app.get('status')!r})")
            if not isinstance(app.get("sha256"), str) or not SHA256_RE.match(app["sha256"]):
                errors.append(f"core corpus app {aid} has invalid pinned sha256")
            fam_entries.append({
                "id": aid,
                "arch": app.get("arch"),
                "kind": app.get("kind"),
                "status": app.get("status"),
                "min_gpu_tier": app.get("min_gpu_tier"),
            })
        core_summary[family] = fam_entries

    return {
        "ok": len(errors) == 0,
        "prefix_mode": res_prefix.get("mode"),
        "offline_dlls_suppressed": sorted(REQUIRED_OFFLINE_DLLS),
        "core_apps": core_summary,
        "errors": errors,
    }


def build_firstboot_handoff(
    *,
    windows_profile_dir: pathlib.Path | None = None,
    compat_center_path: pathlib.Path = DEFAULT_COMPAT_CENTER,
) -> dict[str, Any]:
    """Run read-only Windows user-data inspection + offline Wine/core-corpus preflight."""
    if windows_profile_dir is not None:
        win_res = inspect_windows_user_data(windows_profile_dir)
    else:
        win_res = {
            "ok": True,
            "read_only": True,
            "ntfs_modified": False,
            "folders": {},
            "totals": {"files": 0, "bytes": 0, "exe_count": 0, "msi_count": 0, "skipped_symlinks": 0},
            "errors": [],
        }

    with tempfile.TemporaryDirectory(prefix="wcos-fb-mig-") as td:
        prefix_res = verify_core_corpus_prefix(pathlib.Path(td), compat_center_path=compat_center_path)

    errors = list(win_res["errors"]) + list(prefix_res["errors"])
    return {
        "schema": SCHEMA,
        "ok": len(errors) == 0,
        "windows_user_data": win_res,
        "wine_prefix": prefix_res,
        "errors": errors,
    }


def write_handoff_json(handoff: dict[str, Any], out_path: pathlib.Path) -> pathlib.Path:
    """Atomically write the structured handoff JSON with mode 0600, refusing unsafe paths."""
    _check_not_system_path(out_path, "handoff_output")
    _check_not_system_path(out_path.parent, "handoff_output_parent")
    if out_path.is_symlink():
        raise ValueError(f"refusing symlink output path: {_scrub_user_path(out_path)}")
    if out_path.exists() and not out_path.is_file():
        raise ValueError(f"refusing non-regular output path: {_scrub_user_path(out_path)}")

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
            raise ValueError(f"handoff_output: refusing symlinked parent {_scrub_user_path(probe)}")
        if (st_par.st_mode & 0o222) == 0 or not os.access(str(probe), os.W_OK | os.X_OK):
            raise PermissionError(errno.EACCES, "output directory is not writable", _scrub_user_path(probe))
    if not out_path.parent.exists():
        out_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    tmp = out_path.parent / f".{out_path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    data = (json.dumps(handoff, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    fd = os.open(
        str(tmp),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0),
        0o600,
    )
    try:
        try:
            try:
                os.fchmod(fd, 0o600)
            except OSError as exc:
                if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, getattr(errno, "ENOSYS", errno.EOPNOTSUPP)):
                    raise
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, getattr(errno, "ENOSYS", errno.EOPNOTSUPP)):
                raise
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(str(tmp), str(out_path))
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise
    return out_path


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Offline Wine prefix & read-only Windows user-data preflight.")
    ap.add_argument("--windows-profile", type=str, default=None, help="Optional mounted Windows Users/<name> folder (inspected read-only)")
    ap.add_argument("--compat-center", type=str, default=str(DEFAULT_COMPAT_CENTER))
    ap.add_argument("--out", type=str, default=None, help="Optional path to write structured JSON handoff (mode 0600)")
    ap.add_argument("--json", action="store_true", help="Print JSON handoff to stdout")
    args = ap.parse_args(argv)

    try:
        win_prof = _check_not_system_path(args.windows_profile, "windows_profile") if args.windows_profile is not None else None
        cc_path = _check_not_system_path(args.compat_center, "compat_center")
        out_path = _check_not_system_path(args.out, "handoff_output") if args.out is not None else None
        if out_path is not None and os.path.lexists(str(out_path)):
            out_st = os.lstat(str(out_path))
            if not stat.S_ISREG(out_st.st_mode):
                raise ValueError(f"refusing non-regular output path: {_scrub_user_path(out_path)}")
    except ValueError as exc:
        print(f"FIRSTBOOT-MIGRATE: FAIL ({_scrub_user_path(exc)})", file=sys.stderr)
        return 2

    handoff = build_firstboot_handoff(
        windows_profile_dir=win_prof,
        compat_center_path=cc_path,
    )
    if out_path is not None:
        try:
            write_handoff_json(handoff, out_path)
        except (OSError, ValueError) as exc:
            print(f"FIRSTBOOT-MIGRATE: FAIL ({_scrub_user_path(exc)})", file=sys.stderr)
            return 2

    if args.json:
        print(json.dumps(handoff, indent=2, sort_keys=True, allow_nan=False))
    else:
        verdict = "PASS" if handoff["ok"] else "FAIL"
        totals = handoff["windows_user_data"]["totals"]
        print(
            f"FIRSTBOOT-MIGRATE: {verdict} "
            f"(files={totals.get('files', 0)}, core_families={len(handoff['wine_prefix']['core_apps'])}, "
            f"errors={len(handoff['errors'])})"
        )
        for err in handoff["errors"]:
            print(f"  - {_scrub_user_path(err)}", file=sys.stderr)
    return 0 if handoff["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
