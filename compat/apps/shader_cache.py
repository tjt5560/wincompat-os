#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 7 (P7-35): Offline shader cache care for DXVK, VKD3D, and Mesa.

Manages per-app shader caches under `<cache-root>/<app_id>/{dxvk,vkd3d,mesa}`:
- Deterministic offline environment export (`DXVK_STATE_CACHE_PATH`,
  `VKD3D_SHADER_CACHE_PATH`, `MESA_SHADER_CACHE_DIR`, `MESA_SHADER_CACHE_MAX_SIZE`).
- Safe inspection refusing symlinks, non-regular files, and system paths.
- Bounded size budget enforcement (oldest-first pruning per app).
- Per-app clear / rebuild marker (`0600` atomic write) and driver-stamp
  invalidation so GPU driver updates cleanly reset stale shader caches.

Schema: wcos-shader-cache-v1.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

try:
    from compat.apps import compat_profile
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import compat_profile  # type: ignore[no-redef]

SCHEMA_VERSION = "wcos-shader-cache-v1"
DEFAULT_CACHE_ROOT = Path("/var/lib/wcos-app/shader-cache")
BACKENDS = ("dxvk", "vkd3d", "mesa")
DEFAULT_APP_CAP_BYTES = 512 * 1024 * 1024  # 512 MiB per app
DEFAULT_TOTAL_CAP_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB total
DRIVER_STAMP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:+/-]{0,127}$")
FORBIDDEN_PATH_PREFIXES = ("/dev/", "/proc/", "/sys/")


class ShaderCacheError(ValueError):
    """Raised when a shader cache operation fails validation."""


def _reject_json_constant(token: str) -> Any:
    raise ShaderCacheError(f"disallowed JSON constant: {token}")


def _strict_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ShaderCacheError(f"duplicate JSON key: {k!r}")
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

def _safe_chmod(path: Path | str, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, getattr(errno, "ENOTSUP", errno.EOPNOTSUPP), errno.EINVAL, getattr(errno, "ENOSYS", errno.EOPNOTSUPP)):
            raise


def _reject_readonly_dir(target_dir: Path, label: str = "cache directory") -> None:
    anc = target_dir
    while not anc.exists() and anc != anc.parent:
        anc = anc.parent
    if anc.exists():
        try:
            sv = os.statvfs(str(anc))
        except OSError:
            sv = None
        if sv is not None and isinstance(sv.f_flag, int) and (sv.f_flag & getattr(os, "ST_RDONLY", 1)):
            raise ShaderCacheError(f"{label} is on a read-only filesystem: {_scrub_user_path(anc)}")
        st_anc = os.lstat(str(anc))
        if stat.S_ISLNK(st_anc.st_mode):
            raise ShaderCacheError(f"{label} ancestor is a symlink: {_scrub_user_path(anc)}")
        if not stat.S_ISDIR(st_anc.st_mode):
            raise ShaderCacheError(f"{label} ancestor is not a directory: {_scrub_user_path(anc)}")
        if (st_anc.st_mode & 0o222) == 0 or not os.access(str(anc), os.W_OK | os.X_OK):
            raise ShaderCacheError(f"{label} is not writable: {_scrub_user_path(anc)}")


def _assert_safe_path(path: Path | str, *, allow_missing: bool = False) -> Path:
    raw = str(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ShaderCacheError("empty, whitespace-only, or control-character path refused")
    p_obj = Path(raw)
    if ".." in p_obj.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ShaderCacheError(f"refusing parent traversal path: {_scrub_user_path(raw)}")
    for candidate in (raw, re.sub(r"/+", "/", raw), os.path.abspath(raw), str(p_obj.resolve(strict=False))):
        for prefix in FORBIDDEN_PATH_PREFIXES:
            if candidate == prefix.rstrip("/") or candidate.startswith(prefix):
                raise ShaderCacheError(f"forbidden system path: {_scrub_user_path(raw)}")
    cur = Path(os.path.abspath(raw))
    for anc in cur.parents:
        if anc == Path(anc.anchor):
            break
        try:
            ast_st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ShaderCacheError(f"refusing non-directory ancestor: {_scrub_user_path(anc)}") from exc
        if stat.S_ISLNK(ast_st.st_mode):
            raise ShaderCacheError(f"refusing symlinked ancestor directory: {_scrub_user_path(anc)}")
        if not stat.S_ISDIR(ast_st.st_mode):
            raise ShaderCacheError(f"refusing non-directory ancestor: {_scrub_user_path(anc)}")
    try:
        st = os.lstat(raw)
    except FileNotFoundError:
        if not allow_missing:
            raise ShaderCacheError(f"path does not exist: {_scrub_user_path(raw)}")
        return p_obj
    except NotADirectoryError as exc:
        raise ShaderCacheError(f"refusing non-directory ancestor in path: {_scrub_user_path(raw)}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ShaderCacheError(f"refusing symlink path: {raw}")
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        raise ShaderCacheError(f"refusing special file path: {raw}")
    return p_obj


def _is_within(child: Path, root: Path) -> bool:
    try:
        child.resolve(strict=False).relative_to(root.resolve(strict=False))
        return True
    except ValueError:
        return False


def _app_cache_dir(cache_root: Path, app_id: str) -> Path:
    _assert_safe_path(cache_root, allow_missing=True)
    try:
        app_id = compat_profile.validate_app_id(app_id)
    except compat_profile.ProfileError as exc:
        raise ShaderCacheError(str(exc)) from exc
    target = cache_root / app_id
    if not _is_within(target, cache_root):
        raise ShaderCacheError("app cache path escapes cache root")
    _assert_safe_path(target, allow_missing=True)
    return target


def _atomic_write_json(target: Path, data: dict[str, Any]) -> None:
    _assert_safe_path(target, allow_missing=True)
    if target.exists() and target.is_dir():
        raise ShaderCacheError(f"refusing directory output target: {target}")
    existing_anc = None
    for cand in (target.parent, *target.parent.parents):
        if cand.exists():
            existing_anc = cand
            break
    if existing_anc is not None:
        _reject_readonly_dir(existing_anc, "cache directory")
    target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    payload = (json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL):
                raise
        view = memoryview(payload)
        while view:
            n = os.write(fd, view)
            if n <= 0:
                raise OSError("short write while writing shader cache metadata")
            view = view[n:]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, str(target))
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _walk_cache_files(backend_dir: Path) -> list[tuple[Path, int, float]]:
    """Return [(path, size_bytes, mtime)] for regular files inside `backend_dir`, refusing symlinks."""
    if not backend_dir.exists():
        return []
    _assert_safe_path(backend_dir)
    if not backend_dir.is_dir():
        raise ShaderCacheError(f"cache backend path is not a directory: {backend_dir}")
    out: list[tuple[Path, int, float]] = []
    for dirpath, dirnames, filenames in os.walk(backend_dir, followlinks=False):
        dp = Path(dirpath)
        for d in dirnames:
            sub = dp / d
            if sub.is_symlink():
                raise ShaderCacheError(f"refusing symlink directory in shader cache: {sub}")
        for fn in filenames:
            fp = dp / fn
            if fp.is_symlink():
                raise ShaderCacheError(f"refusing symlink file in shader cache: {fp}")
            st = fp.lstat()
            if not stat.S_ISREG(st.st_mode):
                raise ShaderCacheError(f"refusing non-regular file in shader cache: {fp}")
            out.append((fp, st.st_size, st.st_mtime))
    return out


def _read_driver_stamp(app_dir: Path) -> str | None:
    stamp_file = app_dir / "driver_stamp.json"
    if not os.path.lexists(str(stamp_file)):
        return None
    _assert_safe_path(stamp_file)
    try:
        fd = os.open(
            str(stamp_file),
            os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
        )
    except OSError as exc:
        raise ShaderCacheError(f"cannot open driver stamp {stamp_file}: {exc.strerror or exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ShaderCacheError(f"refusing non-regular driver stamp: {stamp_file}")
        if (st.st_mode & 0o444) == 0:
            raise ShaderCacheError(f"driver stamp is unreadable (mode 0000): {_scrub_user_path(stamp_file)}")
        if st.st_size > 8192:
            raise ShaderCacheError(f"driver stamp exceeds 8192 bytes: {stamp_file}")
        raw_bytes = os.read(fd, 8193)
    except OSError as exc:
        raise ShaderCacheError(f"cannot read driver stamp {stamp_file}: {exc.strerror or exc}") from exc
    finally:
        os.close(fd)
    if len(raw_bytes) > 8192:
        raise ShaderCacheError(f"driver stamp exceeds 8192 bytes: {stamp_file}")
    try:
        data = json.loads(
            raw_bytes.decode("utf-8"),
            parse_constant=_reject_json_constant,
            object_pairs_hook=_strict_json_pairs,
        )
    except (UnicodeDecodeError, ValueError) as exc:
        raise ShaderCacheError(f"corrupt driver stamp JSON {stamp_file}: {exc}") from exc
    if not isinstance(data, dict):
        raise ShaderCacheError("driver stamp JSON must be an object")
    stamp = data.get("driver_stamp")
    return stamp if isinstance(stamp, str) else None


def export_cache_env(
    app_id: str,
    *,
    cache_root: Path = DEFAULT_CACHE_ROOT,
    cap_bytes: int = DEFAULT_APP_CAP_BYTES,
    ensure_dirs: bool = True,
) -> dict[str, str]:
    """Return deterministic offline shader cache env vars for `wcos-run`."""
    if isinstance(cap_bytes, bool) or not isinstance(cap_bytes, int) or cap_bytes < 1024:
        raise ShaderCacheError("cap_bytes must be an integer >= 1024")
    app_dir = _app_cache_dir(cache_root, app_id)
    dxvk_dir = app_dir / "dxvk"
    vkd3d_dir = app_dir / "vkd3d"
    mesa_dir = app_dir / "mesa"
    if ensure_dirs:
        _reject_readonly_dir(app_dir, "cache directory")
        for d in (app_dir, dxvk_dir, vkd3d_dir, mesa_dir):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            _safe_chmod(d, 0o700)
    cap_mib = max(1, cap_bytes // (1024 * 1024))
    return {
        "DXVK_STATE_CACHE": "1",
        "DXVK_STATE_CACHE_PATH": str(dxvk_dir),
        "VKD3D_SHADER_CACHE_PATH": str(vkd3d_dir),
        "MESA_SHADER_CACHE_DIR": str(mesa_dir),
        "MESA_SHADER_CACHE_MAX_SIZE": f"{cap_mib}M",
    }


def inspect_app_cache(
    app_id: str,
    *,
    cache_root: Path = DEFAULT_CACHE_ROOT,
    cap_bytes: int = DEFAULT_APP_CAP_BYTES,
) -> dict[str, Any]:
    if isinstance(cap_bytes, bool) or not isinstance(cap_bytes, int) or cap_bytes < 0:
        raise ShaderCacheError("cap_bytes must be an integer >= 0")
    app_dir = _app_cache_dir(cache_root, app_id)
    backends_info: dict[str, dict[str, int]] = {}
    total_files = 0
    total_bytes = 0
    for b in BACKENDS:
        files = _walk_cache_files(app_dir / b)
        b_bytes = sum(sz for _, sz, _ in files)
        backends_info[b] = {"file_count": len(files), "bytes": b_bytes}
        total_files += len(files)
        total_bytes += b_bytes

    rebuild_marker = app_dir / ".rebuild-requested"
    return {
        "schema": SCHEMA_VERSION,
        "telemetry_enabled": False,
        "app_id": app_id,
        "cache_dir": str(app_dir),
        "backends": backends_info,
        "total_files": total_files,
        "total_bytes": total_bytes,
        "cap_bytes": cap_bytes,
        "over_cap": total_bytes > cap_bytes,
        "driver_stamp": _read_driver_stamp(app_dir),
        "rebuild_requested": rebuild_marker.is_file() and not rebuild_marker.is_symlink(),
    }


def inspect_all(
    *,
    cache_root: Path = DEFAULT_CACHE_ROOT,
    app_cap_bytes: int = DEFAULT_APP_CAP_BYTES,
    total_cap_bytes: int = DEFAULT_TOTAL_CAP_BYTES,
) -> dict[str, Any]:
    if isinstance(app_cap_bytes, bool) or not isinstance(app_cap_bytes, int) or app_cap_bytes < 0:
        raise ShaderCacheError("app_cap_bytes must be an integer >= 0")
    if isinstance(total_cap_bytes, bool) or not isinstance(total_cap_bytes, int) or total_cap_bytes < 0:
        raise ShaderCacheError("total_cap_bytes must be an integer >= 0")
    _assert_safe_path(cache_root, allow_missing=True)
    apps: list[dict[str, Any]] = []
    if cache_root.exists():
        if not cache_root.is_dir():
            raise ShaderCacheError(f"cache root is not a directory: {_scrub_user_path(cache_root)}")
        for entry in sorted(cache_root.iterdir()):
            if entry.is_symlink():
                raise ShaderCacheError(f"refusing symlink entry in cache root: {entry}")
            if not entry.is_dir():
                continue
            apps.append(inspect_app_cache(entry.name, cache_root=cache_root, cap_bytes=app_cap_bytes))
    grand_total = sum(a["total_bytes"] for a in apps)
    return {
        "schema": SCHEMA_VERSION,
        "telemetry_enabled": False,
        "cache_root": str(cache_root),
        "app_count": len(apps),
        "total_bytes": grand_total,
        "total_cap_bytes": total_cap_bytes,
        "over_total_cap": grand_total > total_cap_bytes,
        "apps": apps,
    }


def enforce_budget(
    app_id: str,
    *,
    cache_root: Path = DEFAULT_CACHE_ROOT,
    cap_bytes: int = DEFAULT_APP_CAP_BYTES,
) -> dict[str, Any]:
    """Prune oldest cache files for an app until total size <= cap_bytes."""
    if isinstance(cap_bytes, bool) or not isinstance(cap_bytes, int) or cap_bytes < 0:
        raise ShaderCacheError("cap_bytes must be an integer >= 0")
    app_dir = _app_cache_dir(cache_root, app_id)
    all_files: list[tuple[Path, int, float]] = []
    for b in BACKENDS:
        all_files.extend(_walk_cache_files(app_dir / b))

    total = sum(sz for _, sz, _ in all_files)
    # Sort oldest first, tie-break deterministically by path string.
    all_files.sort(key=lambda item: (item[2], str(item[0])))

    removed_files = 0
    freed_bytes = 0
    for fp, sz, _mtime in all_files:
        if total <= cap_bytes:
            break
        if not _is_within(fp, app_dir):
            raise ShaderCacheError(f"file escapes app cache dir: {fp}")
        fp.unlink()
        total -= sz
        freed_bytes += sz
        removed_files += 1

    return {
        "schema": SCHEMA_VERSION,
        "app_id": app_id,
        "cap_bytes": cap_bytes,
        "removed_files": removed_files,
        "freed_bytes": freed_bytes,
        "remaining_bytes": total,
        "within_budget": total <= cap_bytes,
    }


def clear_app_cache(
    app_id: str,
    *,
    cache_root: Path = DEFAULT_CACHE_ROOT,
    backend: str = "all",
    mark_rebuild: bool = True,
    reason: str = "manual-clear",
) -> dict[str, Any]:
    if backend != "all" and backend not in BACKENDS:
        raise ShaderCacheError(f"invalid backend {backend!r}; expected 'all' or one of {BACKENDS}")
    app_dir = _app_cache_dir(cache_root, app_id)
    targets = BACKENDS if backend == "all" else (backend,)

    removed_files = 0
    freed_bytes = 0
    for b in targets:
        bdir = app_dir / b
        for fp, sz, _mtime in _walk_cache_files(bdir):
            if not _is_within(fp, bdir):
                raise ShaderCacheError(f"file escapes backend dir: {fp}")
            fp.unlink()
            removed_files += 1
            freed_bytes += sz

    if mark_rebuild:
        _reject_readonly_dir(app_dir, "cache directory")
        app_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        _safe_chmod(app_dir, 0o700)
        _atomic_write_json(
            app_dir / ".rebuild-requested",
            {"schema": SCHEMA_VERSION, "app_id": app_id, "backend": backend, "reason": reason[:80]},
        )

    remaining = sum(len(_walk_cache_files(app_dir / b)) for b in targets)
    return {
        "schema": SCHEMA_VERSION,
        "app_id": app_id,
        "backend": backend,
        "removed_files": removed_files,
        "freed_bytes": freed_bytes,
        "remaining_files": remaining,
        "rebuild_requested": mark_rebuild,
    }


def check_driver_invalidation(
    app_id: str,
    current_driver_stamp: str,
    *,
    cache_root: Path = DEFAULT_CACHE_ROOT,
) -> dict[str, Any]:
    """Clear stale shader cache automatically if the GPU driver stamp changed."""
    if not isinstance(current_driver_stamp, str) or not DRIVER_STAMP_RE.match(current_driver_stamp):
        raise ShaderCacheError(f"invalid driver_stamp: {current_driver_stamp!r}")
    app_dir = _app_cache_dir(cache_root, app_id)
    previous = _read_driver_stamp(app_dir)

    invalidated = False
    clear_res: dict[str, Any] | None = None
    if previous is not None and previous != current_driver_stamp:
        clear_res = clear_app_cache(
            app_id,
            cache_root=cache_root,
            backend="all",
            mark_rebuild=True,
            reason="driver-stamp-changed",
        )
        invalidated = True

    _reject_readonly_dir(app_dir, "cache directory")
    app_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    _safe_chmod(app_dir, 0o700)
    _atomic_write_json(
        app_dir / "driver_stamp.json",
        {"schema": SCHEMA_VERSION, "app_id": app_id, "driver_stamp": current_driver_stamp},
    )
    return {
        "schema": SCHEMA_VERSION,
        "app_id": app_id,
        "previous_driver_stamp": previous,
        "current_driver_stamp": current_driver_stamp,
        "invalidated": invalidated,
        "clear_result": clear_res,
    }


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="WCOS offline shader cache care CLI (P7-35)")
    ap.add_argument("--cache-root", type=str, default=str(DEFAULT_CACHE_ROOT))
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_insp = sub.add_parser("inspect", help="Inspect shader cache usage for one app")
    p_insp.add_argument("app_id")
    p_insp.add_argument("--cap-bytes", type=int, default=DEFAULT_APP_CAP_BYTES)

    p_list = sub.add_parser("list", help="Inspect shader cache usage across all apps")
    p_list.add_argument("--app-cap-bytes", type=int, default=DEFAULT_APP_CAP_BYTES)
    p_list.add_argument("--total-cap-bytes", type=int, default=DEFAULT_TOTAL_CAP_BYTES)

    p_env = sub.add_parser("env", help="Export offline DXVK/VKD3D/Mesa cache env vars")
    p_env.add_argument("app_id")
    p_env.add_argument("--cap-bytes", type=int, default=DEFAULT_APP_CAP_BYTES)

    p_prune = sub.add_parser("prune", help="Enforce bounded size limit on an app's shader cache")
    p_prune.add_argument("app_id")
    p_prune.add_argument("--cap-bytes", type=int, default=DEFAULT_APP_CAP_BYTES)

    p_clear = sub.add_parser("clear", help="Clear per-app shader cache and optionally mark rebuild")
    p_clear.add_argument("app_id")
    p_clear.add_argument("--backend", choices=("all",) + BACKENDS, default="all")
    p_clear.add_argument("--no-rebuild-marker", action="store_true")

    p_drv = sub.add_parser("check-driver", help="Check driver stamp and invalidate stale caches on change")
    p_drv.add_argument("app_id")
    p_drv.add_argument("--driver-stamp", required=True)
    return ap


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = _build_parser()
    args = ap.parse_args(argv)
    try:
        args.cache_root = _assert_safe_path(args.cache_root, allow_missing=True)
        if args.cmd == "inspect":
            print(json.dumps(inspect_app_cache(args.app_id, cache_root=args.cache_root, cap_bytes=args.cap_bytes), indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "list":
            print(
                json.dumps(
                    inspect_all(
                        cache_root=args.cache_root,
                        app_cap_bytes=args.app_cap_bytes,
                        total_cap_bytes=args.total_cap_bytes,
                    ),
                    indent=2,
                    sort_keys=True,
                    allow_nan=False,
                )
            )
            return 0
        if args.cmd == "env":
            print(json.dumps(export_cache_env(args.app_id, cache_root=args.cache_root, cap_bytes=args.cap_bytes), indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "prune":
            print(json.dumps(enforce_budget(args.app_id, cache_root=args.cache_root, cap_bytes=args.cap_bytes), indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "clear":
            print(
                json.dumps(
                    clear_app_cache(
                        args.app_id,
                        cache_root=args.cache_root,
                        backend=args.backend,
                        mark_rebuild=not args.no_rebuild_marker,
                    ),
                    indent=2,
                    sort_keys=True,
                    allow_nan=False,
                )
            )
            return 0
        if args.cmd == "check-driver":
            print(json.dumps(check_driver_invalidation(args.app_id, args.driver_stamp, cache_root=args.cache_root), indent=2, sort_keys=True, allow_nan=False))
            return 0
    except (ShaderCacheError, OSError) as exc:
        print(f"shader-cache: error: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
