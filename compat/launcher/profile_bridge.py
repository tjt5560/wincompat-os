#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 7 (P7-21 / P7-23 / P7-30): Launcher profile & Mixed-DPI scaling bridge.

Connects per-app compatibility profiles (`compat/apps/compat_profile.py`) to
`wcos-run` and `compat_cli.py`, adding:
- Bounded `/run/wcos-hwcheck.json` GPU tier lookup (O_NOFOLLOW, <= 1 MiB).
- Mixed-DPI / fractional scaling calculation (`LogPixels` DWORD in 96..384,
  scale percent, fractional scale factor, and offline Wine `.reg` patch).
- Safe atomic `.wcos-dpi.reg` emission inside an isolated app prefix.
"""

from __future__ import annotations

import argparse
import errno
import json
import math
import os
import re
import secrets
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from compat.apps import compat_profile, shader_cache  # noqa: E402

SCHEMA_VERSION = "wcos-launcher-profile-bridge-v1"
DEFAULT_HWCHECK_PATH = Path("/run/wcos-hwcheck.json")
MAX_HWCHECK_BYTES = 1024 * 1024
BASE_DPI = 96
MIN_SCALE = 1.0
MAX_SCALE = 4.0

FORBIDDEN_PATH_PREFIXES = ("/dev/", "/proc/", "/sys/")


class BridgeError(ValueError):
    """Raised when launcher profile bridging or DPI patching fails validation."""


def _strict_json_loads(raw_text: str) -> Any:
    def _reject_dup(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"non-finite JSON constant: {tok}")

    return json.loads(raw_text, object_pairs_hook=_reject_dup, parse_constant=_reject_const)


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

def _assert_safe_path(path: Path | str) -> Path:
    raw = os.fspath(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise BridgeError("refusing empty, whitespace-only, or control-character path")
    p_obj = Path(raw)
    if ".." in p_obj.parts or ".." in raw.replace("\\", "/").split("/"):
        raise BridgeError(f"refusing parent traversal path: {_scrub_user_path(raw)}")
    for candidate in (raw, re.sub(r"/+", "/", raw), os.path.abspath(raw), str(p_obj.resolve(strict=False))):
        for prefix in FORBIDDEN_PATH_PREFIXES:
            if candidate == prefix.rstrip("/") or candidate.startswith(prefix):
                raise BridgeError(f"forbidden system path: {_scrub_user_path(raw)}")
    cur = Path(os.path.abspath(raw))
    for anc in cur.parents:
        if anc == Path(anc.anchor):
            break
        try:
            ast_st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise BridgeError(f"refusing non-directory ancestor path: {_scrub_user_path(anc)}") from exc
        if stat.S_ISLNK(ast_st.st_mode):
            raise BridgeError(f"refusing symlinked ancestor path: {_scrub_user_path(anc)}")
        if not stat.S_ISDIR(ast_st.st_mode):
            raise BridgeError(f"refusing non-directory ancestor path: {_scrub_user_path(anc)}")
    try:
        st = os.lstat(raw)
    except FileNotFoundError:
        return p_obj
    except NotADirectoryError as exc:
        raise BridgeError(f"refusing non-directory ancestor path: {_scrub_user_path(raw)}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise BridgeError(f"refusing symlink path: {_scrub_user_path(raw)}")
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        raise BridgeError(f"refusing special file path: {_scrub_user_path(raw)}")
    return p_obj


def read_hwcheck_tier(hwcheck_path: Path = DEFAULT_HWCHECK_PATH, fallback: str = "Full") -> str:
    """Safely read the detected GPU tier from /run/wcos-hwcheck.json if present."""
    try:
        _assert_safe_path(hwcheck_path)
    except BridgeError as exc:
        if "special file" in str(exc):
            return fallback
        raise
    if not hwcheck_path.exists():
        return fallback
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    try:
        fd = os.open(str(hwcheck_path), flags)
    except OSError:
        return fallback
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o444) == 0 or st.st_size > MAX_HWCHECK_BYTES:
            return fallback
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, MAX_HWCHECK_BYTES - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_HWCHECK_BYTES:
                return fallback
            chunks.append(chunk)
        data = _strict_json_loads(b"".join(chunks).decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return fallback
    finally:
        os.close(fd)
    if not isinstance(data, dict):
        return fallback
    tier = data.get("tier")
    if isinstance(tier, str) and tier in ("Full", "virtual-kms", "virtual-basic", "Unsupported"):
        return tier
    return fallback


def compute_dpi_scaling(
    *,
    dpi_override: int | None = None,
    scale_factor: float | None = None,
) -> dict[str, Any]:
    """Compute Wine LogPixels + fractional scaling metadata (P7-30)."""
    if dpi_override is not None and scale_factor is not None:
        raise BridgeError("specify either dpi_override or scale_factor, not both")

    if scale_factor is not None:
        if isinstance(scale_factor, bool) or not isinstance(scale_factor, (int, float)):
            raise BridgeError(f"invalid scale_factor: {scale_factor!r}")
        if not math.isfinite(float(scale_factor)) or not (MIN_SCALE <= float(scale_factor) <= MAX_SCALE):
            raise BridgeError(f"scale_factor {scale_factor} outside {MIN_SCALE}..{MAX_SCALE}")
        log_pixels = int(round(BASE_DPI * float(scale_factor)))
        log_pixels = max(compat_profile.MIN_DPI, min(compat_profile.MAX_DPI, log_pixels))
        source = "scale_factor"
    elif dpi_override is not None:
        if isinstance(dpi_override, bool) or not isinstance(dpi_override, int):
            raise BridgeError(f"invalid dpi_override: {dpi_override!r}")
        if not (compat_profile.MIN_DPI <= dpi_override <= compat_profile.MAX_DPI):
            raise BridgeError(
                f"dpi_override {dpi_override} outside {compat_profile.MIN_DPI}..{compat_profile.MAX_DPI}"
            )
        log_pixels = dpi_override
        source = "profile_dpi_override"
    else:
        log_pixels = BASE_DPI
        source = "default"

    scale_percent = int(round((log_pixels * 100) / BASE_DPI))
    fractional_scale = round(log_pixels / float(BASE_DPI), 2)
    wine_reg_patch = (
        "REGEDIT4\n\n"
        "[HKEY_CURRENT_USER\\Control Panel\\Desktop]\n"
        f"\"LogPixels\"=dword:{log_pixels:08x}\n"
    )
    return {
        "source": source,
        "log_pixels": log_pixels,
        "scale_percent": scale_percent,
        "fractional_scale": fractional_scale,
        "wine_reg_patch": wine_reg_patch,
    }


def apply_logpixels_reg(prefix_dir: Path, log_pixels: int) -> Path:
    """Atomically write `<prefix_dir>/.wcos-dpi.reg` (0600) for offline Wine DPI override."""
    _assert_safe_path(prefix_dir)
    if not prefix_dir.is_dir():
        raise BridgeError(f"prefix directory does not exist: {_scrub_user_path(prefix_dir)}")
    scaling = compute_dpi_scaling(dpi_override=log_pixels)
    target = prefix_dir / ".wcos-dpi.reg"
    _assert_safe_path(target)
    if target.exists() and target.is_dir():
        raise BridgeError(f"refusing directory target: {_scrub_user_path(target)}")

    existing_anc = None
    for cand in (prefix_dir, *prefix_dir.parents):
        if cand.exists():
            existing_anc = cand
            break
    if existing_anc is not None:
        try:
            sv = os.statvfs(str(existing_anc))
        except OSError:
            sv = None
        if sv is not None and isinstance(sv.f_flag, int) and (sv.f_flag & getattr(os, "ST_RDONLY", 1)):
            raise BridgeError(f"prefix directory is on a read-only filesystem: {_scrub_user_path(existing_anc)}")
        st_anc = os.lstat(str(existing_anc))
        if stat.S_ISLNK(st_anc.st_mode):
            raise BridgeError(f"prefix directory ancestor is a symlink: {_scrub_user_path(existing_anc)}")
        if (st_anc.st_mode & 0o222) == 0 or not os.access(str(existing_anc), os.W_OK | os.X_OK):
            raise BridgeError(f"prefix directory is not writable: {_scrub_user_path(existing_anc)}")

    payload = scaling["wine_reg_patch"].encode("utf-8")
    tmp_name = str(prefix_dir / f".wcos-dpi.{os.getpid()}.{secrets.token_hex(6)}.tmp")
    fd = os.open(
        tmp_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0),
        0o600,
    )
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, getattr(errno, "ENOSYS", errno.EOPNOTSUPP)):
                raise
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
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
    return target


def build_launch_plan(
    app_id: str,
    *,
    profiles_dir: Path = compat_profile.DEFAULT_PROFILES_DIR,
    gpu_tier: str | None = None,
    hwcheck_path: Path = DEFAULT_HWCHECK_PATH,
    scale_factor: float | None = None,
    cache_root: Path = shader_cache.DEFAULT_CACHE_ROOT,
    ensure_cache_dirs: bool = False,
) -> dict[str, Any]:
    """Build a complete, deterministic launcher env + Mixed-DPI plan for `wcos-run`."""
    try:
        profile = compat_profile.load_profile(profiles_dir, app_id)
    except compat_profile.ProfileError as exc:
        raise BridgeError(str(exc)) from exc

    effective_tier = gpu_tier if gpu_tier is not None else read_hwcheck_tier(hwcheck_path)
    env = compat_profile.resolve_runtime_env(profile, hwcheck_tier=effective_tier)

    if scale_factor is not None:
        dpi_scaling = compute_dpi_scaling(scale_factor=scale_factor)
    else:
        dpi_scaling = compute_dpi_scaling(dpi_override=profile["dpi_override"])

    env["WCOS_LOGPIXELS"] = str(dpi_scaling["log_pixels"])
    env["WCOS_FRACTIONAL_SCALE"] = f"{dpi_scaling['fractional_scale']:.2f}"
    if dpi_scaling["source"] != "default":
        env["WCOS_DPI_OVERRIDE"] = str(dpi_scaling["log_pixels"])

    try:
        sc_env = shader_cache.export_cache_env(
            profile["app_id"],
            cache_root=cache_root,
            ensure_dirs=ensure_cache_dirs,
        )
    except shader_cache.ShaderCacheError as exc:
        raise BridgeError(str(exc)) from exc
    env.update(sc_env)

    # Defense-in-depth: never leak forbidden X11/loader env keys.
    for forbidden in compat_profile.FORBIDDEN_ENV_KEYS:
        env.pop(forbidden, None)

    return {
        "schema": SCHEMA_VERSION,
        "app_id": profile["app_id"],
        "gpu_tier": effective_tier,
        "profile": profile,
        "dpi_scaling": dpi_scaling,
        "shader_cache_env": sc_env,
        "env": env,
    }


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="WCOS launcher profile & Mixed-DPI scaling bridge")
    ap.add_argument("--profiles-dir", type=str, default=str(compat_profile.DEFAULT_PROFILES_DIR))
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_plan = sub.add_parser("plan", help="Emit launcher env + Mixed-DPI scaling plan as JSON")
    p_plan.add_argument("app_id")
    p_plan.add_argument("--gpu-tier")
    p_plan.add_argument("--scale-factor", type=float)
    p_plan.add_argument("--cache-root", type=str, default=str(shader_cache.DEFAULT_CACHE_ROOT))
    p_plan.add_argument("--ensure-cache-dirs", action="store_true")

    p_dpi = sub.add_parser("apply-dpi", help="Write offline .wcos-dpi.reg into an isolated app prefix")
    p_dpi.add_argument("prefix_dir", type=str)
    p_dpi.add_argument("--dpi", type=int, required=True)
    return ap


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = _build_parser()
    args = ap.parse_args(argv)
    try:
        profiles_dir = _assert_safe_path(args.profiles_dir)
        if args.cmd == "plan":
            cache_root = _assert_safe_path(args.cache_root)
            plan = build_launch_plan(
                args.app_id,
                profiles_dir=profiles_dir,
                gpu_tier=args.gpu_tier,
                scale_factor=args.scale_factor,
                cache_root=cache_root,
                ensure_cache_dirs=args.ensure_cache_dirs,
            )
            print(json.dumps(plan, indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "apply-dpi":
            prefix_dir = _assert_safe_path(args.prefix_dir)
            out = apply_logpixels_reg(prefix_dir, args.dpi)
            print(json.dumps({"written": str(out), "log_pixels": args.dpi}, allow_nan=False))
            return 0
    except (BridgeError, OSError) as exc:
        print(f"profile-bridge: error: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
