#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 7 (P7-21 / P7-23): Per-app compatibility & graphics profile manager.

Manages per-app Wine/graphics overrides (DXVK / VKD3D / WineD3D, GPU preference,
FPS/frame-time overlay toggle, DPI override, Windows version target, and offline
DLL overrides) with fail-closed validation, 0600 atomic writes, and zero network.

Schema: wcos-compat-profile-v1.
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

SCHEMA_VERSION = "wcos-compat-profile-v1"
DEFAULT_PROFILES_DIR = Path("/var/lib/wcos-app/profiles")
OFFLINE_DEFAULT_DLL_OVERRIDES = "mscoree,mshtml=d;winemenubuilder.exe=d"

VALID_D3D_BACKENDS = ("auto", "dxvk", "vkd3d", "wined3d")
VALID_GPU_PREFERENCES = ("auto", "integrated", "discrete")
VALID_HUD_OVERLAYS = ("none", "fps", "full")
VALID_WINVERS = ("win10", "win11", "win81", "win7")

MIN_DPI = 96
MAX_DPI = 384
MAX_EXTRA_ENV = 16
MAX_PROFILE_BYTES = 64 * 1024

APP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
FORBIDDEN_ENV_KEYS = frozenset(
    {
        "DISPLAY",
        "XAUTHORITY",
        "WAYLAND_SOCKET",
        "WAYLAND_DISPLAY",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "PATH",
        "WINEPREFIX",
        "HOME",
    }
)
FORBIDDEN_PATH_PREFIXES = ("/dev/", "/proc/", "/sys/")


class ProfileError(ValueError):
    """Raised when a compatibility profile or path fails validation."""


def validate_app_id(app_id: str) -> str:
    if not isinstance(app_id, str) or not APP_ID_RE.match(app_id):
        raise ProfileError(f"invalid app_id {app_id!r}: must match {APP_ID_RE.pattern}")
    if ".." in app_id:
        raise ProfileError(f"invalid app_id {app_id!r}: '..' is forbidden")
    return app_id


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

def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)


def _raw_cli_path(raw: str) -> Path:
    if not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise argparse.ArgumentTypeError("empty, whitespace-only, or control-character path refused")
    return Path(raw)


def _check_safe_path_common(path: Path, kind: str) -> Path:
    raw = str(path)
    if not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise ProfileError(f"empty, whitespace-only, or control-character path refused in {kind}: {path!r}")
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ProfileError(f"refusing parent traversal in {kind}: {_scrub_user_path(path)}")
    for candidate in (str(path), re.sub(r"/+", "/", raw), os.path.abspath(str(path)), str(path.resolve(strict=False))):
        for prefix in FORBIDDEN_PATH_PREFIXES:
            if candidate == prefix.rstrip("/") or candidate.startswith(prefix):
                raise ProfileError(f"forbidden system path: {_scrub_user_path(path)}")
    cur = Path(os.path.abspath(str(path)))
    for anc in cur.parents:
        if anc == Path(anc.anchor):
            break
        try:
            st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ProfileError(f"refusing non-directory ancestor: {_scrub_user_path(anc)}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ProfileError(f"refusing symlinked ancestor: {_scrub_user_path(anc)}")
        if not stat.S_ISDIR(st.st_mode):
            raise ProfileError(f"refusing non-directory ancestor: {_scrub_user_path(anc)}")
    try:
        t_st = os.lstat(str(path))
    except FileNotFoundError:
        t_st = None
    except NotADirectoryError as exc:
        raise ProfileError(f"refusing non-directory ancestor in {kind}: {_scrub_user_path(path)}") from exc
    if t_st is not None:
        if stat.S_ISLNK(t_st.st_mode):
            raise ProfileError(f"refusing symlink {kind}: {_scrub_user_path(path)}")
        if stat.S_ISFIFO(t_st.st_mode) or stat.S_ISSOCK(t_st.st_mode) or stat.S_ISBLK(t_st.st_mode) or stat.S_ISCHR(t_st.st_mode):
            raise ProfileError(f"refusing special file {kind}: {_scrub_user_path(path)}")
    return path


def _assert_safe_dir(path: Path) -> Path:
    return _check_safe_path_common(path, "directory")


def _assert_safe_file(path: Path) -> Path:
    return _check_safe_path_common(path, "file")


def default_profile(app_id: str) -> dict[str, Any]:
    app_id = validate_app_id(app_id)
    return {
        "schema": SCHEMA_VERSION,
        "app_id": app_id,
        "d3d_backend": "auto",
        "gpu_preference": "auto",
        "hud_overlay": "none",
        "dpi_override": None,
        "windows_version": "win10",
        "offline_dll_overrides": OFFLINE_DEFAULT_DLL_OVERRIDES,
        "extra_env": {},
    }


def validate_profile(data: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ProfileError("profile must be a JSON object")

    allowed_keys = {
        "schema",
        "app_id",
        "d3d_backend",
        "gpu_preference",
        "hud_overlay",
        "dpi_override",
        "windows_version",
        "offline_dll_overrides",
        "extra_env",
    }
    extra_keys = set(data.keys()) - allowed_keys
    if extra_keys:
        raise ProfileError(f"unknown profile keys: {sorted(extra_keys)}")

    if data.get("schema") != SCHEMA_VERSION:
        raise ProfileError(f"unsupported schema {data.get('schema')!r}; expected {SCHEMA_VERSION!r}")

    app_id = validate_app_id(str(data.get("app_id", "")))

    d3d = data.get("d3d_backend", "auto")
    if d3d not in VALID_D3D_BACKENDS:
        raise ProfileError(f"invalid d3d_backend {d3d!r}; expected one of {VALID_D3D_BACKENDS}")

    gpu = data.get("gpu_preference", "auto")
    if gpu not in VALID_GPU_PREFERENCES:
        raise ProfileError(f"invalid gpu_preference {gpu!r}; expected one of {VALID_GPU_PREFERENCES}")

    hud = data.get("hud_overlay", "none")
    if hud not in VALID_HUD_OVERLAYS:
        raise ProfileError(f"invalid hud_overlay {hud!r}; expected one of {VALID_HUD_OVERLAYS}")

    dpi = data.get("dpi_override", None)
    if dpi is not None:
        if isinstance(dpi, bool) or not isinstance(dpi, int) or not (MIN_DPI <= dpi <= MAX_DPI):
            raise ProfileError(f"invalid dpi_override {dpi!r}; expected integer in {MIN_DPI}..{MAX_DPI} or null")

    winver = data.get("windows_version", "win10")
    if winver not in VALID_WINVERS:
        raise ProfileError(f"invalid windows_version {winver!r}; expected one of {VALID_WINVERS}")

    dll_ov = data.get("offline_dll_overrides", OFFLINE_DEFAULT_DLL_OVERRIDES)
    if not isinstance(dll_ov, str) or len(dll_ov) > 512 or any(ord(c) < 0x20 or ord(c) == 0x7F for c in dll_ov):
        raise ProfileError("invalid offline_dll_overrides")
    # Offline-first guard: mscoree and mshtml stay disabled unless explicitly overridden safely.
    if not dll_ov.strip():
        raise ProfileError("offline_dll_overrides cannot be empty")

    raw_env = data.get("extra_env", {})
    if not isinstance(raw_env, dict):
        raise ProfileError("extra_env must be an object")
    if len(raw_env) > MAX_EXTRA_ENV:
        raise ProfileError(f"extra_env exceeds max {MAX_EXTRA_ENV} entries")
    clean_env: dict[str, str] = {}
    for k, v in raw_env.items():
        if not isinstance(k, str) or not ENV_KEY_RE.match(k):
            raise ProfileError(f"invalid extra_env key {k!r}")
        if k in FORBIDDEN_ENV_KEYS:
            raise ProfileError(f"forbidden extra_env key {k!r}")
        if not isinstance(v, str) or len(v) > 256 or any(ord(c) < 0x20 or ord(c) == 0x7F for c in v):
            raise ProfileError(f"invalid extra_env value for {k!r}")
        clean_env[k] = v

    return {
        "schema": SCHEMA_VERSION,
        "app_id": app_id,
        "d3d_backend": d3d,
        "gpu_preference": gpu,
        "hud_overlay": hud,
        "dpi_override": dpi,
        "windows_version": winver,
        "offline_dll_overrides": dll_ov,
        "extra_env": clean_env,
    }


def profile_path(profiles_dir: Path, app_id: str) -> Path:
    _assert_safe_dir(profiles_dir)
    app_id = validate_app_id(app_id)
    target = profiles_dir / f"{app_id}.json"
    _assert_safe_file(target)
    return target


def load_profile(profiles_dir: Path, app_id: str) -> dict[str, Any]:
    target = profile_path(profiles_dir, app_id)
    if not target.exists():
        return default_profile(app_id)
    try:
        fd = os.open(
            str(target),
            os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
        )
    except OSError as exc:
        raise ProfileError(f"cannot open profile {_scrub_user_path(target)}: {_scrub_user_path(exc.strerror or exc)}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ProfileError(f"profile is not a regular file: {_scrub_user_path(target)}")
        if (st.st_mode & 0o444) == 0:
            raise ProfileError(f"profile is unreadable (mode 0000): {_scrub_user_path(target)}")
        if st.st_size > MAX_PROFILE_BYTES:
            raise ProfileError(f"profile exceeds {MAX_PROFILE_BYTES} bytes: {_scrub_user_path(target)}")
        raw_bytes = os.read(fd, MAX_PROFILE_BYTES + 1)
        if len(raw_bytes) > MAX_PROFILE_BYTES:
            raise ProfileError(f"profile exceeds {MAX_PROFILE_BYTES} bytes: {_scrub_user_path(target)}")
        raw = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProfileError(f"invalid UTF-8 in {_scrub_user_path(target)}: {_scrub_user_path(exc)}") from exc
    finally:
        os.close(fd)
    try:
        parsed = json.loads(
            raw,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_strict_json_pairs,
        )
    except ValueError as exc:
        raise ProfileError(f"malformed JSON in {_scrub_user_path(target)}: {_scrub_user_path(exc)}") from exc
    validated = validate_profile(parsed)
    if validated["app_id"] != app_id:
        raise ProfileError(f"profile app_id mismatch: file={app_id!r}, json={validated['app_id']!r}")
    return validated


def save_profile(profiles_dir: Path, profile: dict[str, Any]) -> Path:
    validated = validate_profile(profile)
    _assert_safe_dir(profiles_dir)
    target = profile_path(profiles_dir, validated["app_id"])
    try:
        st_dst = os.lstat(str(target))
        if not stat.S_ISREG(st_dst.st_mode):
            raise ProfileError(f"refusing non-regular profile target: {_scrub_user_path(target)}")
    except FileNotFoundError:
        pass
    existing_anc = None
    for cand in (profiles_dir, *profiles_dir.parents):
        if cand.exists():
            existing_anc = cand
            break
    if existing_anc is not None:
        try:
            sv = os.statvfs(str(existing_anc))
        except OSError:
            sv = None
        if sv is not None and isinstance(sv.f_flag, int) and (sv.f_flag & getattr(os, "ST_RDONLY", 1)):
            raise ProfileError(f"profiles directory is on a read-only filesystem: {_scrub_user_path(existing_anc)}")
        st_dir = os.lstat(str(existing_anc))
        if stat.S_ISLNK(st_dir.st_mode):
            raise ProfileError(f"profiles directory ancestor is a symlink: {_scrub_user_path(existing_anc)}")
        if (st_dir.st_mode & 0o222) == 0 or not os.access(str(existing_anc), os.W_OK | os.X_OK):
            raise ProfileError(f"profiles directory is not writable: {_scrub_user_path(existing_anc)}")
    if not profiles_dir.exists():
        profiles_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.chmod(profiles_dir, 0o700)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, getattr(errno, "ENOSYS", errno.EOPNOTSUPP)):
                raise
    target = profile_path(profiles_dir, validated["app_id"])

    payload = (json.dumps(validated, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{validated['app_id']}.", suffix=".tmp", dir=str(profiles_dir))
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, getattr(errno, "ENOSYS", errno.EOPNOTSUPP)):
                raise
        view = memoryview(payload)
        while view:
            n = os.write(fd, view)
            if n <= 0:
                raise OSError("short write while saving compat profile")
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
    return target


def delete_profile(profiles_dir: Path, app_id: str) -> bool:
    target = profile_path(profiles_dir, app_id)
    if not target.exists():
        return False
    target.unlink()
    return True


def list_profiles(profiles_dir: Path) -> list[dict[str, Any]]:
    _assert_safe_dir(profiles_dir)
    if not os.path.lexists(str(profiles_dir)):
        return []
    st_d = os.lstat(str(profiles_dir))
    if not stat.S_ISDIR(st_d.st_mode):
        raise ProfileError(f"profiles_dir is not a directory: {_scrub_user_path(profiles_dir)}")
    if (st_d.st_mode & 0o444) == 0 or not os.access(str(profiles_dir), os.R_OK | os.X_OK):
        raise ProfileError(f"profiles_dir is unreadable: {_scrub_user_path(profiles_dir)}")
    out: list[dict[str, Any]] = []
    for entry in sorted(profiles_dir.glob("*.json")):
        if entry.is_symlink():
            raise ProfileError(f"refusing symlink in profiles dir: {_scrub_user_path(entry)}")
        out.append(load_profile(profiles_dir, entry.stem))
    return out


def resolve_runtime_env(profile: dict[str, Any], hwcheck_tier: str = "Full") -> dict[str, str]:
    """Translate a validated compat profile + GPU tier into deterministic wcos-run env vars."""
    p = validate_profile(profile)
    vulkan_capable = hwcheck_tier in ("Full", "virtual-kms")

    requested = p["d3d_backend"]
    if requested == "auto":
        effective_backend = "dxvk" if vulkan_capable else "wined3d"
    elif requested in ("dxvk", "vkd3d") and not vulkan_capable:
        # Fail-safe fallback when host hardware lacks Vulkan acceleration.
        effective_backend = "wined3d"
    else:
        effective_backend = requested

    env: dict[str, str] = {
        "WCOS_APP_ID": p["app_id"],
        "WCOS_D3D_BACKEND": effective_backend,
        "WCOS_GPU_PREFERENCE": p["gpu_preference"],
        "WCOS_WINVER": p["windows_version"],
        "WINEDLLOVERRIDES": p["offline_dll_overrides"],
    }

    if p["gpu_preference"] == "discrete":
        env["DRI_PRIME"] = "1"
    elif p["gpu_preference"] == "integrated":
        env["DRI_PRIME"] = "0"

    if p["hud_overlay"] == "fps":
        env["WCOS_FPS_OVERLAY"] = "fps"
        if effective_backend == "dxvk":
            env["DXVK_HUD"] = "fps"
    elif p["hud_overlay"] == "full":
        env["WCOS_FPS_OVERLAY"] = "full"
        if effective_backend == "dxvk":
            env["DXVK_HUD"] = "fps,frametimes,devinfo,memory"

    if p["dpi_override"] is not None:
        env["WCOS_DPI_OVERRIDE"] = str(p["dpi_override"])

    for k, v in p["extra_env"].items():
        env[k] = v

    return env


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="WCOS per-app compatibility & graphics profile manager")
    ap.add_argument("--profiles-dir", type=_raw_cli_path, default=DEFAULT_PROFILES_DIR)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_show = sub.add_parser("show", help="Show a profile (defaults if unset)")
    p_show.add_argument("app_id")

    p_set = sub.add_parser("set", help="Create or update a per-app profile")
    p_set.add_argument("app_id")
    p_set.add_argument("--d3d-backend", choices=VALID_D3D_BACKENDS)
    p_set.add_argument("--gpu-preference", choices=VALID_GPU_PREFERENCES)
    p_set.add_argument("--hud-overlay", choices=VALID_HUD_OVERLAYS)
    p_set.add_argument("--dpi-override", type=int)
    p_set.add_argument("--clear-dpi", action="store_true")
    p_set.add_argument("--windows-version", choices=VALID_WINVERS)

    p_reset = sub.add_parser("reset", help="Delete saved overrides for an app")
    p_reset.add_argument("app_id")

    sub.add_parser("list", help="List saved per-app profiles")

    p_env = sub.add_parser("env", help="Export resolved wcos-run environment variables")
    p_env.add_argument("app_id")
    p_env.add_argument("--gpu-tier", default="Full")

    return ap


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = _build_parser()
    args = ap.parse_args(argv)
    try:
        if args.cmd == "show":
            print(json.dumps(load_profile(args.profiles_dir, args.app_id), indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "set":
            prof = load_profile(args.profiles_dir, args.app_id)
            if args.d3d_backend is not None:
                prof["d3d_backend"] = args.d3d_backend
            if args.gpu_preference is not None:
                prof["gpu_preference"] = args.gpu_preference
            if args.hud_overlay is not None:
                prof["hud_overlay"] = args.hud_overlay
            if args.clear_dpi:
                prof["dpi_override"] = None
            elif args.dpi_override is not None:
                prof["dpi_override"] = args.dpi_override
            if args.windows_version is not None:
                prof["windows_version"] = args.windows_version
            save_profile(args.profiles_dir, prof)
            print(json.dumps(prof, indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "reset":
            removed = delete_profile(args.profiles_dir, args.app_id)
            print(json.dumps({"app_id": args.app_id, "removed": removed}, allow_nan=False))
            return 0
        if args.cmd == "list":
            print(json.dumps(list_profiles(args.profiles_dir), indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "env":
            prof = load_profile(args.profiles_dir, args.app_id)
            env = resolve_runtime_env(prof, hwcheck_tier=args.gpu_tier)
            print(json.dumps(env, indent=2, sort_keys=True, allow_nan=False))
            return 0
    except (ProfileError, OSError) as exc:
        msg = _scrub_user_path(exc)
        print(f"compat-profile: error: {msg}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
