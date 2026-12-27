#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 7 (P7-36): Controller-friendly full-screen game & app launch metadata helper.

Provides clean-room, offline-first metadata and launch descriptors so Shell's
controller-friendly full-screen launcher can browse installed Windows apps and
games, edit per-app gamepad/full-screen settings, and launch them safely through
`/usr/bin/wcos-open` (never bypassing `wcos-run` or the security scanner).

Schemas:
- Per-app config: `wcos-controller-app-v1` (atomic `0600`, `O_NOFOLLOW`)
- Catalog payload: `wcos-controller-launch-v1` (zero network, zero telemetry)
"""

from __future__ import annotations

import argparse
import errno
import json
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

from compat.apps import app_installer, compat_profile  # noqa: E402
from compat.launcher import profile_bridge  # noqa: E402

APP_SCHEMA_VERSION = "wcos-controller-app-v1"
CATALOG_SCHEMA_VERSION = "wcos-controller-launch-v1"
DEFAULT_CONTROLLER_DIR = Path("/var/lib/wcos-app/controller")
DEFAULT_INPUT_BY_ID_DIR = Path("/dev/input/by-id")

VALID_FULLSCREEN_MODES = ("borderless", "exclusive", "windowed")
VALID_CONTROLLER_PROFILES = ("auto", "gamepad", "kb-mouse-emulated", "disabled")
VALID_HUD_PRESETS = ("inherit", "none", "fps", "full")
VALID_SORT_CATEGORIES = ("game", "app", "utility")
SUPPORTED_HID_DRIVERS = ("xpad", "hid-playstation", "hid-nintendo", "generic-hid")

MAX_CONFIG_BYTES = 32 * 1024
MAX_LAUNCH_ARGS = 16
MAX_ARG_LEN = 128
FORBIDDEN_PATH_PREFIXES = ("/dev/", "/proc/", "/sys/")

NAVIGATION_HINTS = {
    "confirm": "A / Cross — Launch selected app",
    "back": "B / Circle — Back",
    "profile": "X / Square — Per-app graphics & controller settings",
    "search": "Y / Triangle — Filter library",
    "exit_fullscreen": "Menu / Options — Return to desktop",
}


class ControllerLaunchError(ValueError):
    """Raised when controller launch metadata or paths fail validation."""

    def __init__(self, message: str, code: str = "controller-launch-error") -> None:
        super().__init__(message)
        self.code = code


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

def _raw_cli_path(raw: str) -> Path:
    if not raw or not raw.strip() or "\x00" in raw or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise argparse.ArgumentTypeError("empty, whitespace-only, or control-character path refused")
    return Path(raw)


def _assert_safe_storage_path(path: Path) -> Path:
    raw = str(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ControllerLaunchError("refusing empty, whitespace-only, or control-character path", code="forbidden-path")
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ControllerLaunchError(f"refusing parent traversal in path: {_scrub_user_path(path)}", code="forbidden-path")
    for candidate in (str(path), re.sub(r"/+", "/", raw), os.path.abspath(str(path)), str(path.resolve(strict=False))):
        for prefix in FORBIDDEN_PATH_PREFIXES:
            if candidate == prefix.rstrip("/") or candidate.startswith(prefix):
                raise ControllerLaunchError(f"forbidden system path: {_scrub_user_path(path)}", code="forbidden-path")
    cur = Path(os.path.abspath(str(path)))
    for anc in cur.parents:
        if anc == Path(anc.anchor):
            break
        try:
            st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ControllerLaunchError(f"refusing non-directory ancestor: {anc}", code="forbidden-path") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ControllerLaunchError(f"refusing symlinked ancestor: {anc}", code="symlink-refused")
        if not stat.S_ISDIR(st.st_mode):
            raise ControllerLaunchError(f"refusing non-directory ancestor: {anc}", code="forbidden-path")
    try:
        t_st = os.lstat(str(path))
    except FileNotFoundError:
        t_st = None
    except NotADirectoryError as exc:
        raise ControllerLaunchError(f"refusing non-directory ancestor in path: {path}", code="forbidden-path") from exc
    if t_st is not None:
        if stat.S_ISLNK(t_st.st_mode):
            raise ControllerLaunchError(f"refusing symlink path: {path}", code="symlink-refused")
        if stat.S_ISFIFO(t_st.st_mode) or stat.S_ISSOCK(t_st.st_mode) or stat.S_ISBLK(t_st.st_mode) or stat.S_ISCHR(t_st.st_mode):
            raise ControllerLaunchError(f"refusing special file path: {path}", code="forbidden-path")
    return path


def default_controller_config(app_id: str) -> dict[str, Any]:
    try:
        app_id = compat_profile.validate_app_id(app_id)
    except compat_profile.ProfileError as exc:
        raise ControllerLaunchError(str(exc), code="invalid-app-id") from exc
    return {
        "schema": APP_SCHEMA_VERSION,
        "app_id": app_id,
        "show_in_big_screen": True,
        "fullscreen_mode": "borderless",
        "controller_profile": "auto",
        "supported_hid_drivers": list(SUPPORTED_HID_DRIVERS),
        "hud_preset": "inherit",
        "sort_category": "app",
        "launch_args": [],
    }


def validate_controller_config(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ControllerLaunchError("controller config must be a JSON object", code="invalid-config")
    if data.get("schema") != APP_SCHEMA_VERSION:
        raise ControllerLaunchError(
            f"unsupported controller config schema {data.get('schema')!r}; expected {APP_SCHEMA_VERSION!r}",
            code="unsupported-schema",
        )
    try:
        app_id = compat_profile.validate_app_id(data.get("app_id", ""))
    except compat_profile.ProfileError as exc:
        raise ControllerLaunchError(str(exc), code="invalid-app-id") from exc

    show_in_big_screen = data.get("show_in_big_screen", True)
    if not isinstance(show_in_big_screen, bool):
        raise ControllerLaunchError("show_in_big_screen must be boolean", code="invalid-field")

    fullscreen_mode = data.get("fullscreen_mode", "borderless")
    if fullscreen_mode not in VALID_FULLSCREEN_MODES:
        raise ControllerLaunchError(
            f"invalid fullscreen_mode {fullscreen_mode!r}; expected one of {VALID_FULLSCREEN_MODES}",
            code="invalid-field",
        )

    controller_profile = data.get("controller_profile", "auto")
    if controller_profile not in VALID_CONTROLLER_PROFILES:
        raise ControllerLaunchError(
            f"invalid controller_profile {controller_profile!r}; expected one of {VALID_CONTROLLER_PROFILES}",
            code="invalid-field",
        )

    raw_drivers = data.get("supported_hid_drivers", list(SUPPORTED_HID_DRIVERS))
    if not isinstance(raw_drivers, list) or not raw_drivers:
        raise ControllerLaunchError("supported_hid_drivers must be a non-empty list", code="invalid-field")
    drivers: list[str] = []
    for drv in raw_drivers:
        if not isinstance(drv, str) or drv not in SUPPORTED_HID_DRIVERS:
            raise ControllerLaunchError(
                f"unsupported HID driver {drv!r}; expected subset of {SUPPORTED_HID_DRIVERS}",
                code="invalid-field",
            )
        if drv not in drivers:
            drivers.append(drv)

    hud_preset = data.get("hud_preset", "inherit")
    if hud_preset not in VALID_HUD_PRESETS:
        raise ControllerLaunchError(
            f"invalid hud_preset {hud_preset!r}; expected one of {VALID_HUD_PRESETS}",
            code="invalid-field",
        )

    sort_category = data.get("sort_category", "app")
    if sort_category not in VALID_SORT_CATEGORIES:
        raise ControllerLaunchError(
            f"invalid sort_category {sort_category!r}; expected one of {VALID_SORT_CATEGORIES}",
            code="invalid-field",
        )

    raw_args = data.get("launch_args", [])
    if not isinstance(raw_args, list) or len(raw_args) > MAX_LAUNCH_ARGS:
        raise ControllerLaunchError(
            f"launch_args must be a list of <= {MAX_LAUNCH_ARGS} strings",
            code="invalid-field",
        )
    launch_args: list[str] = []
    for arg in raw_args:
        if not isinstance(arg, str) or not arg or len(arg) > MAX_ARG_LEN:
            raise ControllerLaunchError(
                f"each launch arg must be a non-empty string <= {MAX_ARG_LEN} chars",
                code="invalid-field",
            )
        if any(ord(c) < 32 or ord(c) == 127 for c in arg):
            raise ControllerLaunchError("control characters are forbidden in launch_args", code="invalid-field")
        launch_args.append(arg)

    return {
        "schema": APP_SCHEMA_VERSION,
        "app_id": app_id,
        "show_in_big_screen": show_in_big_screen,
        "fullscreen_mode": fullscreen_mode,
        "controller_profile": controller_profile,
        "supported_hid_drivers": drivers,
        "hud_preset": hud_preset,
        "sort_category": sort_category,
        "launch_args": launch_args,
    }


def config_path(controller_dir: Path, app_id: str) -> Path:
    _assert_safe_storage_path(controller_dir)
    try:
        app_id = compat_profile.validate_app_id(app_id)
    except compat_profile.ProfileError as exc:
        raise ControllerLaunchError(str(exc), code="invalid-app-id") from exc
    return controller_dir / f"{app_id}.json"


def load_controller_config(controller_dir: Path, app_id: str) -> dict[str, Any]:
    path = config_path(controller_dir, app_id)
    _assert_safe_storage_path(path)
    if not path.exists():
        return default_controller_config(app_id)
    try:
        fd = os.open(
            str(path),
            os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
        )
    except OSError as exc:
        raise ControllerLaunchError(f"cannot open controller config {path}: {exc.strerror or exc}", code="io-error") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ControllerLaunchError(f"config is not a regular file: {path}", code="not-regular-file")
        if (st.st_mode & 0o444) == 0:
            raise ControllerLaunchError(f"config is unreadable (mode 0000): {path}", code="io-error")
        if st.st_size > MAX_CONFIG_BYTES:
            raise ControllerLaunchError(f"config exceeds {MAX_CONFIG_BYTES} bytes: {path}", code="too-large")
        raw = os.read(fd, MAX_CONFIG_BYTES + 1).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ControllerLaunchError(f"config is not valid UTF-8: {exc}", code="invalid-utf8") from exc
    finally:
        os.close(fd)
    try:
        data = json.loads(raw, object_pairs_hook=_strict_json_pairs, parse_constant=_reject_json_constant)
    except ValueError as exc:
        raise ControllerLaunchError(f"config is not valid JSON: {exc}", code="invalid-json") from exc
    validated = validate_controller_config(data)
    if validated["app_id"] != app_id:
        raise ControllerLaunchError(
            f"config app_id {validated['app_id']!r} != requested {app_id!r}",
            code="app-id-mismatch",
        )
    return validated


def save_controller_config(controller_dir: Path, config: dict[str, Any]) -> Path:
    validated = validate_controller_config(config)
    _assert_safe_storage_path(controller_dir)
    existing_anc = None
    for cand in (controller_dir, *controller_dir.parents):
        if cand.exists():
            existing_anc = cand
            break
    if existing_anc is not None:
        try:
            sv = os.statvfs(str(existing_anc))
        except OSError:
            sv = None
        if sv is not None and isinstance(sv.f_flag, int) and (sv.f_flag & getattr(os, "ST_RDONLY", 1)):
            raise ControllerLaunchError(f"controller directory is on a read-only filesystem: {_scrub_user_path(existing_anc)}", code="io-error")
        st_anc = os.lstat(str(existing_anc))
        if stat.S_ISLNK(st_anc.st_mode):
            raise ControllerLaunchError(f"refusing symlinked ancestor directory: {_scrub_user_path(existing_anc)}", code="symlink-refused")
        if (st_anc.st_mode & 0o222) == 0 or not os.access(str(existing_anc), os.W_OK | os.X_OK):
            raise ControllerLaunchError(f"controller directory is not writable: {_scrub_user_path(existing_anc)}", code="io-error")
    controller_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if controller_dir.is_symlink():
        raise ControllerLaunchError(f"refusing symlink directory: {controller_dir}", code="symlink-refused")

    target = config_path(controller_dir, validated["app_id"])
    try:
        st_dst = os.lstat(str(target))
        if stat.S_ISLNK(st_dst.st_mode):
            raise ControllerLaunchError(f"refusing symlink config: {target}", code="symlink-refused")
        if not stat.S_ISREG(st_dst.st_mode):
            raise ControllerLaunchError(f"refusing non-regular config target: {target}", code="non-regular-refused")
    except FileNotFoundError:
        pass

    payload = (json.dumps(validated, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    tmp_name = str(controller_dir / f".{target.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}")
    fd = os.open(
        tmp_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
        0o600,
    )
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, getattr(errno, "ENOSYS", errno.EOPNOTSUPP)):
                raise
        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while saving controller config")
            written += n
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


def delete_controller_config(controller_dir: Path, app_id: str) -> bool:
    path = config_path(controller_dir, app_id)
    _assert_safe_storage_path(path)
    if not path.exists():
        return False
    if path.is_dir():
        raise ControllerLaunchError(f"refusing directory config target: {_scrub_user_path(path)}", code="non-regular-refused")
    path.unlink()
    return True


def _classify_controller_driver(name: str) -> str:
    low = name.lower()
    if any(tok in low for tok in ("xbox", "x-box", "xpad", "microsoft_controller", "360_controller")):
        return "xpad"
    if any(tok in low for tok in ("dualsense", "dualshock", "sony", "playstation", "ps4", "ps5")):
        return "hid-playstation"
    if any(tok in low for tok in ("nintendo", "switch", "joy-con", "joycon", "pro_controller")):
        return "hid-nintendo"
    return "generic-hid"


def probe_connected_controllers(input_dir: Path = DEFAULT_INPUT_BY_ID_DIR) -> list[dict[str, str]]:
    """Read-only directory scan for connected gamepad/joystick nodes (never opens devices)."""
    try:
        if not input_dir.exists() or not input_dir.is_dir():
            return []
        with os.scandir(str(input_dir)) as it:
            entries = sorted(it, key=lambda e: e.name)
    except OSError:
        return []
    found: list[dict[str, str]] = []
    for entry in entries:
        low = entry.name.lower()
        if not (low.endswith("-event-joystick") or low.endswith("-joystick") or "gamepad" in low):
            continue
        found.append(
            {
                "device_name": entry.name,
                "driver_hint": _classify_controller_driver(entry.name),
            }
        )
    return found


def build_controller_catalog(
    *,
    state_root: Path = app_installer.DEFAULT_STATE_ROOT,
    profiles_dir: Path | None = None,
    controller_dir: Path | None = None,
    cache_root: Path | None = None,
    gpu_tier: str | None = None,
    hwcheck_path: Path = profile_bridge.DEFAULT_HWCHECK_PATH,
    input_dir: Path = DEFAULT_INPUT_BY_ID_DIR,
    only_visible: bool = False,
) -> dict[str, Any]:
    """Build the controller-friendly full-screen launch catalog (`wcos-controller-launch-v1`)."""
    _assert_safe_storage_path(state_root)
    pdir = profiles_dir if profiles_dir is not None else (state_root / "profiles")
    cdir = controller_dir if controller_dir is not None else (state_root / "controller")
    _assert_safe_storage_path(pdir)
    _assert_safe_storage_path(cdir)

    installed = app_installer.list_apps(state_root=state_root)
    detected = probe_connected_controllers(input_dir=input_dir)
    resolved_tier = gpu_tier if gpu_tier is not None else profile_bridge.read_hwcheck_tier(hwcheck_path)

    category_order = {"game": 0, "app": 1, "utility": 2}
    items: list[dict[str, Any]] = []
    for rec in installed:
        app_id = rec["app_id"]
        ctrl = load_controller_config(cdir, app_id)
        if only_visible and not ctrl["show_in_big_screen"]:
            continue

        bridge = profile_bridge.build_launch_plan(
            app_id=app_id,
            profiles_dir=pdir,
            gpu_tier=resolved_tier,
            hwcheck_path=hwcheck_path,
            cache_root=cache_root if cache_root is not None else Path("/var/lib/wcos-app/shader-cache"),
            ensure_cache_dirs=False,
        )
        effective_hud = (
            bridge["profile"]["hud_overlay"]
            if ctrl["hud_preset"] == "inherit"
            else ctrl["hud_preset"]
        )
        launch_env = dict(bridge["env"])
        launch_env["WCOS_FULLSCREEN_MODE"] = ctrl["fullscreen_mode"]
        launch_env["WCOS_CONTROLLER_PROFILE"] = ctrl["controller_profile"]
        if effective_hud == "none":
            launch_env.pop("MANGOHUD", None)
            launch_env.pop("MANGOHUD_CONFIG", None)
        elif effective_hud == "fps":
            launch_env["MANGOHUD"] = "1"
            launch_env["MANGOHUD_CONFIG"] = "fps_only,no_display=0"
        elif effective_hud == "full":
            launch_env["MANGOHUD"] = "1"
            launch_env["MANGOHUD_CONFIG"] = "fps,frametime,cpu_stats,gpu_stats"

        launch_argv = ["/usr/bin/wcos-open", "start", app_id, *ctrl["launch_args"]]

        items.append(
            {
                "app_id": app_id,
                "display_name": rec["display_name"],
                "arch": rec["arch"],
                "sort_category": ctrl["sort_category"],
                "show_in_big_screen": ctrl["show_in_big_screen"],
                "fullscreen_mode": ctrl["fullscreen_mode"],
                "controller_profile": ctrl["controller_profile"],
                "supported_hid_drivers": ctrl["supported_hid_drivers"],
                "effective_hud": effective_hud,
                "d3d_backend": bridge["profile"]["d3d_backend"],
                "launch_via": "/usr/bin/wcos-open",
                "scanner_enforced": True,
                "launch_argv": launch_argv,
                "env": launch_env,
            }
        )

    items.sort(key=lambda it: (category_order.get(it["sort_category"], 9), it["display_name"].lower(), it["app_id"]))
    return {
        "schema": CATALOG_SCHEMA_VERSION,
        "offline_only": True,
        "telemetry_enabled": False,
        "gpu_tier": resolved_tier,
        "hid_drivers_supported": list(SUPPORTED_HID_DRIVERS),
        "detected_controllers": detected,
        "navigation_hints": dict(NAVIGATION_HINTS),
        "counts": {
            "items": len(items),
            "detected_controllers": len(detected),
        },
        "items": items,
    }


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(
        description="WCOS controller-friendly full-screen game/app launch metadata helper (P7-36, offline-only)."
    )
    ap.add_argument("--state-root", type=_raw_cli_path, default=app_installer.DEFAULT_STATE_ROOT)
    ap.add_argument("--profiles-dir", type=_raw_cli_path, default=None)
    ap.add_argument("--controller-dir", type=_raw_cli_path, default=None)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_show = sub.add_parser("show", help="Show controller launch metadata for an app")
    p_show.add_argument("app_id")

    p_set = sub.add_parser("set", help="Update per-app controller & full-screen launch metadata")
    p_set.add_argument("app_id")
    p_set.add_argument("--fullscreen-mode", choices=VALID_FULLSCREEN_MODES)
    p_set.add_argument("--controller-profile", choices=VALID_CONTROLLER_PROFILES)
    p_set.add_argument("--hud-preset", choices=VALID_HUD_PRESETS)
    p_set.add_argument("--sort-category", choices=VALID_SORT_CATEGORIES)
    p_set.add_argument("--visible", choices=("true", "false"))
    p_set.add_argument("--launch-arg", action="append", default=None, help="Repeatable safe launch arg (replaces list)")

    p_reset = sub.add_parser("reset", help="Reset per-app controller metadata to defaults")
    p_reset.add_argument("app_id")

    p_cat = sub.add_parser("catalog", help="Build full-screen controller launch catalog JSON")
    p_cat.add_argument("--gpu-tier", default=None)
    p_cat.add_argument("--hwcheck", type=_raw_cli_path, default=profile_bridge.DEFAULT_HWCHECK_PATH)
    p_cat.add_argument("--cache-root", type=_raw_cli_path, default=None)
    p_cat.add_argument("--input-dir", type=_raw_cli_path, default=DEFAULT_INPUT_BY_ID_DIR)
    p_cat.add_argument("--only-visible", action="store_true")

    args = ap.parse_args(argv)
    cdir = args.controller_dir if args.controller_dir is not None else (args.state_root / "controller")
    try:
        if args.cmd == "show":
            print(json.dumps(load_controller_config(cdir, args.app_id), indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "set":
            cfg = load_controller_config(cdir, args.app_id)
            if args.fullscreen_mode is not None:
                cfg["fullscreen_mode"] = args.fullscreen_mode
            if args.controller_profile is not None:
                cfg["controller_profile"] = args.controller_profile
            if args.hud_preset is not None:
                cfg["hud_preset"] = args.hud_preset
            if args.sort_category is not None:
                cfg["sort_category"] = args.sort_category
            if args.visible is not None:
                cfg["show_in_big_screen"] = args.visible == "true"
            if args.launch_arg is not None:
                cfg["launch_args"] = list(args.launch_arg)
            save_controller_config(cdir, cfg)
            print(json.dumps(cfg, indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "reset":
            deleted = delete_controller_config(cdir, args.app_id)
            print(json.dumps({"app_id": args.app_id, "reset": True, "removed_file": deleted}, indent=2, allow_nan=False))
            return 0
        if args.cmd == "catalog":
            cat = build_controller_catalog(
                state_root=args.state_root,
                profiles_dir=args.profiles_dir,
                controller_dir=cdir,
                cache_root=args.cache_root,
                gpu_tier=args.gpu_tier,
                hwcheck_path=args.hwcheck,
                input_dir=args.input_dir,
                only_visible=args.only_visible,
            )
            print(json.dumps(cat, indent=2, sort_keys=True, allow_nan=False))
            return 0
    except (
        ControllerLaunchError,
        app_installer.InstallError,
        compat_profile.ProfileError,
        profile_bridge.BridgeError,
        OSError,
    ) as exc:
        print(f"controller-launch: error: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
