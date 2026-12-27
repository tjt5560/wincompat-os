#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Fast (<5s), offline, zero-network WCOS Compatibility System Check.

Designed for both standalone CLI use (`--json`, optional `--out`) and direct
Python import (`run_compat_system_check(...)` / `run_check(...)`) by the
unified `wcos_system_check.py` diagnostic bundle runner.

Reports four structured `pass` | `warn` | `fail` checks:
  1. `wine_binfmt`     - Wine binary, `wcos-run` launcher, and binfmt_misc PE
                         (`MZ`) registration / config (never raw `wine`).
  2. `wayland_display` - Wayland display socket readiness (DN-0003:
                         `/run/wcos-app-display/wayland-0` or session Wayland
                         socket; no X11 fallback).
  3. `gpu_tier`        - GPU capability tier & D3D backend recommendation via
                         `wcos_d3d.read_hwcheck_report()`.
  4. `peloader_sanity` - Clean-room `wcos-peload` valid-PE32+ parse sanity and
                         fail-closed truncated-PE rejection.

Fail-closed path boundaries:
  - Refuses `..` traversal, symlinks, symlinked ancestors, and raw/resolved
    `/dev`, `/proc`, `/sys` paths on all user-supplied paths (only read-only
    `/proc/sys/fs/binfmt_misc/*` is inspected for live binfmt_misc status).
  - Bounded file reads (`O_RDONLY | O_NOFOLLOW | O_CLOEXEC`).
  - Atomic `0700`/`0600` `--out` writes with zero temp-file residue.
  - Zero network imports and zero PII in output (no usernames, hostnames,
    IPs, MACs, or `/home/<user>` paths).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import errno
import os
import re
import pathlib
import secrets
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any

SCHEMA_VERSION = "1"
COMPONENT = "compat"
STATUS_PASS = "pass"
STATUS_WARN = "warn"
STATUS_FAIL = "fail"
VALID_STATUSES = frozenset({STATUS_PASS, STATUS_WARN, STATUS_FAIL})

MAX_TEXT_BYTES = 1024 * 1024  # 1 MiB cap for configs / reports
PELOAD_TIMEOUT_S = 3.0

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_WINE_PATHS = ("/usr/bin/wine", "/usr/bin/wine64")
DEFAULT_LAUNCHER_PATHS = (
    "/usr/bin/wcos-run",
    str(REPO_ROOT / "compat" / "launcher" / "wcos-run"),
)
DEFAULT_BINFMT_CONF_PATHS = (
    "/usr/lib/binfmt.d/wcos-wine.conf",
    "/etc/binfmt.d/wcos-wine.conf",
    str(REPO_ROOT / "kernel" / "systemd-image" / "wine" / "wcos-wine.binfmt.conf"),
)
DEFAULT_BINFMT_ENTRY_PATHS = (
    "/proc/sys/fs/binfmt_misc/wcos-wine",
    "/proc/sys/fs/binfmt_misc/DOSWin",
)
DEFAULT_WAYLAND_SOCKET = "/run/wcos-app-display/wayland-0"
DEFAULT_HWCHECK_PATH = "/run/wcos-hwcheck.json"
DEFAULT_PELOAD_PATHS = (
    "/usr/bin/wcos-peload",
    str(REPO_ROOT / "compat" / "peloader" / "build" / "wcos-peload"),
)

_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")
_ALLOWED_BINFMT_PROC_PREFIX = "/proc/sys/fs/binfmt_misc/"


class UnsafePathError(ValueError):
    """Raised when a supplied path violates fail-closed boundary rules."""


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

def _is_forbidden_sys_path(raw: str, *, allow_binfmt_proc: bool = False) -> bool:
    norm = os.path.normpath(raw)
    if allow_binfmt_proc and norm.startswith(_ALLOWED_BINFMT_PROC_PREFIX):
        # Must be a single child name directly under /proc/sys/fs/binfmt_misc/
        tail = norm[len(_ALLOWED_BINFMT_PROC_PREFIX) :]
        if tail and "/" not in tail and tail not in (".", ".."):
            return False
    for pref in _FORBIDDEN_SYS_PREFIXES:
        if norm == pref or norm.startswith(pref + "/"):
            return True
    return False


def _assert_safe_path(
    path: str | os.PathLike[str],
    label: str,
    *,
    allow_binfmt_proc: bool = False,
    check_ancestors: bool = True,
    allow_socket: bool = False,
) -> pathlib.Path:
    raw = os.fspath(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise UnsafePathError(f"{label}: empty, whitespace-only, or control-character path")
    p = pathlib.Path(raw)
    if ".." in p.parts or ".." in raw.replace("\\", "/").split("/"):
        raise UnsafePathError(f"{label}: parent traversal '..' refused")
    if _is_forbidden_sys_path(raw, allow_binfmt_proc=allow_binfmt_proc) or _is_forbidden_sys_path(re.sub(r"/+", "/", raw), allow_binfmt_proc=allow_binfmt_proc):
        raise UnsafePathError(f"{label}: system path refused")
    abs_raw = os.path.abspath(raw)
    if _is_forbidden_sys_path(abs_raw, allow_binfmt_proc=allow_binfmt_proc):
        raise UnsafePathError(f"{label}: system path refused")
    try:
        resolved = str(p.resolve(strict=False))
    except OSError as exc:
        raise UnsafePathError(f"{label}: cannot resolve path: {_scrub_user_path(exc)}") from exc
    if _is_forbidden_sys_path(resolved, allow_binfmt_proc=allow_binfmt_proc):
        raise UnsafePathError(f"{label}: resolved system path refused")

    if check_ancestors:
        cur = pathlib.Path(abs_raw)
        # Check target itself if it exists, plus every existing ancestor
        for cand in (cur, *cur.parents):
            if cand == pathlib.Path(cand.anchor):
                break
            try:
                st = os.lstat(str(cand))
            except FileNotFoundError:
                continue
            except NotADirectoryError as exc:
                raise UnsafePathError(f"{label}: non-directory ancestor refused") from exc
            except OSError as exc:
                raise UnsafePathError(f"{label}: stat failed: {_scrub_user_path(exc)}") from exc
            if stat.S_ISLNK(st.st_mode):
                raise UnsafePathError(f"{label}: symlink refused")
            if cand != cur and not stat.S_ISDIR(st.st_mode):
                raise UnsafePathError(f"{label}: non-directory ancestor refused")
            if cand == cur:
                if (
                    stat.S_ISFIFO(st.st_mode)
                    or (stat.S_ISSOCK(st.st_mode) and not allow_socket)
                    or stat.S_ISBLK(st.st_mode)
                    or stat.S_ISCHR(st.st_mode)
                ):
                    raise UnsafePathError(f"{label}: special file refused")
    return pathlib.Path(abs_raw)


def _read_regular_text_capped(
    path: pathlib.Path,
    label: str,
    *,
    max_bytes: int = MAX_TEXT_BYTES,
    allow_binfmt_proc: bool = False,
) -> str:
    safe = _assert_safe_path(path, label, allow_binfmt_proc=allow_binfmt_proc)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(str(safe), flags)
    except OSError as exc:
        raise UnsafePathError(f"{label}: open failed ({exc.strerror})") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise UnsafePathError(f"{label}: non-regular file refused")
        if (st.st_mode & 0o444) == 0:
            raise UnsafePathError(f"{label}: unreadable file (mode 0000) refused")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise UnsafePathError(f"{label}: exceeds {max_bytes} byte cap")
            chunks.append(buf)
    finally:
        os.close(fd)
    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UnsafePathError(f"{label}: invalid UTF-8") from exc


def _redact_path(path: str | os.PathLike[str] | None) -> str | None:
    if not path:
        return None
    s = os.fspath(path)
    home = os.environ.get("HOME", "")
    if home and (s == home or s.startswith(home.rstrip("/") + "/")):
        return "~" + s[len(home.rstrip("/")) :]
    # Also redact /home/<user>/, /run/media/<user>/, and /media/<user>/ prefixes
    parts = pathlib.Path(s).parts
    if len(parts) >= 3 and parts[0] == "/" and parts[1] == "home":
        return str(pathlib.Path("~", *parts[3:]))
    if len(parts) >= 4 and parts[0] == "/" and parts[1] == "run" and parts[2] == "media":
        return str(pathlib.Path("/run/media/<user>", *parts[4:]))
    if len(parts) >= 3 and parts[0] == "/" and parts[1] == "Users":
        return str(pathlib.Path("/Users/<user>", *parts[3:]))
    if len(parts) >= 3 and parts[0] == "/" and parts[1] == "media":
        return str(pathlib.Path("/media/<user>", *parts[3:]))
    return _scrub_user_path(s)


def _load_wcos_d3d() -> Any:
    d3d_path = REPO_ROOT / "compat" / "launcher" / "wcos_d3d.py"
    if not d3d_path.is_file():
        d3d_path = pathlib.Path("/usr/lib/wcos/wcos_d3d.py")
    spec = importlib.util.spec_from_file_location("_wcos_d3d_syschk", str(d3d_path))
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _parse_binfmt_conf(text: str) -> dict[str, Any]:
    """Parse a systemd binfmt.d line (:name:M:offset:magic:mask:interpreter:flags)."""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        sep = line[0]
        parts = line.split(sep)
        # ['', name, type, offset, magic, mask, interpreter, flags]
        if len(parts) >= 8:
            return {
                "name": parts[1],
                "type": parts[2],
                "offset": parts[3],
                "magic": parts[4],
                "interpreter": parts[6],
                "flags": parts[7],
            }
    return {}


def _parse_binfmt_proc_entry(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line in ("enabled", "disabled"):
            out["state"] = line
        elif line.startswith("interpreter "):
            out["interpreter"] = line.split(" ", 1)[1].strip()
        elif line.startswith("flags:"):
            out["flags"] = line.split(":", 1)[1].strip()
        elif line.startswith("magic "):
            out["magic"] = line.split(" ", 1)[1].strip().lower()
    return out


def _check_wine_binfmt(
    *,
    wine_bin: str | None = None,
    launcher_bin: str | None = None,
    binfmt_conf: str | None = None,
    binfmt_entry: str | None = None,
) -> dict[str, Any]:
    details: dict[str, Any] = {
        "wine_present": False,
        "launcher_present": False,
        "binfmt_conf_valid": False,
        "binfmt_live_enabled": False,
    }
    try:
        # 1. Wine binary
        found_wine: pathlib.Path | None = None
        if wine_bin is not None:
            cand = _assert_safe_path(wine_bin, "wine_bin")
            if cand.is_file() and os.access(str(cand), os.X_OK):
                found_wine = cand
        else:
            for c in DEFAULT_WINE_PATHS:
                p = pathlib.Path(c)
                if p.exists() and not p.is_symlink() and os.access(str(p), os.X_OK):
                    found_wine = p
                    break
            if found_wine is None:
                which_w = shutil.which("wine") or shutil.which("wine64")
                if which_w:
                    found_wine = pathlib.Path(which_w)
        details["wine_present"] = found_wine is not None

        # 2. wcos-run launcher
        found_launcher: pathlib.Path | None = None
        if launcher_bin is not None:
            cand = _assert_safe_path(launcher_bin, "launcher_bin")
            if cand.is_file() and os.access(str(cand), os.X_OK):
                found_launcher = cand
        else:
            for c in DEFAULT_LAUNCHER_PATHS:
                p = pathlib.Path(c)
                if p.exists() and not p.is_symlink() and os.access(str(p), os.X_OK):
                    found_launcher = p
                    break
        details["launcher_present"] = found_launcher is not None

        # 3. binfmt.d config
        conf_parsed: dict[str, Any] = {}
        conf_candidates = [binfmt_conf] if binfmt_conf is not None else list(DEFAULT_BINFMT_CONF_PATHS)
        for c in conf_candidates:
            p = pathlib.Path(c)
            if binfmt_conf is not None:
                text = _read_regular_text_capped(p, "binfmt_conf")
                conf_parsed = _parse_binfmt_conf(text)
                break
            if p.exists():
                text = _read_regular_text_capped(p, "binfmt_conf")
                conf_parsed = _parse_binfmt_conf(text)
                break
        if conf_parsed:
            interp = conf_parsed.get("interpreter", "")
            magic = conf_parsed.get("magic", "")
            flags = conf_parsed.get("flags", "")
            details["binfmt_conf_interpreter"] = interp
            details["binfmt_conf_flags"] = flags
            if interp.endswith("/wine") or interp.endswith("/wine64"):
                return {
                    "id": "wine_binfmt",
                    "name": "Wine & binfmt_misc",
                    "status": STATUS_FAIL,
                    "summary": "binfmt_misc config points directly to raw Wine instead of wcos-run",
                    "details": details,
                }
            if interp == "/usr/bin/wcos-run" and magic in ("MZ", "\\x4d\\x5a", "4d5a") and "F" in flags:
                details["binfmt_conf_valid"] = True

        # 4. Live binfmt_misc kernel entry
        entry_parsed: dict[str, Any] = {}
        entry_candidates = [binfmt_entry] if binfmt_entry is not None else list(DEFAULT_BINFMT_ENTRY_PATHS)
        for c in entry_candidates:
            p = pathlib.Path(c)
            if binfmt_entry is not None:
                text = _read_regular_text_capped(p, "binfmt_entry", allow_binfmt_proc=True)
                entry_parsed = _parse_binfmt_proc_entry(text)
                break
            if p.exists():
                text = _read_regular_text_capped(p, "binfmt_entry", allow_binfmt_proc=True)
                entry_parsed = _parse_binfmt_proc_entry(text)
                break
        if entry_parsed:
            interp = entry_parsed.get("interpreter", "")
            details["binfmt_live_state"] = entry_parsed.get("state", "unknown")
            details["binfmt_live_interpreter"] = interp
            if interp.endswith("/wine") or interp.endswith("/wine64"):
                return {
                    "id": "wine_binfmt",
                    "name": "Wine & binfmt_misc",
                    "status": STATUS_FAIL,
                    "summary": "Live binfmt_misc handler points directly to raw Wine instead of wcos-run",
                    "details": details,
                }
            if (
                entry_parsed.get("state") == "enabled"
                and interp == "/usr/bin/wcos-run"
                and entry_parsed.get("magic") == "4d5a"
            ):
                details["binfmt_live_enabled"] = True

    except UnsafePathError as exc:
        details["error"] = str(exc)
        return {
            "id": "wine_binfmt",
            "name": "Wine & binfmt_misc",
            "status": STATUS_FAIL,
            "summary": f"Unsafe path rejected: {exc}",
            "details": details,
        }

    if details["wine_present"] and details["launcher_present"] and (
        details["binfmt_live_enabled"] or details["binfmt_conf_valid"]
    ):
        return {
            "id": "wine_binfmt",
            "name": "Wine & binfmt_misc",
            "status": STATUS_PASS,
            "summary": "Wine, wcos-run launcher, and PE binfmt_misc handler are ready",
            "details": details,
        }
    if details["launcher_present"] and details["binfmt_conf_valid"]:
        return {
            "id": "wine_binfmt",
            "name": "Wine & binfmt_misc",
            "status": STATUS_WARN,
            "summary": "wcos-run and binfmt.d config are valid, but Wine or live binfmt_misc is absent on this host",
            "details": details,
        }
    return {
        "id": "wine_binfmt",
        "name": "Wine & binfmt_misc",
        "status": STATUS_FAIL,
        "summary": "Wine/binfmt_misc readiness incomplete (launcher or binfmt config missing/invalid)",
        "details": details,
    }


def _check_wayland_display(
    *,
    wayland_socket: str | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    e = os.environ if env is None else env
    has_wayland_env = bool(e.get("WAYLAND_DISPLAY"))
    has_x11_env = bool(e.get("DISPLAY"))
    details: dict[str, Any] = {
        "wayland_env_set": has_wayland_env,
        "x11_display_set": has_x11_env,
        "socket_present": False,
        "socket_is_unix": False,
        "x11_fallback_disabled": True,
    }

    explicit = wayland_socket is not None
    candidates: list[str] = []
    if wayland_socket is not None:
        candidates.append(wayland_socket)
    else:
        candidates.append(DEFAULT_WAYLAND_SOCKET)
        xdg_rt = e.get("XDG_RUNTIME_DIR", "")
        wl_disp = e.get("WAYLAND_DISPLAY", "")
        if xdg_rt and wl_disp and "/" not in wl_disp and ".." not in wl_disp:
            candidates.append(os.path.join(xdg_rt, wl_disp))

    for cand in candidates:
        try:
            safe = _assert_safe_path(cand, "wayland_socket", allow_socket=True)
        except UnsafePathError as exc:
            details["error"] = str(exc)
            return {
                "id": "wayland_display",
                "name": "Wayland Display",
                "status": STATUS_FAIL,
                "summary": f"Unsafe Wayland socket path rejected: {exc}",
                "details": details,
            }
        try:
            st = os.lstat(str(safe))
        except FileNotFoundError:
            continue
        except OSError as exc:
            details["error"] = str(exc)
            return {
                "id": "wayland_display",
                "name": "Wayland Display",
                "status": STATUS_FAIL,
                "summary": f"Wayland socket stat failed: {exc.strerror}",
                "details": details,
            }
        details["socket_present"] = True
        details["socket_path"] = _redact_path(safe)
        if stat.S_ISSOCK(st.st_mode):
            details["socket_is_unix"] = True
            return {
                "id": "wayland_display",
                "name": "Wayland Display",
                "status": STATUS_PASS,
                "summary": "Wayland display socket is active (DN-0003, no X11 fallback)",
                "details": details,
            }
        return {
            "id": "wayland_display",
            "name": "Wayland Display",
            "status": STATUS_FAIL,
            "summary": "Wayland socket path exists but is not a UNIX socket",
            "details": details,
        }

    if explicit:
        return {
            "id": "wayland_display",
            "name": "Wayland Display",
            "status": STATUS_WARN,
            "summary": "Configured Wayland socket is not present (headless or desktop not started)",
            "details": details,
        }
    return {
        "id": "wayland_display",
        "name": "Wayland Display",
        "status": STATUS_WARN,
        "summary": "No active Wayland socket found (headless or desktop session not started)",
        "details": details,
    }


def _check_gpu_tier(*, hwcheck_report: str | None = None) -> dict[str, Any]:
    explicit = hwcheck_report is not None
    target = hwcheck_report if explicit else DEFAULT_HWCHECK_PATH
    details: dict[str, Any] = {
        "tier": "Unsupported",
        "recommended_backend": "wined3d-sw",
        "nouveau_only": False,
        "report_present": False,
    }
    try:
        safe = _assert_safe_path(target, "hwcheck_report")
    except UnsafePathError as exc:
        details["error"] = str(exc)
        return {
            "id": "gpu_tier",
            "name": "GPU Tier & Direct3D Backend",
            "status": STATUS_FAIL,
            "summary": f"Unsafe hwcheck report path rejected: {exc}",
            "details": details,
        }

    d3d = _load_wcos_d3d()
    if d3d is None:
        details["error"] = "wcos_d3d_unavailable"
        return {
            "id": "gpu_tier",
            "name": "GPU Tier & Direct3D Backend",
            "status": STATUS_FAIL,
            "summary": "wcos_d3d module could not be loaded",
            "details": details,
        }

    if not safe.exists():
        if explicit:
            details["error"] = "hwcheck_missing"
            return {
                "id": "gpu_tier",
                "name": "GPU Tier & Direct3D Backend",
                "status": STATUS_FAIL,
                "summary": "Requested hwcheck report does not exist",
                "details": details,
            }
        return {
            "id": "gpu_tier",
            "name": "GPU Tier & Direct3D Backend",
            "status": STATUS_WARN,
            "summary": "Hardware check report not generated yet (defaulting to software fallback)",
            "details": details,
        }

    rep = d3d.read_hwcheck_report(safe)
    tier = str(rep.get("tier") or "Unsupported")
    err = rep.get("error")
    nouveau = bool(d3d.is_nvidia_nouveau_only(rep))
    gpus_list = [g for g in (rep.get("gpus") or []) if isinstance(g, dict)]
    vendors = {str(g.get("vendor") or "").strip().lower() for g in gpus_list if str(g.get("vendor") or "").strip()}
    drivers = {str(g.get("driver") or "").strip().lower() for g in gpus_list if str(g.get("driver") or "").strip()}
    details["report_present"] = True
    details["tier"] = tier
    details["nouveau_only"] = nouveau
    details["gpu_count"] = len(gpus_list)
    details["hybrid_gpu"] = len(gpus_list) >= 2 and (len(vendors) >= 2 or len(drivers) >= 2)
    if err:
        details["error"] = str(err)
        return {
            "id": "gpu_tier",
            "name": "GPU Tier & Direct3D Backend",
            "status": STATUS_FAIL,
            "summary": f"Invalid or unsafe hwcheck report ({err})",
            "details": details,
        }

    if tier == "Full":
        if nouveau:
            details["recommended_backend"] = "wined3d"
            return {
                "id": "gpu_tier",
                "name": "GPU Tier & Direct3D Backend",
                "status": STATUS_WARN,
                "summary": "GPU tier Full on nouveau (falling back to WineD3D; DXVK disabled)",
                "details": details,
            }
        details["recommended_backend"] = "dxvk"
        return {
            "id": "gpu_tier",
            "name": "GPU Tier & Direct3D Backend",
            "status": STATUS_PASS,
            "summary": "GPU tier Full ready (DXVK hardware acceleration available)",
            "details": details,
        }
    if tier in ("virtual-kms", "Desktop-only"):
        details["recommended_backend"] = "wined3d"
        return {
            "id": "gpu_tier",
            "name": "GPU Tier & Direct3D Backend",
            "status": STATUS_PASS,
            "summary": f"GPU tier {tier} ready (WineD3D backend)",
            "details": details,
        }
    if tier == "virtual-basic":
        details["recommended_backend"] = "wined3d-sw"
        return {
            "id": "gpu_tier",
            "name": "GPU Tier & Direct3D Backend",
            "status": STATUS_WARN,
            "summary": "GPU tier is virtual-basic (software rendering fallback)",
            "details": details,
        }
    return {
        "id": "gpu_tier",
        "name": "GPU Tier & Direct3D Backend",
        "status": STATUS_WARN,
        "summary": f"GPU tier reported as {tier}",
        "details": details,
    }


def _build_minimal_pe64() -> bytes:
    """Build a minimal clean-room PE32+ executable in memory for loader sanity."""
    pe_off = 0x80
    dos = bytearray(pe_off)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, pe_off)
    sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0x0022)
    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x20B)        # PE32+
    struct.pack_into("<I", opt, 16, 0x1000)      # AddressOfEntryPoint
    struct.pack_into("<Q", opt, 24, 0x140000000) # ImageBase
    struct.pack_into("<I", opt, 32, 0x1000)      # SectionAlignment
    struct.pack_into("<I", opt, 36, 0x200)       # FileAlignment
    struct.pack_into("<H", opt, 40, 6)           # MajorOSVersion
    struct.pack_into("<H", opt, 48, 6)           # MajorSubsystemVersion
    struct.pack_into("<I", opt, 56, 0x2000)      # SizeOfImage
    struct.pack_into("<I", opt, 60, 0x200)       # SizeOfHeaders
    struct.pack_into("<H", opt, 68, 3)           # Subsystem = windows-cui
    struct.pack_into("<I", opt, 108, 16)         # NumberOfRvaAndSizes
    sec = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        0x10,
        0x1000,
        0x200,
        0x200,
        0,
        0,
        0,
        0,
        0x60000020,
    )
    hdr = bytes(dos) + sig + coff + bytes(opt) + sec
    return hdr.ljust(0x200, b"\x00") + b"\xC3".ljust(0x200, b"\x00")


def _ensure_default_peload() -> pathlib.Path | None:
    """Build the in-tree wcos-peload from tracked sources when a clean checkout has not built it.

    Only compat/peloader/build/wcos-peload is created, from compat/peloader/src with the local gcc.
    An explicitly configured --peload path is never created. Returns the binary path or None.
    """
    default = REPO_ROOT / "compat" / "peloader" / "build" / "wcos-peload"
    if default.exists() or default.is_symlink():
        return default if default.is_file() and not default.is_symlink() and os.access(str(default), os.X_OK) else None
    src_dir = REPO_ROOT / "compat" / "peloader" / "src"
    srcs = [src_dir / n for n in ("pe.c", "loader.c", "win32.c", "main.c")]
    cc = shutil.which("gcc")
    if cc is None or not all(x.is_file() and not x.is_symlink() for x in srcs):
        return None
    build_dir = default.parent
    tmp: str | None = None
    try:
        build_dir.mkdir(mode=0o755, exist_ok=True)
        if build_dir.is_symlink() or not build_dir.is_dir():
            return None
        fd, tmp = tempfile.mkstemp(prefix=".wcos-peload.", dir=str(build_dir))
        os.close(fd)
        cp = subprocess.run(
            [cc, "-O2", "-g", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-o", tmp] + [str(x) for x in srcs],
            capture_output=True,
            timeout=300,
            check=False,
        )
        if cp.returncode != 0 or not os.path.isfile(tmp):
            return None
        os.chmod(tmp, 0o755)
        os.replace(tmp, str(default))
    except (OSError, subprocess.SubprocessError):
        return None
    finally:
        if tmp is not None:
            try:
                if os.path.lexists(tmp):
                    os.unlink(tmp)
            except OSError:
                pass
    if default.is_file() and not default.is_symlink() and os.access(str(default), os.X_OK):
        return default
    return None


def _check_peloader_sanity(
    *,
    peload_bin: str | None = None,
    sample_pe: str | None = None,
) -> dict[str, Any]:
    details: dict[str, Any] = {
        "peload_present": False,
        "valid_pe_parsed": False,
        "truncated_pe_rejected": False,
    }
    try:
        found_peload: pathlib.Path | None = None
        if peload_bin is not None:
            cand = _assert_safe_path(peload_bin, "peload_bin")
            if cand.is_file() and os.access(str(cand), os.X_OK):
                found_peload = cand
            else:
                return {
                    "id": "peloader_sanity",
                    "name": "Clean-Room PE Loader",
                    "status": STATUS_FAIL,
                    "summary": "Configured wcos-peload binary is missing or not executable",
                    "details": details,
                }
        else:
            for c in DEFAULT_PELOAD_PATHS:
                p = pathlib.Path(c)
                if p.exists() and not p.is_symlink() and os.access(str(p), os.X_OK):
                    found_peload = p
                    break
        if found_peload is None and peload_bin is None:
            found_peload = _ensure_default_peload()
        # Validate a caller-supplied sample before reporting a missing loader, so an
        # unsafe sample still fails closed on a host where wcos-peload is not built.
        safe_sample: pathlib.Path | None = None
        if sample_pe is not None:
            safe_sample = _assert_safe_path(sample_pe, "sample_pe")
            st = os.lstat(str(safe_sample))
            if not stat.S_ISREG(st.st_mode):
                raise UnsafePathError("sample_pe: non-regular file refused")
        if found_peload is None:
            return {
                "id": "peloader_sanity",
                "name": "Clean-Room PE Loader",
                "status": STATUS_WARN,
                "summary": "wcos-peload binary is not installed on this host",
                "details": details,
            }
        details["peload_present"] = True
    except UnsafePathError as exc:
        details["error"] = str(exc)
        return {
            "id": "peloader_sanity",
            "name": "Clean-Room PE Loader",
            "status": STATUS_FAIL,
            "summary": f"Unsafe PE loader path rejected: {exc}",
            "details": details,
        }

    with tempfile.TemporaryDirectory(prefix="wcos-pechk-") as td:
        try:
            os.chmod(td, 0o700)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, getattr(errno, "ENOTSUP", errno.EOPNOTSUPP), errno.EINVAL, getattr(errno, "ENOSYS", errno.EOPNOTSUPP)):
                raise
        valid_path = safe_sample
        if valid_path is None:
            valid_path = pathlib.Path(td) / "sanity-pe64.exe"
            valid_path.write_bytes(_build_minimal_pe64())
        trunc_path = pathlib.Path(td) / "truncated.exe"
        trunc_path.write_bytes(b"MZ\x00\x00")

        try:
            r_ok = subprocess.run(
                [str(found_peload), "--coverage", "--json", str(valid_path)],
                capture_output=True,
                text=True,
                timeout=PELOAD_TIMEOUT_S,
                check=False,
            )
            r_bad = subprocess.run(
                [str(found_peload), "--coverage", "--json", str(trunc_path)],
                capture_output=True,
                text=True,
                timeout=PELOAD_TIMEOUT_S,
                check=False,
            )
        except subprocess.TimeoutExpired:
            details["error"] = "timeout"
            return {
                "id": "peloader_sanity",
                "name": "Clean-Room PE Loader",
                "status": STATUS_FAIL,
                "summary": "wcos-peload timed out during sanity check",
                "details": details,
            }

    if r_ok.returncode == 0:
        def _reject_const(tok: str) -> Any:
            raise ValueError(f"disallowed JSON constant: {tok}")

        def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            out: dict[str, Any] = {}
            for k, v in pairs:
                if k in out:
                    raise ValueError(f"duplicate JSON key: {k!r}")
                out[k] = v
            return out

        try:
            parsed = json.loads(
                r_ok.stdout,
                parse_constant=_reject_const,
                object_pairs_hook=_strict_pairs,
            )
        except ValueError:
            parsed = {}
        if isinstance(parsed, dict) and parsed.get("schema") == "wcos-peload/report-v1":
            details["valid_pe_parsed"] = True
            details["sample_format"] = str(parsed.get("format", ""))
            details["sample_machine"] = str(parsed.get("machine", ""))

    details["truncated_pe_rejected"] = r_bad.returncode != 0

    if details["valid_pe_parsed"] and details["truncated_pe_rejected"]:
        return {
            "id": "peloader_sanity",
            "name": "Clean-Room PE Loader",
            "status": STATUS_PASS,
            "summary": "wcos-peload parsed clean-room PE32+ and rejected truncated input",
            "details": details,
        }
    return {
        "id": "peloader_sanity",
        "name": "Clean-Room PE Loader",
        "status": STATUS_FAIL,
        "summary": "wcos-peload failed sanity verification",
        "details": details,
    }


def _aggregate_status(checks: list[dict[str, Any]]) -> str:
    statuses = [c["status"] for c in checks]
    if STATUS_FAIL in statuses:
        return STATUS_FAIL
    if STATUS_WARN in statuses:
        return STATUS_WARN
    return STATUS_PASS


def run_compat_system_check(
    *,
    wine_bin: str | None = None,
    launcher_bin: str | None = None,
    binfmt_conf: str | None = None,
    binfmt_entry: str | None = None,
    wayland_socket: str | None = None,
    hwcheck_report: str | None = None,
    peload_bin: str | None = None,
    sample_pe: str | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run all four offline compatibility checks and return a PII-free JSON dict."""
    t0 = time.monotonic()
    checks = [
        _check_wine_binfmt(
            wine_bin=wine_bin,
            launcher_bin=launcher_bin,
            binfmt_conf=binfmt_conf,
            binfmt_entry=binfmt_entry,
        ),
        _check_wayland_display(wayland_socket=wayland_socket, env=env),
        _check_gpu_tier(hwcheck_report=hwcheck_report),
        _check_peloader_sanity(peload_bin=peload_bin, sample_pe=sample_pe),
    ]
    duration_ms = int(round((time.monotonic() - t0) * 1000.0))
    counts = {
        STATUS_PASS: sum(1 for c in checks if c["status"] == STATUS_PASS),
        STATUS_WARN: sum(1 for c in checks if c["status"] == STATUS_WARN),
        STATUS_FAIL: sum(1 for c in checks if c["status"] == STATUS_FAIL),
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "component": COMPONENT,
        "status": _aggregate_status(checks),
        "duration_ms": duration_ms,
        "counts": counts,
        "checks": checks,
    }


# Convenience alias for unified wcos_system_check.py discovery
run_check = run_compat_system_check


def write_report_atomic(path: str | os.PathLike[str], report: dict[str, Any]) -> pathlib.Path:
    """Atomically write the JSON report with 0700 parent dir and 0600 file mode."""
    safe = _assert_safe_path(path, "out")
    parent = safe.parent
    existing_anc = None
    for cand in (parent, *parent.parents):
        if cand.exists():
            existing_anc = cand
            break
    if existing_anc is not None:
        try:
            sv = os.statvfs(str(existing_anc))
        except OSError:
            sv = None
        if sv is not None and isinstance(sv.f_flag, int) and (sv.f_flag & getattr(os, "ST_RDONLY", 1)):
            raise PermissionError(errno.EROFS, "output directory is read-only", _scrub_user_path(existing_anc))
        st_par = os.lstat(str(existing_anc))
        if stat.S_ISLNK(st_par.st_mode):
            raise UnsafePathError(f"out: symlinked ancestor refused: {_scrub_user_path(existing_anc)}")
        if (st_par.st_mode & 0o222) == 0 or not os.access(str(existing_anc), os.W_OK | os.X_OK):
            raise PermissionError(errno.EACCES, "output directory is not writable", _scrub_user_path(existing_anc))
    if not parent.exists():
        parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        try:
            os.chmod(str(parent), 0o700)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL):
                raise
    # Re-check ancestors after mkdir and refuse directory targets
    _assert_safe_path(safe, "out")
    if safe.exists() and safe.is_dir():
        raise UnsafePathError(f"out: path is a directory: {_scrub_user_path(safe)}")
    payload = (json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")

    tmp_name = str(parent / f".{safe.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}")
    fd = os.open(
        tmp_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
        0o600,
    )
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL):
                raise
        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while writing compat system check report")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, str(safe))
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
    return safe


def _format_human(report: dict[str, Any]) -> str:
    lines = [
        f"WCOS Compatibility Check: {report['status'].upper()} "
        f"(pass={report['counts']['pass']}, warn={report['counts']['warn']}, "
        f"fail={report['counts']['fail']}, {report['duration_ms']} ms)"
    ]
    for chk in report["checks"]:
        lines.append(f"  [{chk['status'].upper():4s}] {chk['name']}: {chk['summary']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(
        description="Fast offline WCOS Compatibility System Check (zero network)."
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report to stdout")
    parser.add_argument("--out", default=None, help="Atomically write 0600 JSON report to path")
    parser.add_argument("--strict", action="store_true", help="Exit 1 on warn as well as fail")
    parser.add_argument("--wine-bin", default=None)
    parser.add_argument("--launcher-bin", default=None)
    parser.add_argument("--binfmt-conf", default=None)
    parser.add_argument("--binfmt-entry", default=None)
    parser.add_argument("--wayland-socket", default=None)
    parser.add_argument("--hwcheck-report", default=None)
    parser.add_argument("--peload", default=None)
    parser.add_argument("--sample-pe", default=None)
    args = parser.parse_args(argv)

    report = run_compat_system_check(
        wine_bin=args.wine_bin,
        launcher_bin=args.launcher_bin,
        binfmt_conf=args.binfmt_conf,
        binfmt_entry=args.binfmt_entry,
        wayland_socket=args.wayland_socket,
        hwcheck_report=args.hwcheck_report,
        peload_bin=args.peload,
        sample_pe=args.sample_pe,
    )

    if args.out is not None:
        try:
            write_report_atomic(args.out, report)
        except (UnsafePathError, OSError) as exc:
            msg = _scrub_user_path(exc)
            sys.stderr.write(f"compat_system_check: {msg}\n")
            return 2

    if args.json:
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n")
    else:
        sys.stdout.write(_format_human(report) + "\n")

    if report["status"] == STATUS_FAIL:
        return 1
    if args.strict and report["status"] == STATUS_WARN:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
