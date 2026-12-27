#!/usr/bin/python3
# SPDX-License-Identifier: MPL-2.0
"""Fail-closed Direct3D backend selection (DXVK vs WineD3D) and structured
diagnostics for the WCOS launcher.

Reads /run/wcos-hwcheck.json (written by kernel/systemd-image/wcos-hwcheck.py)
using O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, S_ISREG, and a 1 MiB cap. Any missing,
unreadable, non-regular, oversized, corrupt, or unknown report fails closed to
"Unsupported" (WineD3D / software fallback; DXVK overrides never enabled).

Even on a "Full"-tier report, NVIDIA GPUs running on the open-source nouveau
driver fall back to WineD3D because DXVK Vulkan is not supported there.

DXVK DLL overrides (d3d9,d3d10core,d3d11,dxgi=n,b) are enabled ONLY when:
  1. The app explicitly requests d3d_backend == "dxvk" (min_gpu_tier == "Full"), AND
  2. The host report resolves to effective_backend == "dxvk" (Full tier, not nouveau).
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import importlib.util
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

DEFAULT_HWCHECK_PATH = "/run/wcos-hwcheck.json"
DEFAULT_COMPAT_CENTER_PATH = "/usr/share/wcos/compat_center.json"
MAX_REPORT_BYTES = 1024 * 1024  # 1 MiB hard cap

DXVK_OVERRIDES = "d3d9,d3d10core,d3d11,dxgi=n,b"

# Caller-supplied Direct3D / GPU variables are always dropped by the launcher.
D3D_ENV_VARS = (
    "WINEDLLOVERRIDES",
    "WCOS_D3D_BACKEND",
    "WCOS_GPU_TIER",
    "WCOS_HWCHECK_PATH",
    "DXVK_HUD",
    "DXVK_CONFIG_FILE",
    "DXVK_LOG_LEVEL",
    "DXVK_STATE_CACHE_PATH",
)

# Canonical structured reason codes for CLI / Compatibility Center diagnostics.
REASON_NOT_REQUIRED = "not_required"
REASON_DXVK_ACTIVE = "dxvk_active"
REASON_WINED3D_DEFAULT = "wined3d_default"
REASON_TIER_BELOW_DXVK = "tier_below_dxvk"
REASON_NOUVEAU_FALLBACK = "nouveau_fallback"
REASON_TIER_SOFTWARE_FALLBACK = "tier_software_fallback"
REASON_HWCHECK_UNAVAILABLE = "hwcheck_unavailable"

VALID_REASON_CODES = (
    REASON_NOT_REQUIRED,
    REASON_DXVK_ACTIVE,
    REASON_WINED3D_DEFAULT,
    REASON_TIER_BELOW_DXVK,
    REASON_NOUVEAU_FALLBACK,
    REASON_TIER_SOFTWARE_FALLBACK,
    REASON_HWCHECK_UNAVAILABLE,
)

# Canonical fail-closed hwcheck error codes (never exposing raw paths or tracebacks).
HWERR_MISSING = "missing"
HWERR_SYMLINK = "symlink_or_nofollow"
HWERR_NOT_REGULAR = "not_regular_file"
HWERR_OVERSIZED = "oversized"
HWERR_INVALID_JSON = "invalid_json"
HWERR_UNKNOWN_TIER = "unknown_tier"
HWERR_IO_ERROR = "io_error"

_SAFE_PKG_RE = re.compile(r"^[a-z0-9][a-z0-9.+_-]{1,63}$")

_CANONICAL_TIERS = {
    "Full": 4,
    "virtual-kms": 3,
    "Desktop-only": 2,
    "virtual-basic": 1,
    "Unsupported": 0,
}

_GPU_TIERS_MOD: Any = None
_GPU_TIERS_SEARCHED = False


class _HwcheckReadError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _load_gpu_tiers() -> Any:
    global _GPU_TIERS_MOD, _GPU_TIERS_SEARCHED
    if not _GPU_TIERS_SEARCHED:
        _GPU_TIERS_SEARCHED = True
        here = Path(__file__).resolve().parent
        for candidate in (
            here.parent / "apps" / "gpu_tiers.py",
            Path("/usr/lib/wcos/gpu_tiers.py"),
        ):
            if candidate.is_file() and not candidate.is_symlink():
                spec = importlib.util.spec_from_file_location("wcos_gpu_tiers_launcher", candidate)
                if spec and spec.loader:
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    _GPU_TIERS_MOD = mod
                    break
    return _GPU_TIERS_MOD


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

def _check_safe_path(path: str | os.PathLike[str]) -> Path:
    raw = os.fspath(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise _HwcheckReadError(HWERR_NOT_REGULAR, "refusing empty, whitespace-only, or control-character path")
    p_obj = Path(raw)
    if ".." in p_obj.parts or ".." in raw.replace("\\", "/").split("/"):
        raise _HwcheckReadError(HWERR_NOT_REGULAR, "refusing parent traversal path")
    for candidate in (raw, re.sub(r"/+", "/", raw), os.path.abspath(raw), str(p_obj.resolve(strict=False))):
        for pref in ("/dev", "/proc", "/sys"):
            if candidate == pref or candidate.startswith(pref + "/"):
                raise _HwcheckReadError(HWERR_NOT_REGULAR, "refusing system path")
    cur = Path(os.path.abspath(raw))
    for anc in cur.parents:
        if anc == Path(anc.anchor):
            break
        try:
            ast_st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise _HwcheckReadError(HWERR_NOT_REGULAR, "report ancestor is not a directory") from exc
        if stat.S_ISLNK(ast_st.st_mode):
            raise _HwcheckReadError(HWERR_SYMLINK, "report ancestor is a symlink")
        if not stat.S_ISDIR(ast_st.st_mode):
            raise _HwcheckReadError(HWERR_NOT_REGULAR, "report ancestor is not a directory")
    try:
        st = os.lstat(raw)
    except FileNotFoundError:
        return p_obj
    except NotADirectoryError as exc:
        raise _HwcheckReadError(HWERR_NOT_REGULAR, "report ancestor is not a directory") from exc
    if stat.S_ISLNK(st.st_mode):
        raise _HwcheckReadError(HWERR_SYMLINK, "report is a symlink")
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        raise _HwcheckReadError(HWERR_NOT_REGULAR, "refusing special file path")
    return p_obj


def _read_regular_file_capped(path: str | os.PathLike[str], max_bytes: int = MAX_REPORT_BYTES) -> bytes:
    """Open a regular file without following symlinks or blocking on FIFOs."""
    _check_safe_path(path)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0)
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            raise _HwcheckReadError(HWERR_MISSING, "report missing") from exc
        if exc.errno == errno.ELOOP:
            raise _HwcheckReadError(HWERR_SYMLINK, "report is a symlink") from exc
        raise _HwcheckReadError(HWERR_IO_ERROR, "cannot open report") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise _HwcheckReadError(HWERR_NOT_REGULAR, "not a regular file")
        if (st.st_mode & 0o444) == 0:
            raise _HwcheckReadError(HWERR_IO_ERROR, "report is unreadable")
        if st.st_size > max_bytes:
            raise _HwcheckReadError(HWERR_OVERSIZED, "file exceeds size cap")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise _HwcheckReadError(HWERR_OVERSIZED, "file exceeds size cap")
            chunks.append(chunk)
        return b"".join(chunks)
    except _HwcheckReadError:
        raise
    except OSError as exc:
        raise _HwcheckReadError(HWERR_IO_ERROR, "cannot read report") from exc
    finally:
        os.close(fd)


def read_hwcheck_report(path: str | os.PathLike[str] = DEFAULT_HWCHECK_PATH) -> dict[str, Any]:
    """Read /run/wcos-hwcheck.json fail-closed.

    Returns:
        {"tier": <canonical tier>, "gpus": [...], "valid": bool, "error_code": str|None, "error": str|None}
    Any I/O, symlink, FIFO, size, JSON, or unknown-tier error fails closed to "Unsupported".
    """
    try:
        raw = _read_regular_file_capped(path, MAX_REPORT_BYTES)
    except _HwcheckReadError as exc:
        return {
            "tier": "Unsupported",
            "gpus": [],
            "valid": False,
            "error_code": exc.code,
            "error": str(exc),
        }

    try:
        data = _strict_json_loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return {
            "tier": "Unsupported",
            "gpus": [],
            "valid": False,
            "error_code": HWERR_INVALID_JSON,
            "error": "invalid JSON",
        }

    if not isinstance(data, dict):
        return {
            "tier": "Unsupported",
            "gpus": [],
            "valid": False,
            "error_code": HWERR_INVALID_JSON,
            "error": "report is not a JSON object",
        }

    tier = data.get("tier")
    if not isinstance(tier, str) or tier not in _CANONICAL_TIERS:
        return {
            "tier": "Unsupported",
            "gpus": [],
            "valid": False,
            "error_code": HWERR_UNKNOWN_TIER,
            "error": "unknown GPU tier",
        }

    raw_gpus = data.get("gpus", [])
    gpus = [g for g in raw_gpus if isinstance(g, dict)] if isinstance(raw_gpus, list) else []
    return {"tier": tier, "gpus": gpus, "valid": True, "error_code": None, "error": None}


def _norm_vendor(val: Any) -> str:
    if isinstance(val, int):
        return f"0x{val:04x}"
    if isinstance(val, str):
        s = val.strip().lower()
        if s.startswith("0x"):
            return s
        try:
            return f"0x{int(s, 16):04x}"
        except ValueError:
            return s
    return ""


def _safe_pkg_name(val: Any) -> str | None:
    if isinstance(val, str):
        s = val.strip()
        if _SAFE_PKG_RE.fullmatch(s):
            return s
    return None


def _nouveau_driver_package(report: dict[str, Any]) -> str | None:
    gpus = report.get("gpus")
    if not isinstance(gpus, list):
        return None
    for g in gpus:
        if not isinstance(g, dict):
            continue
        if _norm_vendor(g.get("vendor")) == "0x10de" and str(g.get("driver") or "").strip().lower() == "nouveau":
            for key in ("driver_package", "optional_package", "recommended_package"):
                pkg = _safe_pkg_name(g.get(key))
                if pkg:
                    return pkg
    return None


_SOFTWARE_RENDERER_DRIVERS = frozenset({"llvmpipe", "lavapipe", "swrast", "softpipe", "simpledrm"})


def is_software_renderer_only(report: dict[str, Any]) -> bool:
    """True when a valid report lists only software-rendering drivers (no hardware GPU)."""
    gpus = report.get("gpus")
    if not isinstance(gpus, list) or not gpus:
        return False
    saw_sw = False
    for g in gpus:
        if not isinstance(g, dict):
            continue
        drv = str(g.get("driver") or g.get("driver_active") or "").strip().lower()
        if drv in _SOFTWARE_RENDERER_DRIVERS:
            saw_sw = True
        else:
            return False
    return saw_sw


def is_nvidia_nouveau_only(report: dict[str, Any]) -> bool:
    """True when a Full-tier report has only NVIDIA GPU(s) bound to nouveau (no Vulkan/DXVK)."""
    if report.get("tier") != "Full":
        return False
    gpus = report.get("gpus")
    if not isinstance(gpus, list) or not gpus:
        return False
    full_gpus = [g for g in gpus if g.get("tier") == "Full"]
    candidates = full_gpus if full_gpus else gpus
    saw_nvidia_nouveau = False
    for g in candidates:
        vendor = _norm_vendor(g.get("vendor"))
        driver = str(g.get("driver") or "").strip().lower()
        if vendor == "0x10de" and driver == "nouveau":
            saw_nvidia_nouveau = True
        else:
            # Another non-nouveau Full GPU is present (e.g., AMD/Intel iGPU/dGPU).
            return False
    return saw_nvidia_nouveau


def _sha256_regular_file(path: str | os.PathLike[str]) -> str | None:
    try:
        _check_safe_path(path)
    except _HwcheckReadError:
        return None
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0)
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o444) == 0:
            return None
        h = hashlib.sha256()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None
    finally:
        os.close(fd)


def lookup_app_metadata(
    exe_path: str | os.PathLike[str],
    compat_center_path: str | os.PathLike[str] = DEFAULT_COMPAT_CENTER_PATH,
) -> dict[str, Any] | None:
    """Return the verified compat_center.json app entry matching exe_path (basename + SHA-256)."""
    try:
        raw = _read_regular_file_capped(compat_center_path, MAX_REPORT_BYTES)
        doc = _strict_json_loads(raw.decode("utf-8"))
    except (_HwcheckReadError, OSError, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(doc, dict) or doc.get("format") != 1:
        return None
    apps = doc.get("apps")
    if not isinstance(apps, list):
        return None
    base = os.path.basename(os.fspath(exe_path)).casefold()
    same_name = [a for a in apps if isinstance(a, dict) and str(a.get("exe", "")).casefold() == base]
    if not same_name:
        return None
    digest = _sha256_regular_file(exe_path)
    if not digest:
        return None
    for a in same_name:
        if a.get("sha256") == digest:
            return a
    return None


def _classify_fallback(app_meta: dict[str, Any], host_tier: str) -> dict[str, Any]:
    """Fallback mirror of gpu_tiers.classify_app_for_gpu_tier when gpu_tiers.py is absent."""
    min_tier = str(app_meta.get("min_gpu_tier", "Desktop-only"))
    req = str(app_meta.get("d3d_backend", "wined3d"))
    if min_tier == "none":
        return {"effective_backend": "none", "fallback_active": False, "note": ""}
    if host_tier in ("virtual-basic", "Unsupported"):
        return {
            "effective_backend": "software",
            "fallback_active": True,
            "note": "No hardware GPU acceleration detected; falling back to software rendering.",
        }
    if req == "dxvk":
        if host_tier == "Full":
            return {"effective_backend": "dxvk", "fallback_active": False, "note": "Full GPU tier: DXVK enabled."}
        return {
            "effective_backend": "wined3d",
            "fallback_active": True,
            "note": f"Host GPU tier '{host_tier}' does not support DXVK; falling back to WineD3D.",
        }
    return {"effective_backend": "wined3d", "fallback_active": False, "note": "Using built-in WineD3D."}


def select_d3d_backend(
    app_meta: dict[str, Any] | None = None,
    hwcheck_path: str | os.PathLike[str] = DEFAULT_HWCHECK_PATH,
) -> dict[str, Any]:
    """Select the effective Direct3D backend and structured diagnostics fail-closed."""
    report = read_hwcheck_report(hwcheck_path)
    host_tier = report["tier"]
    hwcheck_valid = bool(report["valid"])
    hwcheck_error_code = report["error_code"]
    gt = _load_gpu_tiers()

    if app_meta is None:
        meta = {"min_gpu_tier": "Desktop-only", "d3d_backend": "wined3d", "gpu_fallback_note": ""}
    else:
        try:
            meta = gt.gpu_metadata_for_app(app_meta) if gt is not None else {
                "min_gpu_tier": str(app_meta.get("min_gpu_tier", "Desktop-only")),
                "d3d_backend": str(app_meta.get("d3d_backend", "wined3d")),
                "gpu_fallback_note": str(app_meta.get("gpu_fallback_note", "")),
            }
        except ValueError:
            # Fail closed on malformed app metadata: never enable DXVK.
            meta = {"min_gpu_tier": "Desktop-only", "d3d_backend": "wined3d", "gpu_fallback_note": ""}

    min_gpu_tier = meta["min_gpu_tier"]
    requested_backend = meta["d3d_backend"]
    if gt is not None:
        verdict = gt.classify_app_for_gpu_tier(meta, host_tier)
    else:
        verdict = _classify_fallback(meta, host_tier)

    effective_backend = str(verdict["effective_backend"])
    fallback_active = bool(verdict["fallback_active"])
    reason = str(verdict.get("note", ""))
    nouveau_fallback = False
    recommended_driver_pkg: str | None = None

    if min_gpu_tier != "none" and hwcheck_valid and is_software_renderer_only(report):
        effective_backend = "software"
        fallback_active = True
        reason = "Host reports only software graphics renderer (llvmpipe/lavapipe/simpledrm); DXVK disabled."
    elif effective_backend == "dxvk" and is_nvidia_nouveau_only(report):
        effective_backend = "wined3d"
        fallback_active = True
        nouveau_fallback = True
        recommended_driver_pkg = _nouveau_driver_package(report)
        pkg_hint = (
            f"opt in to {recommended_driver_pkg}"
            if recommended_driver_pkg
            else "opt in to nvidia-open-wcos or nvidia-580-wcos"
        )
        reason = (
            f"NVIDIA GPU is using the nouveau driver (no Vulkan/DXVK); "
            f"falling back to WineD3D ({pkg_hint} for DXVK)."
        )

    if min_gpu_tier == "none":
        reason_code = REASON_NOT_REQUIRED
        tier_met = True
    elif not hwcheck_valid:
        reason_code = REASON_HWCHECK_UNAVAILABLE
        tier_met = False
        reason = "GPU hardware report is unavailable or invalid; failing closed to software rendering."
    elif nouveau_fallback:
        reason_code = REASON_NOUVEAU_FALLBACK
        tier_met = False
    elif effective_backend == "dxvk":
        reason_code = REASON_DXVK_ACTIVE
        tier_met = True
    elif effective_backend == "software":
        reason_code = REASON_TIER_SOFTWARE_FALLBACK
        tier_met = False
    elif requested_backend == "dxvk" and fallback_active:
        reason_code = REASON_TIER_BELOW_DXVK
        tier_met = False
    else:
        reason_code = REASON_WINED3D_DEFAULT
        tier_met = True

    dxvk_overrides_enabled = (requested_backend == "dxvk" and effective_backend == "dxvk")
    if dxvk_overrides_enabled:
        env = {
            "WINEDLLOVERRIDES": DXVK_OVERRIDES,
            "WCOS_D3D_BACKEND": "dxvk",
        }
    else:
        # Built-in WineD3D is Wine's default; never set WINEDLLOVERRIDES when DXVK is not active.
        env = {}

    return {
        "host_tier": host_tier,
        "hwcheck_valid": hwcheck_valid,
        "hwcheck_error_code": hwcheck_error_code,
        "min_gpu_tier": min_gpu_tier,
        "requested_backend": requested_backend,
        "effective_backend": effective_backend,
        "tier_met": tier_met,
        "fallback_active": fallback_active,
        "nouveau_fallback": nouveau_fallback,
        "dxvk_overrides_enabled": dxvk_overrides_enabled,
        "recommended_driver_pkg": recommended_driver_pkg,
        "reason_code": reason_code,
        "env": env,
        "reason": reason,
    }


def format_d3d_diagnostic_line(d3d_info: dict[str, Any]) -> str:
    """Single-line plain-text diagnostic summary for CLI / dry-run plan output."""
    parts = [
        f"d3d={d3d_info.get('effective_backend', 'unknown')}",
        f"host_tier={d3d_info.get('host_tier', 'Unsupported')}",
        f"requested={d3d_info.get('requested_backend', 'wined3d')}",
        f"tier_met={'true' if d3d_info.get('tier_met') else 'false'}",
        f"fallback={'true' if d3d_info.get('fallback_active') else 'false'}",
        f"reason_code={d3d_info.get('reason_code', REASON_HWCHECK_UNAVAILABLE)}",
    ]
    if d3d_info.get("hwcheck_error_code"):
        parts.append(f"hwcheck_error={d3d_info['hwcheck_error_code']}")
    if d3d_info.get("recommended_driver_pkg"):
        parts.append(f"driver_pkg={d3d_info['recommended_driver_pkg']}")
    return " ".join(parts)


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Fail-closed WCOS Direct3D backend diagnostic.")
    ap.add_argument("--hwcheck", type=str, default=DEFAULT_HWCHECK_PATH, help="Path to wcos-hwcheck.json")
    ap.add_argument("--compat-center", type=str, default=DEFAULT_COMPAT_CENTER_PATH, help="Path to compat_center.json")
    ap.add_argument("--exe", type=str, default=None, help="Optional Windows executable path to match in compat_center.json")
    ap.add_argument("--json", action="store_true", help="Emit structured JSON diagnostics")
    ns = ap.parse_args(argv)

    for label, raw_arg in (
        ("hwcheck", ns.hwcheck),
        ("compat_center", ns.compat_center),
        *([] if ns.exe is None else [("exe", ns.exe)]),
    ):
        if not raw_arg or not raw_arg.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_arg):
            print(f"wcos-d3d: error: {label}: refusing empty, whitespace-only, or control-character path", file=sys.stderr)
            return 2
        if ".." in Path(raw_arg).parts or ".." in raw_arg.replace("\\", "/").split("/"):
            print(f"wcos-d3d: error: {label}: refusing parent traversal path", file=sys.stderr)
            return 2

    try:
        compat_center_path = _check_safe_path(ns.compat_center)
        exe_path = str(_check_safe_path(ns.exe)) if ns.exe is not None else None
    except _HwcheckReadError as exc:
        print(f"wcos-d3d: error: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2

    app_meta = lookup_app_metadata(exe_path, str(compat_center_path)) if exe_path is not None else None
    sel = select_d3d_backend(app_meta, hwcheck_path=ns.hwcheck)
    pub = {k: v for k, v in sel.items() if k != "env"}
    if ns.json:
        print(json.dumps(pub, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False))
    else:
        print(format_d3d_diagnostic_line(pub))
    return 0


if __name__ == "__main__":
    sys.exit(main())
