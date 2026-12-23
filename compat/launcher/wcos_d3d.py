# SPDX-License-Identifier: MPL-2.0
"""Fail-closed Direct3D backend selection (DXVK vs WineD3D) for the WCOS launcher.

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

import hashlib
import importlib.util
import json
import os
import stat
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

_CANONICAL_TIERS = {
    "Full": 4,
    "virtual-kms": 3,
    "Desktop-only": 2,
    "virtual-basic": 1,
    "Unsupported": 0,
}

_GPU_TIERS_MOD: Any = None
_GPU_TIERS_SEARCHED = False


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


def _read_regular_file_capped(path: str | os.PathLike[str], max_bytes: int = MAX_REPORT_BYTES) -> bytes:
    """Open a regular file without following symlinks or blocking on FIFOs."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(os.fspath(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not a regular file")
        if st.st_size > max_bytes:
            raise ValueError("file exceeds size cap")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("file exceeds size cap")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_hwcheck_report(path: str | os.PathLike[str] = DEFAULT_HWCHECK_PATH) -> dict[str, Any]:
    """Read /run/wcos-hwcheck.json fail-closed.

    Returns {"tier": <canonical tier>, "gpus": [...], "valid": bool, "error": str|None}.
    Any I/O, symlink, FIFO, size, JSON, or unknown-tier error fails closed to "Unsupported".
    """
    try:
        raw = _read_regular_file_capped(path, MAX_REPORT_BYTES)
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return {"tier": "Unsupported", "gpus": [], "valid": False, "error": str(exc)}

    if not isinstance(data, dict):
        return {"tier": "Unsupported", "gpus": [], "valid": False, "error": "report is not a JSON object"}

    tier = data.get("tier")
    if not isinstance(tier, str) or tier not in _CANONICAL_TIERS:
        return {"tier": "Unsupported", "gpus": [], "valid": False, "error": f"unknown tier: {tier!r}"}

    raw_gpus = data.get("gpus", [])
    gpus = [g for g in raw_gpus if isinstance(g, dict)] if isinstance(raw_gpus, list) else []
    return {"tier": tier, "gpus": gpus, "valid": True, "error": None}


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
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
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
        doc = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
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
    """Select the effective Direct3D backend and Wine environment overrides fail-closed."""
    report = read_hwcheck_report(hwcheck_path)
    host_tier = report["tier"]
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

    requested_backend = meta["d3d_backend"]
    if gt is not None:
        verdict = gt.classify_app_for_gpu_tier(meta, host_tier)
    else:
        verdict = _classify_fallback(meta, host_tier)

    effective_backend = str(verdict["effective_backend"])
    fallback_active = bool(verdict["fallback_active"])
    reason = str(verdict.get("note", ""))
    nouveau_fallback = False

    if effective_backend == "dxvk" and is_nvidia_nouveau_only(report):
        effective_backend = "wined3d"
        fallback_active = True
        nouveau_fallback = True
        reason = "NVIDIA GPU is using the nouveau driver (no Vulkan/DXVK); falling back to WineD3D."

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
        "hwcheck_valid": bool(report["valid"]),
        "requested_backend": requested_backend,
        "effective_backend": effective_backend,
        "fallback_active": fallback_active,
        "nouveau_fallback": nouveau_fallback,
        "dxvk_overrides_enabled": dxvk_overrides_enabled,
        "env": env,
        "reason": reason,
    }
