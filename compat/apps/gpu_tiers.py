#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""GPU-tier metadata and DXVK vs WineD3D fallback guidance for Compatibility Center.

Aligned 1:1 with the PCI GPU tiers classified by kernel/systemd-image/wcos-hwcheck.py
and documented in docs/kernel/GPU_DRIVER_PACKAGING.md and docs/compat/GPU_TIER_COMPATIBILITY.md.
"""

from __future__ import annotations

import errno
import json
import os
import re
import pathlib
import stat
from typing import Any

MAX_HWCHECK_BYTES = 1024 * 1024  # 1 MiB cap for /run/wcos-hwcheck.json reads

# Canonical WCOS GPU tiers in rank order, matching kernel/systemd-image/wcos-hwcheck.py TIER_RANK.
GPU_TIERS: tuple[dict[str, Any], ...] = (
    {
        "tier": "Full",
        "rank": 4,
        "d3d_backend": "dxvk",
        "vulkan_dxvk": True,
        "label": "Full (DXVK / Vulkan)",
        "fallback_note": (
            "Hardware Vulkan and DXVK (Direct3D 9-11 over Vulkan) are supported on "
            "AMD GCN/RDNA (amdgpu), Intel Gen9+/Arc (i915/xe), and supported NVIDIA cards "
            "once the optional NVIDIA driver package is enabled. Standard 2D Windows apps "
            "also run normally."
        ),
    },
    {
        "tier": "virtual-kms",
        "rank": 3,
        "d3d_backend": "wined3d",
        "vulkan_dxvk": False,
        "label": "Virtual display (WineD3D)",
        "fallback_note": (
            "Virtual machine display (virtio-gpu). Desktop and 2D Windows apps run using "
            "WineD3D/OpenGL; hardware Vulkan/DXVK 3D acceleration is not available."
        ),
    },
    {
        "tier": "Desktop-only",
        "rank": 2,
        "d3d_backend": "wined3d",
        "vulkan_dxvk": False,
        "label": "Desktop-only (WineD3D / OpenGL)",
        "fallback_note": (
            "Older GPU without Vulkan/DXVK support (for example pre-GCN AMD Radeon or "
            "NVIDIA Tesla/Fermi/Kepler on nouveau). Everyday desktop and 2D Windows apps "
            "run via OpenGL and WineD3D, while 3D DirectX apps fall back to WineD3D with "
            "reduced performance or graphical limitations."
        ),
    },
    {
        "tier": "virtual-basic",
        "rank": 1,
        "d3d_backend": "software",
        "vulkan_dxvk": False,
        "label": "Basic virtual display (software)",
        "fallback_note": (
            "Basic virtual VGA fallback (bochs-drm). Only console and simple 2D apps are "
            "expected to run; switch the VM to virtio-gpu for the Wayland desktop."
        ),
    },
    {
        "tier": "Unsupported",
        "rank": 0,
        "d3d_backend": "software",
        "vulkan_dxvk": False,
        "label": "Unsupported GPU (basic display)",
        "fallback_note": (
            "Unrecognized display adapter running on basic framebuffer graphics (simpledrm). "
            "Hardware 3D acceleration and DXVK are unavailable; GUI apps may run slowly in "
            "software mode or fail to render."
        ),
    },
)

GPU_TIER_BY_NAME: dict[str, dict[str, Any]] = {t["tier"]: t for t in GPU_TIERS}
VALID_APP_MIN_TIERS = ("none", "Desktop-only", "Full")
VALID_D3D_BACKENDS = ("none", "wined3d", "dxvk")


def tier_info(tier_name: Any) -> dict[str, Any]:
    """Return tier metadata for a wcos-hwcheck tier name; fail closed to Unsupported."""
    if isinstance(tier_name, str) and tier_name in GPU_TIER_BY_NAME:
        return dict(GPU_TIER_BY_NAME[tier_name])
    return dict(GPU_TIER_BY_NAME["Unsupported"])


def gpu_tiers_catalog() -> list[dict[str, Any]]:
    """JSON-serializable list of GPU tier definitions for compat_center.json."""
    return [dict(t) for t in GPU_TIERS]


def gpu_metadata_for_app(entry: dict[str, Any]) -> dict[str, str]:
    """Derive per-app GPU-tier metadata and plain-language fallback note from a corpus entry.

    Raises ValueError on an invalid explicit gpu_tier or d3d_backend in corpus.toml.
    """
    if not isinstance(entry, dict):
        raise ValueError("corpus entry must be a dict")
    app_id = str(entry.get("id", "<unknown>"))
    kind = str(entry.get("kind", "")).strip().lower()
    explicit_tier = entry["gpu_tier"] if "gpu_tier" in entry else entry.get("min_gpu_tier")
    explicit_backend = entry.get("d3d_backend")
    explicit_note = entry.get("gpu_fallback_note")

    if explicit_tier is not None:
        if not isinstance(explicit_tier, str) or explicit_tier not in VALID_APP_MIN_TIERS:
            raise ValueError(f"{app_id}: invalid gpu_tier {explicit_tier!r} (expected one of {VALID_APP_MIN_TIERS})")
        min_tier = explicit_tier
    elif kind == "gui":
        min_tier = "Desktop-only"
    else:
        min_tier = "none"

    if explicit_backend is not None:
        if not isinstance(explicit_backend, str) or explicit_backend not in VALID_D3D_BACKENDS:
            raise ValueError(f"{app_id}: invalid d3d_backend {explicit_backend!r} (expected one of {VALID_D3D_BACKENDS})")
        backend = explicit_backend
    elif min_tier == "Full":
        backend = "dxvk"
    elif min_tier == "Desktop-only":
        backend = "wined3d"
    else:
        backend = "none"

    if min_tier == "none" and backend != "none":
        raise ValueError(f"{app_id}: gpu_tier 'none' cannot request d3d_backend {backend!r}")
    if backend == "dxvk" and min_tier != "Full":
        raise ValueError(f"{app_id}: d3d_backend 'dxvk' requires gpu_tier 'Full'")

    if explicit_note is not None:
        if not isinstance(explicit_note, str) or any(ord(c) < 0x20 or ord(c) == 0x7F for c in explicit_note):
            raise ValueError(f"{app_id}: invalid gpu_fallback_note")
        note = explicit_note.strip()
    elif min_tier == "Full":
        note = (
            "Uses DXVK (Direct3D over Vulkan) on Full-tier GPUs. On Desktop-only or VM "
            "graphics it falls back to WineD3D (OpenGL), which may be slower or show "
            "missing 3D effects."
        )
    elif min_tier == "Desktop-only":
        note = (
            "2D desktop app: runs on Full, Desktop-only (WineD3D), and virtual-kms displays "
            "without requiring Vulkan/DXVK."
        )
    else:
        note = ""

    return {
        "min_gpu_tier": min_tier,
        "d3d_backend": backend,
        "gpu_fallback_note": note,
    }


def classify_app_for_gpu_tier(
    app_meta: dict[str, Any],
    detected_tier: Any,
    *,
    active_driver: str | None = None,
    optional_package: str | None = None,
) -> dict[str, Any]:
    """Evaluate how an app runs on a detected wcos-hwcheck GPU tier (fail-closed)."""
    min_tier = str(app_meta.get("min_gpu_tier", "Desktop-only"))
    if min_tier not in VALID_APP_MIN_TIERS:
        min_tier = "Full"

    if min_tier == "none":
        return {
            "compatible": True,
            "detected_tier": tier_info(detected_tier)["tier"],
            "effective_backend": "none",
            "fallback_active": False,
            "user_note": "Command-line or installer tool; does not require GPU acceleration.",
        }

    info = tier_info(detected_tier)
    tier_name = info["tier"]
    driver_low = (active_driver or "").strip().lower()

    software_drivers = ("llvmpipe", "lavapipe", "swrast", "softpipe", "simpledrm")
    if driver_low in software_drivers:
        return {
            "compatible": False,
            "detected_tier": tier_name,
            "effective_backend": "software",
            "fallback_active": True,
            "user_note": (
                f"Active graphics renderer ({driver_low}) is software-only without hardware "
                "3D/Vulkan acceleration; falling back to software rendering."
            ),
        }

    # NVIDIA Turing+/Maxwell/Pascal/Volta classify as tier "Full" in wcos-hwcheck,
    # but boot out of the box on nouveau until the user opts in to the NVIDIA package.
    nvidia_needs_opt_in = (
        tier_name == "Full"
        and driver_low == "nouveau"
        and bool(optional_package)
    )

    if min_tier == "Full":
        if tier_name == "Full" and not nvidia_needs_opt_in:
            return {
                "compatible": True,
                "detected_tier": tier_name,
                "effective_backend": "dxvk",
                "fallback_active": False,
                "user_note": "Hardware Vulkan/DXVK is available on this GPU.",
            }
        if nvidia_needs_opt_in:
            return {
                "compatible": True,
                "detected_tier": tier_name,
                "effective_backend": "wined3d",
                "fallback_active": True,
                "user_note": (
                    f"Currently running on the built-in nouveau fallback (WineD3D/OpenGL). "
                    f"Enable the optional {optional_package} driver package for Full Vulkan/DXVK support."
                ),
            }
        if tier_name in ("Desktop-only", "virtual-kms"):
            return {
                "compatible": True,
                "detected_tier": tier_name,
                "effective_backend": "wined3d",
                "fallback_active": True,
                "user_note": (
                    "This GPU does not support Vulkan/DXVK. The app falls back to WineD3D "
                    "(OpenGL), so 3D performance may be lower or some graphics features may not work."
                ),
            }
        return {
            "compatible": False,
            "detected_tier": tier_name,
            "effective_backend": "software",
            "fallback_active": True,
            "user_note": (
                "Hardware 3D acceleration and DXVK are unavailable on this display adapter. "
                "3D DirectX apps are not expected to run well here."
            ),
        }

    # min_tier == "Desktop-only" (2D/standard GUI app)
    if tier_name in ("Full", "virtual-kms", "Desktop-only"):
        return {
            "compatible": True,
            "detected_tier": tier_name,
            "effective_backend": "wined3d",
            "fallback_active": False,
            "user_note": "Runs normally on this GPU without requiring Vulkan/DXVK.",
        }
    return {
        "compatible": False,
        "detected_tier": tier_name,
        "effective_backend": "software",
        "fallback_active": True,
        "user_note": (
            "Running on basic framebuffer graphics without KMS/OpenGL acceleration. "
            "GUI windows may render slowly or fail."
        ),
    }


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

def read_hwcheck_report(path: str | os.PathLike[str], *, max_bytes: int = MAX_HWCHECK_BYTES) -> dict[str, Any]:
    """Safely read a wcos-hwcheck --json report (O_NOFOLLOW + S_ISREG + size cap).

    Raises ValueError or OSError fail-closed on symlinks, non-regular files, oversized
    files, or invalid JSON structure.
    """
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    raw_p = os.fspath(path)
    if not raw_p or not raw_p.strip() or "\x00" in raw_p or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_p):
        raise ValueError(f"{path!r}: refusing empty, whitespace-only, or control-character path")
    p = pathlib.Path(raw_p)
    if ".." in p.parts or ".." in raw_p.replace("\\", "/").split("/"):
        raise ValueError(f"{_scrub_user_path(path)}: refusing parent traversal")
    for cand in (str(p), re.sub(r"/+", "/", raw_p), os.path.abspath(str(p)), str(p.resolve(strict=False))):
        for pref in ("/dev", "/proc", "/sys"):
            if cand == pref or cand.startswith(pref + "/"):
                raise ValueError(f"{_scrub_user_path(path)}: refusing system path")
    cur = pathlib.Path(os.path.abspath(str(p)))
    for anc in cur.parents:
        if anc == pathlib.Path(anc.anchor):
            break
        try:
            ast_st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{_scrub_user_path(path)}: refusing non-directory ancestor {_scrub_user_path(anc)}") from exc
        if stat.S_ISLNK(ast_st.st_mode):
            raise ValueError(f"{_scrub_user_path(path)}: refusing symlinked ancestor {_scrub_user_path(anc)}")
        if not stat.S_ISDIR(ast_st.st_mode):
            raise ValueError(f"{_scrub_user_path(path)}: refusing non-directory ancestor {_scrub_user_path(anc)}")
    try:
        t_st = os.lstat(raw_p)
    except FileNotFoundError:
        t_st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{_scrub_user_path(path)}: refusing non-directory ancestor") from exc
    if t_st is not None:
        if stat.S_ISLNK(t_st.st_mode):
            raise OSError(errno.ELOOP, "refusing symlink", raw_p)
        if stat.S_ISFIFO(t_st.st_mode) or stat.S_ISSOCK(t_st.st_mode) or stat.S_ISBLK(t_st.st_mode) or stat.S_ISCHR(t_st.st_mode):
            raise ValueError(f"{_scrub_user_path(path)}: refusing special file")
        if (t_st.st_mode & 0o444) == 0:
            raise ValueError(f"{_scrub_user_path(path)}: unreadable file (mode 0000)")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(os.fspath(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{_scrub_user_path(path)}: not a regular file")
        if (st.st_mode & 0o444) == 0:
            raise ValueError(f"{_scrub_user_path(path)}: unreadable file (mode 0000)")
        if st.st_size > max_bytes:
            raise ValueError(f"{_scrub_user_path(path)}: exceeds {max_bytes} byte limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{_scrub_user_path(path)}: exceeds {max_bytes} byte limit")
            chunks.append(chunk)
    finally:
        os.close(fd)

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
        doc = json.loads(
            b"".join(chunks).decode("utf-8"),
            parse_constant=_reject_const,
            object_pairs_hook=_strict_pairs,
        )
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"{_scrub_user_path(path)}: corrupt hwcheck JSON: {exc}") from exc

    if not isinstance(doc, dict) or not isinstance(doc.get("gpus"), dict):
        raise ValueError(f"{_scrub_user_path(path)}: missing required 'gpus' object")

    gpus = doc["gpus"]
    best = tier_info(gpus.get("best_tier"))
    devices = [d for d in (gpus.get("devices") or []) if isinstance(d, dict)] if isinstance(gpus.get("devices"), list) else []
    matching = [d for d in devices if d.get("tier") == best["tier"]]
    primary = None
    for dev in matching:
        drv = str(dev.get("driver_active") or dev.get("driver_default") or "").strip().lower()
        opt = dev.get("optional_package")
        # On hybrid iGPU+dGPU systems (e.g. Intel/AMD Full iGPU + NVIDIA nouveau dGPU),
        # prefer a Full-tier device that already has working Vulkan/DXVK without opt-in.
        if drv in ("llvmpipe", "lavapipe", "swrast", "softpipe", "simpledrm"):
            continue
        if not (best["tier"] == "Full" and drv == "nouveau" and bool(opt)):
            primary = dev
            break
    if primary is None and matching:
        primary = matching[0]
    vendors = {
        str(d.get("vendor") or "").strip().lower()
        for d in devices
        if str(d.get("vendor") or "").strip()
    }
    drivers = {
        str(d.get("driver_active") or d.get("driver_default") or "").strip().lower()
        for d in devices
        if str(d.get("driver_active") or d.get("driver_default") or "").strip()
    }
    hybrid_gpu = len(devices) >= 2 and (len(vendors) >= 2 or len(drivers) >= 2)
    return {
        "best_tier": best["tier"],
        "tier_info": best,
        "active_driver": (primary.get("driver_active") or primary.get("driver_default")) if primary else None,
        "optional_package": primary.get("optional_package") if primary else None,
        "gpu_count": len(devices),
        "hybrid_gpu": hybrid_gpu,
    }
