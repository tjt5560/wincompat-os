#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Read-only Phase 3 Wine Wayland / compositor readiness auditor.

Inspects a staged rootfs directory (e.g. kernel/boot/work/rootfs-wine or
kernel/systemd-image/work/rootfs-wine) or an ext4 image (via /sbin/debugfs,
zero sudo) and reports:
  - Wine Wayland/X11/Vulkan/OpenGL driver presence (amd64 + i386)
  - External shared libraries needed by winewayland.so (amd64 + i386)
  - EGL, OpenGL/Mesa DRI (including virtio_gpu_dri.so & swrast), and Vulkan ICDs
  - Wayland compositor, XWayland, seat manager, and screenshot tooling
  - Launcher env allow-list readiness (WAYLAND_DISPLAY, DISPLAY, XDG_RUNTIME_DIR)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]

WINE_DRIVERS: dict[str, list[str]] = {
    "amd64": [
        "/usr/lib/x86_64-linux-gnu/wine/x86_64-unix/winewayland.so",
        "/usr/lib/x86_64-linux-gnu/wine/x86_64-windows/winewayland.drv",
        "/usr/lib/x86_64-linux-gnu/wine/x86_64-unix/winex11.so",
        "/usr/lib/x86_64-linux-gnu/wine/x86_64-windows/winex11.drv",
        "/usr/lib/x86_64-linux-gnu/wine/x86_64-unix/winevulkan.so",
        "/usr/lib/x86_64-linux-gnu/wine/x86_64-windows/winevulkan.dll",
        "/usr/lib/x86_64-linux-gnu/wine/x86_64-unix/opengl32.so",
        "/usr/lib/x86_64-linux-gnu/wine/x86_64-windows/opengl32.dll",
    ],
    "i386": [
        "/usr/lib/i386-linux-gnu/wine/i386-unix/winewayland.so",
        "/usr/lib/i386-linux-gnu/wine/i386-windows/winewayland.drv",
        "/usr/lib/i386-linux-gnu/wine/i386-unix/winex11.so",
        "/usr/lib/i386-linux-gnu/wine/i386-windows/winex11.drv",
        "/usr/lib/i386-linux-gnu/wine/i386-unix/winevulkan.so",
        "/usr/lib/i386-linux-gnu/wine/i386-windows/winevulkan.dll",
        "/usr/lib/i386-linux-gnu/wine/i386-unix/opengl32.so",
        "/usr/lib/i386-linux-gnu/wine/i386-windows/opengl32.dll",
    ],
}

WAYLAND_LIBS: dict[str, tuple[str, list[str]]] = {
    "amd64": (
        "/usr/lib/x86_64-linux-gnu",
        [
            "libwayland-client.so.0",
            "libwayland-egl.so.1",
            "libxkbcommon.so.0",
            "libxkbregistry.so.0",
        ],
    ),
    "i386": (
        "/usr/lib/i386-linux-gnu",
        [
            "libwayland-client.so.0",
            "libwayland-egl.so.1",
            "libxkbcommon.so.0",
            "libxkbregistry.so.0",
        ],
    ),
}

GRAPHICS_LIBS: dict[str, tuple[str, list[str]]] = {
    "amd64": (
        "/usr/lib/x86_64-linux-gnu",
        ["libEGL.so.1", "libGL.so.1", "libgbm.so.1", "libvulkan.so.1"],
    ),
    "i386": (
        "/usr/lib/i386-linux-gnu",
        ["libEGL.so.1", "libGL.so.1", "libvulkan.so.1"],
    ),
}

COMPOSITORS = ("labwc", "weston", "cage", "sway")


EXT4_SUPERBLOCK_OFFSET = 1024
EXT4_MAGIC_OFFSET = 0x38
EXT4_SUPER_MAGIC = b"\x53\xef"


def _find_debugfs() -> str | None:
    for candidate in ("/sbin/debugfs", "/usr/sbin/debugfs"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return shutil.which("debugfs")


_MAX_TEXT_BYTES = 4 * 1024 * 1024


def _assert_safe_host_path(path: Path | str, label: str = "path") -> Path:
    raw = str(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"{label}: empty, whitespace-only, or control-character path")
    p_obj = Path(raw)
    if ".." in p_obj.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: refusing parent traversal {_scrub_user_paths(raw)}")
    for candidate in (raw, re.sub(r"/+", "/", raw), os.path.abspath(raw), str(p_obj.resolve(strict=False))):
        for pref in ("/dev", "/proc", "/sys"):
            if candidate == pref or candidate.startswith(pref + "/"):
                raise ValueError(f"{label}: refusing system path target: {_scrub_user_paths(raw)}")
    cur = Path(os.path.abspath(raw))
    for anc in cur.parents:
        if anc == Path(anc.anchor):
            break
        try:
            ast_st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_paths(str(anc))}") from exc
        if stat.S_ISLNK(ast_st.st_mode):
            raise ValueError(f"{label}: refusing symlinked ancestor {_scrub_user_paths(str(anc))}")
        if not stat.S_ISDIR(ast_st.st_mode):
            raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_paths(str(anc))}")
    try:
        st = os.lstat(raw)
    except FileNotFoundError:
        return p_obj
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: refusing non-directory ancestor in {_scrub_user_paths(raw)}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"{label}: refusing symlink {_scrub_user_paths(raw)}")
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        raise ValueError(f"{label}: refusing special file {_scrub_user_paths(raw)}")
    return p_obj


def _read_regular_bytes_bounded(path: Path, label: str, max_bytes: int = _MAX_TEXT_BYTES) -> bytes:
    _assert_safe_host_path(path, label)
    if path.is_symlink():
        raise ValueError(f"{label}: refusing symlink {_scrub_user_paths(str(path))}")
    pre_st = os.lstat(str(path))
    if not stat.S_ISREG(pre_st.st_mode):
        raise ValueError(f"{label}: refusing non-regular file {_scrub_user_paths(str(path))}")
    if (pre_st.st_mode & 0o444) == 0:
        raise ValueError(f"{label}: refusing unreadable file (mode 0000): {_scrub_user_paths(str(path))}")
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: refusing non-regular file {path}")
        if (st.st_mode & 0o444) == 0:
            raise ValueError(f"{label}: refusing unreadable file (mode 0000)")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: exceeds {max_bytes} byte limit")
        raw = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(raw) > max_bytes:
        raise ValueError(f"{label}: exceeds {max_bytes} byte limit")
    return raw


def _check_ext4_magic(path: Path) -> None:
    """Fail closed unless path is a regular file carrying an ext2/3/4 superblock magic."""
    pre_st = os.lstat(str(path))
    if stat.S_ISLNK(pre_st.st_mode) or not stat.S_ISREG(pre_st.st_mode):
        raise ValueError(f"target is not a regular file: {_scrub_user_paths(str(path))}")
    if (pre_st.st_mode & 0o444) == 0:
        raise ValueError(f"target is unreadable (mode 0000): {_scrub_user_paths(str(path))}")
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"target is not a regular file: {path}")
        if (st.st_mode & 0o444) == 0:
            raise ValueError(f"target is unreadable (mode 0000): {_scrub_user_paths(str(path))}")
        if st.st_size < EXT4_SUPERBLOCK_OFFSET + EXT4_MAGIC_OFFSET + 2:
            raise ValueError(f"ext4 image too small ({st.st_size} bytes): {path}")
        os.lseek(fd, EXT4_SUPERBLOCK_OFFSET + EXT4_MAGIC_OFFSET, os.SEEK_SET)
        magic = os.read(fd, 2)
        if magic != EXT4_SUPER_MAGIC:
            raise ValueError(f"not a valid ext4 image (bad superblock magic): {path}")
    finally:
        os.close(fd)


class RootfsInspector:
    """Read-only fail-closed abstraction over either a directory tree or an ext4 image."""

    def __init__(self, target: Path, debugfs_bin: str | None = None) -> None:
        self.target = target
        _assert_safe_host_path(target, "target")
        try:
            lst = os.lstat(target)
        except OSError as exc:
            raise FileNotFoundError(f"target not found: {target}") from exc
        if stat.S_ISLNK(lst.st_mode):
            raise ValueError(f"refusing symlink target: {target}")
        if stat.S_ISDIR(lst.st_mode):
            if (lst.st_mode & 0o444) == 0 or not os.access(str(target), os.R_OK | os.X_OK):
                raise ValueError(f"target directory is unreadable: {_scrub_user_paths(str(target))}")
            self.is_image = False
            self.debugfs_bin = None
        elif stat.S_ISREG(lst.st_mode):
            _check_ext4_magic(target)
            self.is_image = True
            self.debugfs_bin = debugfs_bin if debugfs_bin is not None else _find_debugfs()
            if not self.debugfs_bin:
                raise RuntimeError("debugfs binary not found; cannot inspect ext4 image")
        else:
            raise ValueError(f"refusing non-directory, non-regular target: {target}")

    def _safe_rel(self, rel_abs_path: str) -> str:
        rel = rel_abs_path.lstrip("/")
        parts = Path(rel).parts
        if any(part in ("..", "") for part in parts):
            raise ValueError(f"unsafe relative path: {rel_abs_path!r}")
        return rel

    def _debugfs(self, cmd: str) -> str:
        assert self.debugfs_bin is not None
        proc = subprocess.run(
            [self.debugfs_bin, "-R", cmd, str(self.target)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if "Bad magic number in super-block" in proc.stderr:
            raise ValueError(f"corrupt ext4 image: {self.target}")
        return proc.stdout

    def exists(self, rel_abs_path: str) -> bool:
        p = self._safe_rel(rel_abs_path)
        if not self.is_image:
            full = self.target / p
            return full.exists() or full.is_symlink()
        return "Inode:" in self._debugfs(f"stat /{p}")

    def list_dir(self, rel_abs_path: str) -> list[str]:
        p = self._safe_rel(rel_abs_path)
        if not self.is_image:
            d = self.target / p
            try:
                if not d.is_dir():
                    return []
                return sorted(entry.name for entry in d.iterdir())
            except OSError:
                return []
        out = self._debugfs(f"ls -p /{p}")
        names: list[str] = []
        for line in out.splitlines():
            parts = line.split("/")
            if len(parts) >= 6 and parts[5] not in ("", ".", ".."):
                names.append(parts[5])
        return sorted(names)


def load_corpus_gui_apps(repo_root: Path = REPO_ROOT) -> list[dict[str, str]]:
    """Return all pinned GUI entries ([[app]] + [[bundle]]) from compat/apps/corpus.toml."""
    corpus_path = repo_root / "compat" / "apps" / "corpus.toml"
    data = tomllib.loads(_read_regular_bytes_bounded(corpus_path, "corpus.toml").decode("utf-8"))
    gui_apps: list[dict[str, str]] = []
    for section in ("app", "bundle"):
        for entry in data.get(section, []):
            if entry.get("kind") == "gui":
                gui_apps.append(
                    {
                        "id": str(entry["id"]),
                        "arch": str(entry.get("arch", "")),
                        "status": str(entry.get("status", "")),
                        "section": section,
                    }
                )
    return gui_apps


def check_launcher_env(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Verify the launcher never forwards the caller's display and sets the app's own (DN-0003).

    Each entry is True when the program keeps that variable away from the app."""
    wcos_run = repo_root / "compat" / "launcher" / "wcos-run"
    wcos_helper = repo_root / "compat" / "launcher" / "wcos-run-helper"
    result: dict[str, Any] = {"ok": False, "wcos_run": {}, "wcos_run_helper": {}}
    if not wcos_run.is_file() or not wcos_helper.is_file():
        return result
    run_text = _read_regular_bytes_bounded(wcos_run, "wcos-run").decode("utf-8", errors="replace")
    helper_text = _read_regular_bytes_bounded(wcos_helper, "wcos-run-helper").decode("utf-8", errors="replace")
    allow = re.search(r"^ALLOW = \((.*?)\)", run_text, re.M | re.S)
    ignored = re.search(r"^DISPLAY_VARS = \((.*?)\)", helper_text, re.M | re.S)
    for var in ("WAYLAND_DISPLAY", "DISPLAY", "XDG_RUNTIME_DIR"):
        result["wcos_run"][var] = bool(allow) and f'"{var}"' not in allow.group(1)
        result["wcos_run_helper"][var] = bool(ignored) and f'"{var}"' in ignored.group(1)
    result["sets_app_display"] = 'env["WAYLAND_DISPLAY"] = display' in helper_text
    result["ok"] = (all(result["wcos_run"].values()) and all(result["wcos_run_helper"].values())
                    and result["sets_app_display"])
    return result


def audit_rootfs(target: Path, repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    insp = RootfsInspector(target)

    wine_drivers: dict[str, dict[str, bool]] = {}
    for arch, paths in WINE_DRIVERS.items():
        wine_drivers[arch] = {p: insp.exists(p) for p in paths}

    wayland_libs: dict[str, dict[str, bool]] = {}
    for arch, (libdir, libs) in WAYLAND_LIBS.items():
        wayland_libs[arch] = {lib: insp.exists(f"{libdir}/{lib}") for lib in libs}

    graphics_libs: dict[str, dict[str, bool]] = {}
    for arch, (libdir, libs) in GRAPHICS_LIBS.items():
        graphics_libs[arch] = {lib: insp.exists(f"{libdir}/{lib}") for lib in libs}

    dri = {
        "amd64": insp.list_dir("/usr/lib/x86_64-linux-gnu/dri"),
        "i386": insp.list_dir("/usr/lib/i386-linux-gnu/dri"),
    }
    egl_vendors = insp.list_dir("/usr/share/glvnd/egl_vendor.d")
    vulkan_icds = insp.list_dir("/usr/share/vulkan/icd.d")

    bins = {
        "Xwayland": insp.exists("/usr/bin/Xwayland"),
        "Xvfb": insp.exists("/usr/bin/Xvfb"),
        "grim": insp.exists("/usr/bin/grim"),
        "seatd": insp.exists("/usr/bin/seatd") or insp.exists("/usr/sbin/seatd"),
        "systemd-logind": insp.exists("/usr/lib/systemd/systemd-logind")
        or insp.exists("/lib/systemd/systemd-logind"),
        "compositors": [c for c in COMPOSITORS if insp.exists(f"/usr/bin/{c}")],
    }

    launcher = check_launcher_env(repo_root)

    gaps: list[dict[str, str]] = []
    for arch in ("amd64", "i386"):
        if not wine_drivers[arch][WINE_DRIVERS[arch][0]] or not wine_drivers[arch][WINE_DRIVERS[arch][1]]:
            gaps.append({"severity": "P0", "item": f"winewayland ({arch})", "detail": "winewayland.so or winewayland.drv missing"})
        for lib, present in wayland_libs[arch].items():
            if not present:
                gaps.append({"severity": "P0", "item": f"{lib} ({arch})", "detail": "required DT_NEEDED by winewayland.so"})
    if not graphics_libs["amd64"]["libEGL.so.1"] or not egl_vendors:
        gaps.append({"severity": "P0", "item": "EGL / libegl-mesa0 (amd64)", "detail": "dlopen'd by winewayland.so; egl_vendor.d empty or libEGL.so.1 missing"})
    if not bins["compositors"]:
        gaps.append({"severity": "P0", "item": "Wayland compositor", "detail": f"none of {', '.join(COMPOSITORS)} installed"})
    if not bins["Xwayland"]:
        gaps.append({"severity": "P0", "item": "Xwayland", "detail": "needed for per-app X11 fallback on Wayland"})
    if not bins["seatd"] and not bins["systemd-logind"]:
        gaps.append({"severity": "P0", "item": "seat manager", "detail": "neither systemd-logind nor seatd installed"})
    if "virtio_gpu_dri.so" not in dri["amd64"]:
        gaps.append({"severity": "P0", "item": "virtio_gpu_dri.so (amd64)", "detail": "needed for hardware-accelerated / virgl virtio-gpu"})
    if not graphics_libs["i386"]["libEGL.so.1"] or not graphics_libs["i386"]["libGL.so.1"] or not dri["i386"]:
        gaps.append({"severity": "P1", "item": "32-bit Mesa/EGL/GL (i386)", "detail": "libegl1:i386, libegl-mesa0:i386, libgl1:i386, libgl1-mesa-dri:i386 missing for 32-bit GUI/GL apps"})
    if not vulkan_icds or not graphics_libs["amd64"]["libvulkan.so.1"] or not graphics_libs["i386"]["libvulkan.so.1"]:
        gaps.append({"severity": "P1", "item": "Vulkan ICDs (amd64 + i386)", "detail": "mesa-vulkan-drivers (amd64/i386) and libvulkan1:i386 missing for VK_KHR_wayland_surface / DXVK"})
    if not bins["grim"]:
        gaps.append({"severity": "P2", "item": "grim", "detail": "Wayland screenshot tool to replace xwd in automated guest GUI checks"})
    if not launcher["ok"]:
        gaps.append({"severity": "P0", "item": "compat/launcher app display", "detail": "the launcher forwards the caller's display variables or doesn't set the app's own (DN-0003)"})

    sw_dri_names = {"swrast_dri.so", "kms_swrast_dri.so", "libgallium_dri.so"}
    sw_dri_amd64 = any(name in sw_dri_names for name in dri["amd64"])
    sw_vulkan_icds = [n for n in vulkan_icds if "lvp_icd" in n.lower()]
    hw_vulkan_icds = [n for n in vulkan_icds if "lvp_icd" not in n.lower()]
    bare_metal_fallback = {
        "software_dri_amd64": sw_dri_amd64,
        "software_vulkan_icd": bool(sw_vulkan_icds),
        "hardware_vulkan_icd_count": len(hw_vulkan_icds),
    }

    p0_gaps = [g for g in gaps if g["severity"] == "P0"]
    return {
        "schema": "wcos-wayland-readiness-v1",
        "target": str(target),
        "target_kind": "ext4-image" if insp.is_image else "directory",
        "ready_for_wayland_p0": len(p0_gaps) == 0,
        "ready_for_wayland_full": len(gaps) == 0,
        "bare_metal_fallback": bare_metal_fallback,
        "wine_drivers": wine_drivers,
        "wayland_libs": wayland_libs,
        "graphics_libs": graphics_libs,
        "dri": dri,
        "egl_vendors": egl_vendors,
        "vulkan_icds": vulkan_icds,
        "binaries": bins,
        "launcher_env": launcher,
        "gaps": gaps,
    }


_USER_PATH_PII_RE = re.compile(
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

def _scrub_user_paths_raw(text: str) -> str:
    return _USER_PATH_PII_RE.sub("/<user-dir>", str(text))


def _scrub_user_paths(text: str) -> str:
    return _scrub_user_paths_raw(_scrub_pct_tokens(str(text), _scrub_user_paths_raw))

_scrub_user_path = _scrub_user_paths


def probe_runtime_wayland_env(env: dict[str, str] | None = None) -> dict[str, Any]:
    """Read-only fail-closed probe of live Wayland runtime socket & XDG_RUNTIME_DIR.

    Never creates directories, never touches network, and never emits raw user paths.
    """
    src_env = os.environ if env is None else env
    raw_xdg = str(src_env.get("XDG_RUNTIME_DIR") or "").strip()
    raw_disp = str(src_env.get("WAYLAND_DISPLAY") or "").strip()
    if not raw_xdg:
        return {
            "ok": False,
            "reason": "missing_xdg_runtime_dir",
            "xdg_runtime_writable": False,
            "socket_present": False,
        }
    try:
        xdg_path = _assert_safe_host_path(raw_xdg, "XDG_RUNTIME_DIR")
        st = os.lstat(str(xdg_path))
    except (ValueError, OSError):
        return {
            "ok": False,
            "reason": "invalid_xdg_runtime_dir",
            "xdg_runtime_writable": False,
            "socket_present": False,
        }
    if not stat.S_ISDIR(st.st_mode):
        return {
            "ok": False,
            "reason": "xdg_runtime_dir_not_directory",
            "xdg_runtime_writable": False,
            "socket_present": False,
        }
    fl = None
    try:
        fl = os.statvfs(str(xdg_path)).f_flag
    except OSError:
        fl = None
    ro_fs = bool(isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1)))
    writable = (not ro_fs) and os.access(str(xdg_path), os.W_OK | os.X_OK)
    if not writable:
        return {
            "ok": False,
            "reason": "xdg_runtime_dir_readonly",
            "xdg_runtime_writable": False,
            "socket_present": False,
        }
    if not raw_disp or "/" in raw_disp or "\\" in raw_disp or ".." in raw_disp or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_disp):
        return {
            "ok": False,
            "reason": "missing_or_invalid_wayland_display",
            "xdg_runtime_writable": True,
            "socket_present": False,
        }
    sock = xdg_path / raw_disp
    try:
        sst = os.lstat(str(sock))
        is_sock = stat.S_ISSOCK(sst.st_mode)
    except OSError:
        is_sock = False
    return {
        "ok": is_sock,
        "reason": "ok" if is_sock else "wayland_socket_missing",
        "xdg_runtime_writable": True,
        "socket_present": is_sock,
    }


def format_text(report: dict[str, Any]) -> str:
    lines = [
        f"wayland-readiness: target={report['target']} ({report['target_kind']})",
        f"  P0 ready: {'YES' if report['ready_for_wayland_p0'] else 'NO'}  |  Full ready: {'YES' if report['ready_for_wayland_full'] else 'NO'}",
        f"  winewayland (amd64/i386): {all(report['wine_drivers']['amd64'].values())} / {all(report['wine_drivers']['i386'].values())}",
        f"  EGL vendors: {report['egl_vendors'] or ['NONE']}",
        f"  Vulkan ICDs: {report['vulkan_icds'] or ['NONE']}",
        f"  DRI amd64={len(report['dri']['amd64'])}, i386={len(report['dri']['i386'])}",
        f"  compositors={report['binaries']['compositors'] or ['NONE']}, Xwayland={report['binaries']['Xwayland']}, Xvfb={report['binaries']['Xvfb']}, grim={report['binaries']['grim']}",
        f"  launcher app display OK: {report['launcher_env']['ok']}",
    ]
    if report["gaps"]:
        lines.append(f"  Gaps ({len(report['gaps'])}):")
        for g in report["gaps"]:
            lines.append(f"    [{g['severity']}] {g['item']}: {g['detail']}")
    else:
        lines.append("  Gaps: none")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Audit WCOS Wine rootfs for Phase 3 Wayland readiness")
    ap.add_argument(
        "--rootfs",
        type=str,
        default=str(REPO_ROOT / "kernel" / "boot" / "work" / "rootfs-wine.ext4"),
        help="Path to staged rootfs directory or .ext4 image",
    )
    ap.add_argument("--json", action="store_true", help="Emit JSON report")
    ap.add_argument(
        "--require-wayland-ready",
        action="store_true",
        help="Exit 1 if any P0 Wayland readiness gap remains",
    )
    args = ap.parse_args(argv)
    try:
        rootfs_path = _assert_safe_host_path(args.rootfs, "rootfs")
        report = audit_rootfs(rootfs_path)
    except (FileNotFoundError, ValueError, RuntimeError, OSError) as exc:
        print(f"wayland-readiness: {_scrub_user_paths(str(exc))}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    else:
        print(format_text(report))
    if args.require_wayland_ready and not report["ready_for_wayland_p0"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
