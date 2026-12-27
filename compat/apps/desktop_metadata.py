#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 3 desktop integration metadata for Windows apps under Wine Wayland.

Provides clean-room, host-testable helpers for:
- Wine Wayland xdg_toplevel.app_id / XWayland WM_CLASS window-hint derivation
  and matching live compositor windows back to compat_center.json entries.
- XDG .desktop entry generation and validation aligned with Shell's
  `shell/native/src/apps.rs` (`Exec=/usr/bin/wcos-open start ...`,
  `X-WCOS-App`, `StartupWMClass`, `MimeType`, `Terminal`, `NoDisplay`).
- Auditing all committed entries in compat/apps/compat_center.json against
  Phase 3 desktop and DN-0003 Wayland-only rules (no X11 fallback).
"""

from __future__ import annotations

import argparse
import errno
import importlib.util
import json
import os
import re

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
    """Redact personal home-directory prefixes before printing diagnostics."""
    return _USER_PATH_RE.sub("<user-path>", str(text))
import secrets
import shlex
import stat
import sys
from pathlib import Path
from typing import Any

def _scrub_user_path(text: object) -> str:
    return _scrub_user_path_raw(_scrub_pct_tokens(str(text), _scrub_user_path_raw))

REPO_ROOT = Path(__file__).resolve().parents[2]
COMPAT_CENTER_JSON = REPO_ROOT / "compat" / "apps" / "compat_center.json"

FORBIDDEN_DISPLAY_VARS = ("DISPLAY", "XAUTHORITY", "WAYLAND_SOCKET")
MIME_TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$")
WINDOWS_DRIVE_RE = re.compile(r"\b[A-Za-z]:\\[^\s]*\\([^\\\s]+)")

# Clean-room standard MIME associations for GUI apps in the pinned corpus,
# keyed by lowercase executable basename.
DEFAULT_MIME_TYPES: dict[str, tuple[str, ...]] = {
    "notepad++.exe": ("text/plain", "text/x-csrc", "text/x-python", "application/json"),
    "sumatrapdf.exe": ("application/pdf",),
    "qview.exe": ("image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp"),
    "peazip.exe": ("application/zip", "application/x-7z-compressed", "application/x-tar"),
    "db browser for sqlite.exe": ("application/vnd.sqlite3", "application/x-sqlite3"),
    "keepassxc.exe": ("application/x-keepass2",),
}


def sanitize_single_line(text: str, limit: int = 120) -> str:
    """Strip control characters and newlines, collapse runs, and cap length."""
    cleaned = "".join(" " if (ord(ch) < 32 or ord(ch) == 127) else ch for ch in text)
    cleaned = " ".join(cleaned.split())
    return cleaned[:limit]


def wine_app_id_for_exe(exe: str) -> str:
    """Canonical Wine Wayland xdg_toplevel.app_id / StartupWMClass for an .exe."""
    base = os.path.basename(exe.replace("\\", "/")).strip()
    return sanitize_single_line(base.casefold(), limit=100)


def normalize_window_title(title: str, limit: int = 120) -> str:
    """Clean a Wine window title for taskbar/switcher display (removes Z:\\ prefixes)."""
    cleaned = sanitize_single_line(title, limit=limit * 2)
    cleaned = WINDOWS_DRIVE_RE.sub(r"\1", cleaned)
    return cleaned[:limit]


def mime_types_for_app(app: dict[str, Any]) -> tuple[str, ...]:
    """Return standard freedesktop MIME types for a GUI app entry."""
    if app.get("kind") != "gui":
        return ()
    return DEFAULT_MIME_TYPES.get(wine_app_id_for_exe(str(app.get("exe", ""))), ())


_GPU_TIERS_MOD: Any = None


def _load_gpu_tiers() -> Any:
    global _GPU_TIERS_MOD
    if _GPU_TIERS_MOD is None:
        mod_path = Path(__file__).resolve().parent / "gpu_tiers.py"
        spec = importlib.util.spec_from_file_location("wcos_gpu_tiers_dm", mod_path)
        if not spec or not spec.loader:
            raise RuntimeError(f"cannot load {mod_path}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _GPU_TIERS_MOD = mod
    return _GPU_TIERS_MOD


def gpu_metadata_for_desktop_app(app: dict[str, Any]) -> dict[str, str]:
    """Return validated GPU-tier metadata for a compat_center.json or corpus app entry.

    Reads min_gpu_tier / d3d_backend / gpu_fallback_note when present in compat_center.json,
    otherwise derives them via compat/apps/gpu_tiers.py. Fails closed with ValueError on
    invalid values or control characters.
    """
    gt = _load_gpu_tiers()
    derived = gt.gpu_metadata_for_app(app)
    min_tier = app.get("min_gpu_tier", derived["min_gpu_tier"])
    backend = app.get("d3d_backend", derived["d3d_backend"])
    note = app.get("gpu_fallback_note", derived["gpu_fallback_note"])

    if not isinstance(min_tier, str) or min_tier not in gt.VALID_APP_MIN_TIERS:
        raise ValueError(f"invalid min_gpu_tier: {min_tier!r}")
    if not isinstance(backend, str) or backend not in gt.VALID_D3D_BACKENDS:
        raise ValueError(f"invalid d3d_backend: {backend!r}")
    if min_tier == "none" and backend != "none":
        raise ValueError(f"min_gpu_tier 'none' cannot use d3d_backend {backend!r}")
    if backend == "dxvk" and min_tier != "Full":
        raise ValueError("d3d_backend 'dxvk' requires min_gpu_tier 'Full'")
    if not isinstance(note, str) or any(ord(c) < 0x20 or ord(c) == 0x7F for c in note):
        raise ValueError("invalid gpu_fallback_note")
    return {
        "min_gpu_tier": min_tier,
        "d3d_backend": backend,
        "gpu_fallback_note": note.strip(),
    }


def window_hints_for_app(app: dict[str, Any]) -> dict[str, Any]:
    """Expected Phase 3 Wayland window hints and GPU-tier metadata for a compat_center.json app."""
    app_id = wine_app_id_for_exe(str(app.get("exe", "")))
    gpu = gpu_metadata_for_desktop_app(app)
    return {
        "compat_id": app.get("id"),
        "app_id": app_id,
        "startup_wm_class": app_id,
        "display_backend": "wayland",
        "forbidden_env": list(FORBIDDEN_DISPLAY_VARS),
        "title_max_len": 120,
        "min_gpu_tier": gpu["min_gpu_tier"],
        "d3d_backend": gpu["d3d_backend"],
        "gpu_fallback_note": gpu["gpu_fallback_note"],
    }


def match_window_to_app(
    window: dict[str, Any],
    apps: list[dict[str, Any]],
) -> dict[str, Any] | None:
    """Map a compositor window ({app_id, title}) to its compat_center.json entry.

    Matches strictly by compositor `app_id` (exact case-insensitive `.exe` match,
    then `.exe`-stripped match). Never guesses from untrusted window `title`
    alone, so a window cannot spoof another app's compatibility badge.
    """
    raw_id = sanitize_single_line(str(window.get("app_id", "")), limit=100).casefold()
    if not raw_id:
        return None

    exact = [a for a in apps if wine_app_id_for_exe(str(a.get("exe", ""))) == raw_id]
    if len(exact) == 1:
        return exact[0]
    if len(exact) > 1:
        return None

    stripped = raw_id[:-4] if raw_id.endswith(".exe") else raw_id
    by_stem = []
    for a in apps:
        wid = wine_app_id_for_exe(str(a.get("exe", "")))
        stem = wid[:-4] if wid.endswith(".exe") else wid
        if stem == stripped:
            by_stem.append(a)
    if len(by_stem) == 1:
        return by_stem[0]
    return None


def _desktop_exec_quote(arg: str) -> str:
    """Quote an Exec= argument per the Desktop Entry spec."""
    if not arg or any(ch in arg for ch in ' \t\n"\'\\><~|&;$*?#()`'):
        escaped = arg.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("`", "\\`")
        return f'"{escaped}"'
    return arg


def render_desktop_entry(app: dict[str, Any], exe_path: str) -> str:
    """Render a clean-room XDG .desktop file for a Windows app via wcos-open."""
    if not exe_path or any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in exe_path):
        raise ValueError("exe_path must be non-empty valid UTF-8 without control characters")
    name = sanitize_single_line(str(app.get("name", "")), limit=100)
    if not name:
        raise ValueError("app entry has empty name")
    compat_id = sanitize_single_line(str(app.get("id", "")), limit=100)
    if not compat_id:
        raise ValueError("app entry has empty id")

    wm_class = wine_app_id_for_exe(str(app.get("exe") or exe_path))
    mimes = mime_types_for_app(app)
    exec_line = f"/usr/bin/wcos-open start {_desktop_exec_quote(exe_path)}"
    if mimes:
        exec_line += " %f"

    kind = app.get("kind", "gui")
    lines = [
        "[Desktop Entry]",
        "Type=Application",
        "Version=1.5",
        f"Name={name}",
        f"Exec={exec_line}",
        f"Terminal={'true' if kind == 'console' else 'false'}",
        f"StartupWMClass={wm_class}",
        f"X-WCOS-App={compat_id}",
    ]
    gpu = gpu_metadata_for_desktop_app(app)
    if gpu["min_gpu_tier"] != "none":
        lines.append(f"X-WCOS-Min-GPU-Tier={gpu['min_gpu_tier']}")
        lines.append(f"X-WCOS-D3D-Backend={gpu['d3d_backend']}")
    if kind == "installer":
        lines.append("NoDisplay=true")
    if mimes:
        lines.append("MimeType=" + ";".join(mimes) + ";")
    return "\n".join(lines) + "\n"


def validate_desktop_entry(
    text: str,
    apps_by_id: dict[str, dict[str, Any]],
) -> list[str]:
    """Audit a Windows-app .desktop entry; return a list of problems (empty = OK)."""
    problems: list[str] = []
    if "\r" in text or "\x00" in text:
        problems.append("contains CR or NUL byte")
        return problems

    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if not lines or lines[0] != "[Desktop Entry]":
        problems.append("missing [Desktop Entry] header")
        return problems

    fields: dict[str, str] = {}
    for ln in lines[1:]:
        if "=" not in ln:
            problems.append(f"malformed line: {ln!r}")
            continue
        k, v = ln.split("=", 1)
        if k in fields:
            problems.append(f"duplicate key: {k}")
        fields[k] = v

    if fields.get("Type") != "Application":
        problems.append(f"Type must be Application, got {fields.get('Type')!r}")

    name = fields.get("Name", "")
    if not name or len(name) > 100 or any(ord(c) < 32 or ord(c) == 127 for c in name):
        problems.append("Name is missing, too long (>100), or contains control chars")

    exec_val = fields.get("Exec", "")
    try:
        argv = shlex.split(exec_val)
    except ValueError as e:
        problems.append(f"Exec failed to parse: {e}")
        argv = []

    if not argv:
        problems.append("Exec is empty")
    else:
        prog = os.path.basename(argv[0])
        if prog == "env" or any(a.startswith(("DISPLAY=", "XAUTHORITY=", "WAYLAND_SOCKET=")) for a in argv):
            problems.append("Exec must not inject display environment variables")
        if prog == "wcos-open":
            if len(argv) < 3 or argv[1] != "start":
                problems.append("Exec using wcos-open must invoke 'wcos-open start <exe>'")
            if "--anyway" in argv[2:]:
                problems.append("Exec must not pass --anyway to bypass compatibility prompts")
        elif prog == "wcos-run":
            if len(argv) < 2:
                problems.append("Exec using wcos-run must specify an executable")
        else:
            problems.append(f"Exec must launch via wcos-open or wcos-run, not {prog!r}")

    compat_id = fields.get("X-WCOS-App", "")
    if not compat_id:
        problems.append("missing X-WCOS-App")
    elif compat_id not in apps_by_id:
        problems.append(f"unknown X-WCOS-App id: {compat_id!r}")
    else:
        expected_wm = wine_app_id_for_exe(str(apps_by_id[compat_id].get("exe", "")))
        got_wm = fields.get("StartupWMClass", "")
        if got_wm != expected_wm:
            problems.append(f"StartupWMClass {got_wm!r} != expected {expected_wm!r}")
        if apps_by_id[compat_id].get("kind") == "installer" and fields.get("NoDisplay") != "true":
            problems.append("installer .desktop entry must set NoDisplay=true")

    mime_raw = fields.get("MimeType", "")
    if mime_raw:
        if not mime_raw.endswith(";"):
            problems.append("MimeType list must end with ';'")
        tokens = [t for t in mime_raw.split(";") if t]
        for tok in tokens:
            if not MIME_TOKEN_RE.fullmatch(tok):
                problems.append(f"invalid MimeType token: {tok!r}")

    gt = _load_gpu_tiers()
    got_gpu_tier = fields.get("X-WCOS-Min-GPU-Tier", "")
    got_d3d = fields.get("X-WCOS-D3D-Backend", "")
    if got_gpu_tier and got_gpu_tier not in gt.VALID_APP_MIN_TIERS:
        problems.append(f"invalid X-WCOS-Min-GPU-Tier: {got_gpu_tier!r}")
    if got_d3d and got_d3d not in gt.VALID_D3D_BACKENDS:
        problems.append(f"invalid X-WCOS-D3D-Backend: {got_d3d!r}")
    if compat_id in apps_by_id and (got_gpu_tier or got_d3d):
        try:
            exp_gpu = gpu_metadata_for_desktop_app(apps_by_id[compat_id])
        except ValueError as exc:
            problems.append(f"invalid expected GPU metadata: {exc}")
        else:
            if got_gpu_tier and got_gpu_tier != exp_gpu["min_gpu_tier"]:
                problems.append(
                    f"X-WCOS-Min-GPU-Tier {got_gpu_tier!r} != expected {exp_gpu['min_gpu_tier']!r}"
                )
            if got_d3d and got_d3d != exp_gpu["d3d_backend"]:
                problems.append(
                    f"X-WCOS-D3D-Backend {got_d3d!r} != expected {exp_gpu['d3d_backend']!r}"
                )

    return problems


_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")
_MAX_METADATA_JSON_BYTES = 4 * 1024 * 1024


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"disallowed JSON constant: {token}")


def _strict_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _raw_cli_path(raw: str) -> Path:
    if not raw or not raw.strip() or "\x00" in raw or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise argparse.ArgumentTypeError("empty, whitespace-only, or control-character path refused")
    return Path(raw)


def _assert_safe_fs_path(path: Path, label: str = "path") -> Path:
    raw = str(path)
    if not raw or not raw.strip() or "\x00" in raw or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"refusing empty, whitespace-only, or control-character {label}")
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"refusing parent traversal in {label}: {_scrub_user_path(path)}")
    for candidate in (str(path), re.sub(r"/+", "/", raw), os.path.abspath(str(path)), str(path.resolve(strict=False))):
        for pref in _FORBIDDEN_SYS_PREFIXES:
            if candidate == pref or candidate.startswith(pref + "/"):
                raise ValueError(f"refusing system path for {label}: {_scrub_user_path(path)}")
    cur = Path(os.path.abspath(str(path)))
    for anc in cur.parents:
        if anc == Path(anc.anchor):
            break
        try:
            st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(anc)}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlinked ancestor in {label}: {_scrub_user_path(anc)}")
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(anc)}")
    try:
        t_st = os.lstat(str(path))
    except FileNotFoundError:
        t_st = None
    except NotADirectoryError as exc:
        raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(path)}") from exc
    if t_st is not None:
        if stat.S_ISLNK(t_st.st_mode):
            raise ValueError(f"refusing symlink {label}: {_scrub_user_path(path)}")
        if stat.S_ISFIFO(t_st.st_mode) or stat.S_ISSOCK(t_st.st_mode) or stat.S_ISBLK(t_st.st_mode) or stat.S_ISCHR(t_st.st_mode):
            raise ValueError(f"refusing special file {label}: {_scrub_user_path(path)}")
    return path


def _read_regular_utf8_capped(path: Path, max_bytes: int, label: str) -> str:
    _assert_safe_fs_path(path, label)
    fd = os.open(
        str(path),
        os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing non-regular {label}: {_scrub_user_path(path)}")
        if (st.st_mode & 0o444) == 0:
            raise ValueError(f"refusing unreadable {label} (mode 0000): {_scrub_user_path(path)}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label} exceeds {max_bytes} byte limit: {_scrub_user_path(path)}")
        raw = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(raw) > max_bytes:
        raise ValueError(f"{label} exceeds {max_bytes} byte limit: {_scrub_user_path(path)}")
    return raw.decode("utf-8")


def audit_corpus_metadata(compat_center_path: Path = COMPAT_CENTER_JSON) -> dict[str, Any]:
    """Audit every app in compat_center.json for Phase 3 desktop & GPU-tier metadata readiness."""
    gt = _load_gpu_tiers()
    data = json.loads(_read_regular_utf8_capped(compat_center_path, _MAX_METADATA_JSON_BYTES, "compat_center"), object_pairs_hook=_strict_json_pairs, parse_constant=_reject_json_constant)
    if not isinstance(data, dict):
        raise ValueError("compat_center.json: root must be a JSON object")
    apps = data.get("apps", [])
    if not isinstance(apps, list) or not all(isinstance(a, dict) and isinstance(a.get("id"), str) for a in apps):
        raise ValueError("compat_center.json: missing or invalid apps list")
    by_id = {a["id"]: a for a in apps}
    problems: list[str] = []
    wm_classes: dict[str, list[str]] = {}
    gui_with_mime = 0
    gpu_tier_counts: dict[str, int] = {}

    raw_tiers = data.get("gpu_tiers")
    expected_tiers = [(t["tier"], t["rank"]) for t in gt.gpu_tiers_catalog()]
    if not isinstance(raw_tiers, list):
        problems.append("compat_center.json missing top-level gpu_tiers list")
        gpu_tiers_checked = 0
    else:
        gpu_tiers_checked = len(raw_tiers)
        got_tiers = [
            (t.get("tier"), t.get("rank"))
            for t in raw_tiers
            if isinstance(t, dict)
        ]
        if got_tiers != expected_tiers:
            problems.append(f"gpu_tiers catalog mismatch: got {got_tiers!r}, expected {expected_tiers!r}")

    for app in apps:
        aid = app["id"]
        exe = str(app.get("exe", ""))
        if not exe:
            problems.append(f"{aid}: missing exe")
            continue
        try:
            gpu = gpu_metadata_for_desktop_app(app)
        except ValueError as exc:
            problems.append(f"{aid}: {exc}")
            continue
        gpu_tier_counts[gpu["min_gpu_tier"]] = gpu_tier_counts.get(gpu["min_gpu_tier"], 0) + 1
        wm = wine_app_id_for_exe(exe)
        wm_classes.setdefault(wm, []).append(aid)
        desktop_text = render_desktop_entry(app, f"/opt/wcos/apps/{aid}/{exe}")
        for p in validate_desktop_entry(desktop_text, by_id):
            problems.append(f"{aid}: {p}")
        if mime_types_for_app(app):
            gui_with_mime += 1

    shared_wm = {wm: ids for wm, ids in wm_classes.items() if len(ids) > 1}
    return {
        "schema": "wcos-desktop-metadata-audit-v1",
        "apps_checked": len(apps),
        "gui_apps_with_mime": gui_with_mime,
        "gpu_tiers_checked": gpu_tiers_checked,
        "gpu_tier_counts": gpu_tier_counts,
        "shared_wm_classes": shared_wm,
        "problems": problems,
        "ok": len(problems) == 0,
    }


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Audit WCOS Phase 3 Windows-app desktop metadata.")
    ap.add_argument("--compat-center", type=_raw_cli_path, default=COMPAT_CENTER_JSON)
    ap.add_argument("--json", action="store_true")
    ns = ap.parse_args(argv)
    try:
        rep = audit_corpus_metadata(ns.compat_center)
    except (ValueError, OSError) as exc:
        print(f"desktop-metadata: error: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2
    if ns.json:
        print(json.dumps(rep, indent=2, allow_nan=False))
    else:
        print(
            f"desktop-metadata: {'OK' if rep['ok'] else 'FAIL'} "
            f"({rep['apps_checked']} apps, {rep['gui_apps_with_mime']} GUI MIME mappings, "
            f"{len(rep['problems'])} problems)"
        )
        for p in rep["problems"]:
            print(f"  - {_scrub_user_path(p)}", file=sys.stderr)
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())


# --- Clean-room .desktop & MIME registration + Phase 3 Exit 2 lifecycle ---

VALID_TOPLEVEL_STATES = frozenset({"maximized", "minimized", "activated", "fullscreen"})
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def desktop_entry_filename(compat_id: str) -> str:
    """Deterministic, safe .desktop filename unique per compat_id (disambiguates shared WMClass)."""
    cid = sanitize_single_line(compat_id, limit=100)
    if not cid or not SAFE_ID_RE.fullmatch(cid) or ".." in cid:
        raise ValueError(f"unsafe compat_id for .desktop filename: {compat_id!r}")
    return f"wcos-{cid}.desktop"


def _atomic_write_text(path: Path, text: str, mode: int = 0o644) -> None:
    """Write text atomically without following symlinks at the target path."""
    _assert_safe_fs_path(path, "output")
    try:
        st_dst = os.lstat(str(path))
        if not stat.S_ISREG(st_dst.st_mode):
            raise ValueError(f"output: refusing non-regular target {_scrub_user_path(path)}")
    except FileNotFoundError:
        pass
    parent = path.parent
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
            raise ValueError(f"refusing symlinked ancestor directory: {_scrub_user_path(existing_anc)}")
        if (st_par.st_mode & 0o222) == 0 or not os.access(str(existing_anc), os.W_OK | os.X_OK):
            raise PermissionError(errno.EACCES, "output directory is not writable", _scrub_user_path(existing_anc))
    if not parent.exists():
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = text.encode("utf-8")
    tmp = parent / f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    fd = os.open(
        str(tmp),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
        mode,
    )
    try:
        try:
            os.fchmod(fd, mode)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, getattr(errno, "ENOSYS", errno.EOPNOTSUPP)):
                raise
        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while writing desktop metadata")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp, path)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _update_mimeapps(
    mimeapps_path: Path,
    desktop_name: str,
    mimes: tuple[str, ...],
    remove: bool = False,
) -> None:
    """Atomically add or remove desktop_name in [Added Associations] of mimeapps.list."""
    if mimeapps_path.is_symlink():
        raise ValueError(f"refusing to modify symlinked mimeapps.list: {_scrub_user_path(mimeapps_path)}")
    sections: list[tuple[str, list[tuple[str, str]]]] = []
    if mimeapps_path.exists():
        fd = os.open(str(mimeapps_path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"mimeapps.list is not a regular file: {_scrub_user_path(mimeapps_path)}")
            with os.fdopen(fd, "rb") as f:
                fd = -1
                raw_bytes = f.read(1024 * 1024)
        finally:
            if fd >= 0:
                os.close(fd)
        cur_sec: str | None = None
        cur_items: list[tuple[str, str]] = []
        for raw in raw_bytes.decode("utf-8", errors="replace").splitlines():
            ln = raw.strip()
            if not ln or ln.startswith("#") or "\x00" in ln or "\ufffd" in ln:
                continue
            if ln.startswith("[") and ln.endswith("]") and len(ln) > 2:
                if cur_sec is not None:
                    sections.append((cur_sec, cur_items))
                cur_sec = ln[1:-1].strip()
                cur_items = []
            elif "=" in ln and cur_sec is not None:
                k, v = ln.split("=", 1)
                ks, vs = k.strip(), v.strip()
                if ks:
                    cur_items.append((ks, vs))
        if cur_sec is not None:
            sections.append((cur_sec, cur_items))

    sec_map: dict[str, dict[str, str]] = {}
    for name, items in sections:
        sec_map.setdefault(name, {}).update(items)
    added = sec_map.setdefault("Added Associations", {})

    def _dedupe(items: list[str]) -> list[str]:
        seen: set[str] = set()
        res: list[str] = []
        for item in items:
            if item and item not in seen:
                seen.add(item)
                res.append(item)
        return res

    if remove:
        for mime in list(added.keys()):
            entries = _dedupe([e for e in added[mime].split(";") if e and e != desktop_name])
            if entries:
                added[mime] = ";".join(entries) + ";"
            else:
                del added[mime]
    else:
        for mime in mimes:
            if not MIME_TOKEN_RE.fullmatch(mime):
                raise ValueError(f"invalid MIME type: {mime!r}")
            entries = _dedupe([e for e in added.get(mime, "").split(";") if e])
            if desktop_name not in entries:
                entries.append(desktop_name)
            added[mime] = ";".join(entries) + ";"

    out_lines: list[str] = []
    for sec_name, kv in sec_map.items():
        if not kv:
            continue
        out_lines.append(f"[{sec_name}]")
        for k, v in sorted(kv.items()):
            out_lines.append(f"{k}={v}")
        out_lines.append("")
    _atomic_write_text(mimeapps_path, "\n".join(out_lines), mode=0o644)


def register_desktop_entry(
    app: dict[str, Any],
    exe_path: str,
    apps_dir: Path,
    mimeapps_path: Path | None,
    apps_by_id: dict[str, dict[str, Any]],
) -> Path:
    """Validate and atomically install a .desktop entry (+ optional MIME associations)."""
    text = render_desktop_entry(app, exe_path)
    problems = validate_desktop_entry(text, apps_by_id)
    if problems:
        raise ValueError("desktop entry failed validation: " + "; ".join(problems))
    desktop_name = desktop_entry_filename(str(app["id"]))
    dest = apps_dir / desktop_name
    existed = dest.exists() and not dest.is_symlink()
    prev_text = _read_regular_utf8_capped(dest, 256 * 1024, "desktop_entry") if existed else None
    _atomic_write_text(dest, text, mode=0o644)
    mimes = mime_types_for_app(app)
    if mimeapps_path is not None and mimes:
        try:
            _update_mimeapps(mimeapps_path, desktop_name, mimes, remove=False)
        except Exception:
            try:
                if prev_text is not None:
                    _atomic_write_text(dest, prev_text, mode=0o644)
                else:
                    dest.unlink(missing_ok=True)
            except OSError:
                pass
            raise
    return dest


def unregister_desktop_entry(
    compat_id: str,
    apps_dir: Path,
    mimeapps_path: Path | None = None,
) -> bool:
    """Remove an installed .desktop entry (refusing symlinks) and prune mimeapps.list."""
    desktop_name = desktop_entry_filename(compat_id)
    dest = apps_dir / desktop_name
    if dest.is_symlink():
        raise ValueError(f"refusing to unlink symlink: {_scrub_user_path(dest)}")
    removed = False
    if dest.exists():
        dest.unlink()
        removed = True
    if mimeapps_path is not None and mimeapps_path.exists():
        _update_mimeapps(mimeapps_path, desktop_name, (), remove=True)
    return removed


def parse_installed_desktop_entries(apps_dir: Path) -> list[dict[str, str]]:
    """Read installed wcos-*.desktop entries for StartupWMClass / X-WCOS-App disambiguation.

    Skips symlinks, non-UTF8 filenames, oversized (>32 KiB) or malformed/stale files, and
    deduplicates repeated X-WCOS-App entries (preferring the canonical wcos-<id>.desktop name).
    """
    out: list[dict[str, str]] = []
    if not apps_dir.is_dir() or apps_dir.is_symlink():
        return out
    by_app: dict[str, dict[str, str]] = {}
    for path in sorted(apps_dir.glob("wcos-*.desktop")):
        name = path.name
        if any(0xD800 <= ord(c) <= 0xDFFF for c in name):
            continue
        if path.is_symlink() or not path.is_file():
            continue
        try:
            fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
        except OSError:
            continue
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > 32 * 1024:
                continue
            with os.fdopen(fd, "rb") as f:
                fd = -1
                raw = f.read(32 * 1024 + 1)
        except OSError:
            continue
        finally:
            if fd >= 0:
                os.close(fd)
        if len(raw) > 32 * 1024:
            continue
        text = raw.decode("utf-8", errors="replace")
        if "[Desktop Entry]" not in text:
            continue
        fields: dict[str, str] = {"desktop_file": name}
        for ln in text.splitlines():
            if "=" in ln and not ln.lstrip().startswith("#"):
                k, v = ln.split("=", 1)
                fields[k.strip()] = v.strip()
        cid = fields.get("X-WCOS-App", "")
        if not cid or not SAFE_ID_RE.fullmatch(cid) or ".." in cid:
            continue
        exec_val = fields.get("Exec", "")
        try:
            argv = shlex.split(exec_val)
        except ValueError:
            continue
        if len(argv) >= 3 and os.path.basename(argv[0]) == "wcos-open" and argv[1] == "start":
            fields["exe_path"] = argv[2]
        else:
            continue
        gt = _load_gpu_tiers()
        raw_tier = fields.get("X-WCOS-Min-GPU-Tier", "")
        raw_d3d = fields.get("X-WCOS-D3D-Backend", "")
        if raw_tier in gt.VALID_APP_MIN_TIERS:
            fields["min_gpu_tier"] = raw_tier
        if raw_d3d in gt.VALID_D3D_BACKENDS:
            fields["d3d_backend"] = raw_d3d
        canonical = f"wcos-{cid}.desktop"
        if cid not in by_app or name == canonical:
            by_app[cid] = fields
    out.extend(by_app.values())
    return out


def match_window_to_installed(
    window: dict[str, Any],
    installed: list[dict[str, str]],
    exe_path_hint: str | None = None,
) -> dict[str, str] | None:
    """Disambiguate a compositor window against installed .desktop entries.

    Resolves shared StartupWMClass entries (e.g. x64 vs x86 notepad++.exe) by
    filtering to installed entries first, and then by optional exe_path_hint
    from the launcher/cgroup if both architectures are installed. Never guesses
    from untrusted window titles.
    """
    raw_id = sanitize_single_line(str(window.get("app_id", "")), limit=100).casefold()
    if not raw_id:
        return None
    matches = [e for e in installed if e.get("StartupWMClass", "").casefold() == raw_id]
    if not matches:
        stripped = raw_id[:-4] if raw_id.endswith(".exe") else raw_id
        matches = [
            e
            for e in installed
            if (e.get("StartupWMClass", "").casefold().removesuffix(".exe")) == stripped
        ]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1 and exe_path_hint:
        norm_hint = os.path.normpath(exe_path_hint)
        by_exe = [e for e in matches if os.path.normpath(e.get("exe_path", "")) == norm_hint]
        if len(by_exe) == 1:
            return by_exe[0]
    return None


class WindowLifecycleTracker:
    """Tracks labwc zwlr_foreign_toplevel_handle_v1 lifecycle for Phase 3 Exit 2."""

    def __init__(self) -> None:
        self.windows: dict[int, dict[str, Any]] = {}

    def open_window(self, handle: int, app_id: str, title: str, geometry: tuple[int, int, int, int] | None = None) -> None:
        if handle in self.windows:
            raise ValueError(f"duplicate window handle: {handle}")
        if geometry is not None and (geometry[2] <= 0 or geometry[3] <= 0):
            raise ValueError(f"invalid initial geometry: {geometry!r}")
        self.windows[handle] = {
            "handle": handle,
            "app_id": sanitize_single_line(app_id, limit=100).casefold(),
            "title": sanitize_single_line(title, limit=240),
            "normalized_title": normalize_window_title(title),
            "states": frozenset(),
            "geometry": geometry,
            "closed": False,
            "transitions": ["open"],
        }

    def update_title(self, handle: int, title: str) -> None:
        w = self.windows[handle]
        if w["closed"]:
            raise ValueError(f"cannot update closed window {handle}")
        w["title"] = sanitize_single_line(title, limit=240)
        w["normalized_title"] = normalize_window_title(title)

    def set_geometry(self, handle: int, x: int, y: int, width: int, height: int) -> None:
        w = self.windows[handle]
        if w["closed"]:
            raise ValueError(f"cannot move closed window {handle}")
        if width <= 0 or height <= 0:
            raise ValueError(f"invalid geometry size: {width}x{height}")
        prev = w["geometry"]
        w["geometry"] = (x, y, width, height)
        if prev is None or (prev[0], prev[1]) != (x, y):
            w["transitions"].append("move")
        if prev is not None and (prev[2], prev[3]) != (width, height):
            w["transitions"].append("resize")

    def set_states(self, handle: int, states: set[str] | frozenset[str] | list[str]) -> None:
        w = self.windows[handle]
        if w["closed"]:
            raise ValueError(f"cannot change state of closed window {handle}")
        new_states = frozenset(states)
        unknown = new_states - VALID_TOPLEVEL_STATES
        if unknown:
            raise ValueError(f"unknown toplevel states: {sorted(unknown)}")
        prev = w["states"]
        if "minimized" in new_states and "minimized" not in prev:
            w["transitions"].append("minimize")
        if "minimized" not in new_states and "minimized" in prev:
            w["transitions"].append("restore")
        if "maximized" in new_states and "maximized" not in prev:
            w["transitions"].append("maximize")
        if "maximized" not in new_states and "maximized" in prev:
            w["transitions"].append("unmaximize")
        if "activated" in new_states and "activated" not in prev:
            w["transitions"].append("activate")
        w["states"] = new_states

    def close_window(self, handle: int) -> None:
        w = self.windows[handle]
        if w["closed"]:
            raise ValueError(f"window {handle} already closed")
        w["closed"] = True
        w["states"] = frozenset()
        w["transitions"].append("close")

    def active_windows(self) -> list[dict[str, Any]]:
        return [w for w in self.windows.values() if not w["closed"]]


def judge_phase3_exit2_lifecycle(
    tracker: WindowLifecycleTracker,
    expected_app_id: str,
    expected_title_substr: str,
    required_ops: tuple[str, ...] = ("open", "move", "minimize", "maximize", "close"),
) -> list[str]:
    """Verify Phase 3 Exit 2 window-management lifecycle for a Wine Wayland app."""
    want_id = sanitize_single_line(expected_app_id, limit=100).casefold()
    matched = [w for w in tracker.windows.values() if w["app_id"] == want_id]
    if not matched:
        return [f"no window observed with app_id={want_id!r}"]
    problems: list[str] = []
    # Require at least one window that satisfied title + all required lifecycle ops
    best = None
    for w in matched:
        if expected_title_substr in w["normalized_title"]:
            best = w
            break
    if best is None:
        titles = [w["normalized_title"] for w in matched]
        problems.append(f"no {want_id!r} window matched title {expected_title_substr!r} (saw {titles!r})")
    else:
        for op in required_ops:
            if op not in best["transitions"]:
                problems.append(f"{want_id!r} missing lifecycle transition {op!r} (saw {best['transitions']!r})")
        if "close" in required_ops and best["transitions"][-1] != "close":
            problems.append(f"{want_id!r} had transitions after close: {best['transitions']!r}")
    lingering = [w for w in tracker.active_windows() if w["app_id"] == want_id]
    if lingering:
        problems.append(f"{len(lingering)} lingering active {want_id!r} window(s) after close")
    return problems
