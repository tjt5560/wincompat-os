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
import json
import os
import re
import shlex
import sys
from pathlib import Path
from typing import Any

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


def window_hints_for_app(app: dict[str, Any]) -> dict[str, Any]:
    """Expected Phase 3 Wayland window hints for a compat_center.json app."""
    app_id = wine_app_id_for_exe(str(app.get("exe", "")))
    return {
        "compat_id": app.get("id"),
        "app_id": app_id,
        "startup_wm_class": app_id,
        "display_backend": "wayland",
        "forbidden_env": list(FORBIDDEN_DISPLAY_VARS),
        "title_max_len": 120,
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
    if "\n" in exe_path or "\r" in exe_path or "\x00" in exe_path:
        raise ValueError("exe_path contains control characters")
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

    return problems


def audit_corpus_metadata(compat_center_path: Path = COMPAT_CENTER_JSON) -> dict[str, Any]:
    """Audit every app in compat_center.json for Phase 3 desktop metadata readiness."""
    data = json.loads(compat_center_path.read_text(encoding="utf-8"))
    apps = data.get("apps", [])
    by_id = {a["id"]: a for a in apps}
    problems: list[str] = []
    wm_classes: dict[str, list[str]] = {}
    gui_with_mime = 0

    for app in apps:
        aid = app["id"]
        exe = str(app.get("exe", ""))
        if not exe:
            problems.append(f"{aid}: missing exe")
            continue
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
        "shared_wm_classes": shared_wm,
        "problems": problems,
        "ok": len(problems) == 0,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Audit WCOS Phase 3 Windows-app desktop metadata.")
    ap.add_argument("--compat-center", type=Path, default=COMPAT_CENTER_JSON)
    ap.add_argument("--json", action="store_true")
    ns = ap.parse_args(argv)
    rep = audit_corpus_metadata(ns.compat_center)
    if ns.json:
        print(json.dumps(rep, indent=2))
    else:
        print(
            f"desktop-metadata: {'OK' if rep['ok'] else 'FAIL'} "
            f"({rep['apps_checked']} apps, {rep['gui_apps_with_mime']} GUI MIME mappings, "
            f"{len(rep['problems'])} problems)"
        )
        for p in rep["problems"]:
            print(f"  - {p}", file=sys.stderr)
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
