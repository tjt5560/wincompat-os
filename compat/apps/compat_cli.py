#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline Live-ISO Compatibility CLI for testers and Shell integration.

Zero network imports. Subcommands:
  1. search <query>      -- Search compat_center.json (status, arch, GPU tier, D3D backend, notes).
  2. check <file>        -- Safe O_NOFOLLOW preflight via installer_preflight.py + wcos-run guidance.
  3. report --app ...    -- Redacted JSON preview via compat_report.py; 0600 save requires --opt-in.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import shlex
import stat
import sys
from typing import Any

_HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = _HERE.parents[1] if len(_HERE.parents) >= 2 else _HERE


def _resolve_companion(filename: str, repo_rel: str) -> pathlib.Path:
    sibling = _HERE / filename
    if sibling.is_file() and not sibling.is_symlink():
        return sibling
    return REPO_ROOT / repo_rel


DEFAULT_COMPAT_CENTER = _resolve_companion("compat_center.json", "compat/apps/compat_center.json")
FORBIDDEN_SYSTEM_PREFIXES = ("/dev", "/proc", "/sys")
MAX_HASH_BYTES = 256 * 1024 * 1024  # 256 MiB streaming cap


def _load_module(name: str, path: pathlib.Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod



def format_plain_error(exc: Exception) -> str:
    """Convert internal exceptions into plain-language guidance with zero tracebacks or internal paths."""
    if isinstance(exc, FileNotFoundError):
        return "Could not find that file. Check the filename and try again."
    if isinstance(exc, PermissionError):
        return "Could not read that file because permission was denied. Check the file permissions and try again."
    if isinstance(exc, IsADirectoryError):
        return "That path is a folder, not a Windows program. Choose a .exe file instead."
    msg = str(exc)
    low = msg.lower()
    if "without explicit --opt-in" in low:
        return "Report not saved: review the JSON preview above, then re-run with --opt-in if you want to save it."
    if "refusing system path" in low:
        return "Refused system device path. Choose a regular Windows .exe file in your personal or tester folder."
    if "refusing symlink" in low:
        return "Refused symbolic link for safety. Pass the real Windows .exe file directly instead of a link."
    if "refusing non-regular file" in low:
        return "That path is not a regular file. Choose a regular Windows .exe file instead."
    if "exceeds" in low and "bytes" in low:
        return "That file is larger than the offline preflight limit (256 MiB)."
    return "Could not complete that request. Check the arguments and file path, then try again."


def _check_safe_regular_file(path: pathlib.Path, label: str) -> None:
    s = str(path)
    for prefix in FORBIDDEN_SYSTEM_PREFIXES:
        if s == prefix or s.startswith(prefix + "/"):
            raise ValueError(f"{label}: refusing system path {path}")
    st = os.lstat(str(path))
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"{label}: refusing symlink {path}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label}: refusing non-regular file {path}")


def _sha256_regular_file(path: pathlib.Path) -> str:
    _check_safe_regular_file(path, "file")
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    h = hashlib.sha256()
    total = 0
    try:
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_HASH_BYTES:
                raise ValueError(f"file exceeds {MAX_HASH_BYTES} bytes")
            h.update(chunk)
    finally:
        os.close(fd)
    return h.hexdigest()


def _load_compat_center(cc_path: pathlib.Path = DEFAULT_COMPAT_CENTER) -> list[dict[str, Any]]:
    _check_safe_regular_file(cc_path, "compat_center.json")
    fd = os.open(str(cc_path), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        raw = os.read(fd, 4 * 1024 * 1024)
    finally:
        os.close(fd)
    data = json.loads(raw.decode("utf-8"))
    apps = data.get("apps", [])
    if not isinstance(apps, list):
        raise ValueError("compat_center.json: missing apps list")
    return apps


def search_apps(query: str, *, compat_center_path: pathlib.Path = DEFAULT_COMPAT_CENTER) -> list[dict[str, Any]]:
    """Case-insensitive offline search across compat_center.json."""
    q = query.strip().lower()
    apps = _load_compat_center(compat_center_path)
    if not q:
        return list(apps)
    hits: list[dict[str, Any]] = []
    for app in apps:
        haystack = " ".join(
            str(app.get(k, "") or "")
            for k in ("id", "name", "exe", "kind", "status", "label", "summary", "min_gpu_tier", "d3d_backend")
        ).lower()
        if q in haystack:
            hits.append(app)
    return hits


def check_file(
    file_path: pathlib.Path,
    *,
    compat_center_path: pathlib.Path = DEFAULT_COMPAT_CENTER,
) -> dict[str, Any]:
    """Safely preflight a Windows .exe/.msi file (O_NOFOLLOW, regular-file check)."""
    _check_safe_regular_file(file_path, "target")
    digest = _sha256_regular_file(file_path)
    apps = _load_compat_center(compat_center_path)

    matched_app: dict[str, Any] | None = None
    for app in apps:
        if app.get("sha256") == digest:
            matched_app = app
            break
    if matched_app is None:
        base_lower = file_path.name.lower()
        for app in apps:
            if str(app.get("exe", "")).lower() == base_lower:
                matched_app = app
                break

    ip = _load_module("installer_preflight", _resolve_companion("installer_preflight.py", "compat/launcher/installer_preflight.py"))
    preflight = ip.classify_installer(str(file_path))
    prompt = ip.build_graceful_prompt(preflight, matched_app, apps)

    is_msi = (
        preflight.get("installer_kind") == "msi"
        or preflight.get("code") == "msi-unsupported"
        or file_path.suffix.lower() == ".msi"
    )
    is_unsupported_non_pe = (preflight.get("supported") is False) and not is_msi
    wcos_run_cmd = None if (is_msi or is_unsupported_non_pe) else f"wcos-run {shlex.quote(str(file_path))}"

    alternative = None
    if matched_app and isinstance(matched_app.get("alternative"), dict):
        alternative = matched_app["alternative"]

    return {
        "ok": True,
        "file": file_path.name,
        "sha256": digest,
        "preflight": preflight,
        "matched_app": {
            "id": matched_app["id"],
            "name": matched_app["name"],
            "status": matched_app["status"],
            "label": matched_app["label"],
        }
        if matched_app
        else None,
        "verdict": prompt.get("headline") or prompt.get("summary") or preflight.get("kind", "unknown"),
        "prompt": prompt,
        "alternative": alternative,
        "wcos_run_command": wcos_run_cmd,
    }


def build_and_optionally_save_report(
    *,
    app_query: str,
    status: str,
    comment: str = "",
    save_path: pathlib.Path | None = None,
    opt_in: bool = False,
    compat_center_path: pathlib.Path = DEFAULT_COMPAT_CENTER,
) -> dict[str, Any]:
    """Build redacted report preview via compat_report.py; write 0600 only if --opt-in is set."""
    if save_path is not None and not opt_in:
        raise ValueError("refusing to save report without explicit --opt-in")

    cr = _load_module("compat_report", _resolve_companion("compat_report.py", "compat/apps/compat_report.py"))
    apps = _load_compat_center(compat_center_path)
    q_low = app_query.strip().lower()
    matched = next(
        (a for a in apps if a.get("id", "").lower() == q_low or a.get("name", "").lower() == q_low),
        None,
    )
    app_id = matched["id"] if matched else app_query.strip()
    app_version = matched["version"] if matched else "unknown"
    gpu_tier = matched.get("min_gpu_tier", "Desktop-only") if matched else "Desktop-only"

    payload = cr.build_report_preview(
        app_id=app_id,
        app_version=app_version,
        wcos_version="wcos-live",
        wine_version="wine-offline",
        observed_status=status,
        gpu_tier=gpu_tier,
        comment=comment,
    )
    preview_text = cr.format_preview_json(payload)

    saved = False
    if save_path is not None:
        cr.export_opt_in_report(payload, save_path, opt_in=True)
        saved = True

    return {
        "ok": True,
        "payload": payload,
        "preview_json": preview_text,
        "saved": saved,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Offline WCOS Compatibility CLI (search, check, report).")
    ap.add_argument("--compat-center", type=pathlib.Path, default=DEFAULT_COMPAT_CENTER)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_search = sub.add_parser("search", help="Search compat_center.json")
    p_search.add_argument("query", nargs="?", default="")
    p_search.add_argument("--json", action="store_true")

    p_check = sub.add_parser("check", help="Safely preflight a .exe or .msi file")
    p_check.add_argument("file", type=pathlib.Path)
    p_check.add_argument("--json", action="store_true")

    p_rep = sub.add_parser("report", help="Preview (and optionally opt-in save) a redacted feedback JSON")
    p_rep.add_argument("--app", required=True, help="App ID or display name")
    p_rep.add_argument("--status", required=True, choices=("works", "unstable", "broken"))
    p_rep.add_argument("--comment", default="")
    p_rep.add_argument("--save", type=pathlib.Path, default=None, help="Output JSON path (requires --opt-in)")
    p_rep.add_argument("--opt-in", action="store_true", help="Explicit consent to write the redacted report JSON")

    args = ap.parse_args(argv)
    try:
        if args.cmd == "search":
            hits = search_apps(args.query, compat_center_path=args.compat_center)
            if args.json:
                print(json.dumps(hits, indent=2))
            else:
                if not hits:
                    print(f"No Compatibility Center entries matched {args.query!r}.")
                for a in hits:
                    print(
                        f"- {a['name']} ({a['id']}): {a['label']} | arch={a['arch']} | "
                        f"gpu={a.get('min_gpu_tier', 'none')} | d3d={a.get('d3d_backend', 'none')}"
                    )
                    print(f"  Note: {a.get('summary', '')}")
                    if a.get("gpu_fallback_note"):
                        print(f"  GPU: {a['gpu_fallback_note']}")
                    if isinstance(a.get("alternative"), dict):
                        alt = a["alternative"]
                        print(f"  Alternative: {alt['name']} ({alt['id']}) -- {alt.get('reason', '')}")
            return 0

        if args.cmd == "check":
            res = check_file(args.file, compat_center_path=args.compat_center)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                pf = res["preflight"]
                kind = pf.get("installer_kind") or pf.get("kind") or "unknown"
                print(f"File: {res['file']} (arch={pf.get('arch', 'unknown')}, kind={kind})")
                print(f"Verdict: {res['verdict']}")
                if res["alternative"]:
                    alt = res["alternative"]
                    print(f"Tested alternative: {alt['name']} ({alt['id']}) -- {alt.get('reason', '')}")
                if res["wcos_run_command"]:
                    print(f"Run via scanner: {res['wcos_run_command']}")
                elif kind == "msi" or pf.get("code") == "msi-unsupported":
                    print(
                        "Run via scanner: refused fail-closed (.msi installers are not supported yet). "
                        "Next step: use a portable or standalone .exe build instead."
                    )
                else:
                    print(
                        "Run via scanner: refused fail-closed (file is not a valid Windows .exe). "
                        "Next step: verify the download and choose a runnable Windows .exe file."
                    )
            return 0

        if args.cmd == "report":
            res = build_and_optionally_save_report(
                app_query=args.app,
                status=args.status,
                comment=args.comment,
                save_path=args.save,
                opt_in=args.opt_in,
                compat_center_path=args.compat_center,
            )
            print(res["preview_json"])
            if res["saved"]:
                print(f"Saved redacted report (0600) to {args.save}", file=sys.stderr)
            return 0
    except (OSError, ValueError) as exc:
        print(f"compat-cli: {format_plain_error(exc)}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
