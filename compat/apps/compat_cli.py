#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline Live-ISO Compatibility CLI for testers and Shell integration.

Zero network imports. Subcommands:
  1. search <query>      -- Search compat_center.json (status, arch, GPU tier, D3D backend, notes).
  2. alternatives <q>    -- Suggest verified Works alternatives for an unstable app or category.
  3. check <file>        -- Safe O_NOFOLLOW preflight via installer_preflight.py + wcos-run guidance.
  4. triage [...]        -- Pre-report known-gap triage (PE imports, exit code, missing DLL, alternatives).
  5. report --app ...    -- Redacted JSON preview via compat_report.py; 0600 save requires --opt-in.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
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
        raise RuntimeError(f"cannot load module {name} from {_scrub_user_path(path)}")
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
    if "triage requires at least one" in low:
        return "Provide at least one triage input: --file, --exit-code, --dll, --comment, or --query."
    return "Could not complete that request. Check the arguments and file path, then try again."


def _strict_json_dumps(obj: Any, **kwargs: Any) -> str:
    kwargs.pop("allow_nan", None)
    return json.dumps(obj, allow_nan=False, **kwargs)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"disallowed JSON constant: {token}")


def _strict_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _raw_cli_path(raw: str) -> pathlib.Path:
    if not raw or not raw.strip() or "\x00" in raw or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise argparse.ArgumentTypeError("empty, whitespace-only, or control-character path refused")
    return pathlib.Path(raw)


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

def _assert_safe_path_no_symlinks(path: pathlib.Path, label: str) -> None:
    raw = str(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"{label}: refusing empty, whitespace-only, or control-character path")
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: refusing parent traversal {_scrub_user_path(path)}")
    for cand in (str(path), re.sub(r"/+", "/", raw), os.path.abspath(str(path)), str(path.resolve(strict=False))):
        for prefix in FORBIDDEN_SYSTEM_PREFIXES:
            if cand == prefix or cand.startswith(prefix + "/"):
                raise ValueError(f"{label}: refusing system path {_scrub_user_path(path)}")
    cur = pathlib.Path(os.path.abspath(str(path)))
    for anc in cur.parents:
        if anc == pathlib.Path(anc.anchor):
            break
        try:
            ast_st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_path(anc)}") from exc
        if stat.S_ISLNK(ast_st.st_mode):
            raise ValueError(f"{label}: refusing symlinked ancestor {_scrub_user_path(anc)}")
        if not stat.S_ISDIR(ast_st.st_mode):
            raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_path(anc)}")
    try:
        t_st = os.lstat(str(path))
    except FileNotFoundError:
        t_st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: refusing non-directory ancestor in {_scrub_user_path(path)}") from exc
    if t_st is not None:
        if stat.S_ISLNK(t_st.st_mode):
            raise ValueError(f"{label}: refusing symlink {_scrub_user_path(path)}")
        if stat.S_ISFIFO(t_st.st_mode) or stat.S_ISSOCK(t_st.st_mode) or stat.S_ISBLK(t_st.st_mode) or stat.S_ISCHR(t_st.st_mode):
            raise ValueError(f"{label}: refusing special file {_scrub_user_path(path)}")


def _check_safe_regular_file(path: pathlib.Path, label: str) -> None:
    _assert_safe_path_no_symlinks(path, label)
    st = os.lstat(str(path))
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"{label}: refusing symlink {_scrub_user_path(path)}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label}: refusing non-regular file {_scrub_user_path(path)}")
    if (st.st_mode & 0o444) == 0:
        raise ValueError(f"{label}: refusing unreadable file {_scrub_user_path(path)}")


def _sha256_regular_file(path: pathlib.Path) -> str:
    _check_safe_regular_file(path, "file")
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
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
    max_bytes = 4 * 1024 * 1024
    fd = os.open(
        str(cc_path),
        os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0),
    )
    try:
        raw = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(raw) > max_bytes:
        raise ValueError(f"compat_center.json exceeds {max_bytes} byte limit")
    data = json.loads(
        raw.decode("utf-8"),
        parse_constant=_reject_json_constant,
        object_pairs_hook=_strict_json_pairs,
    )
    if not isinstance(data, dict):
        raise ValueError("compat_center.json: root must be a JSON object")
    apps = data.get("apps", [])
    if not isinstance(apps, list) or not all(isinstance(a, dict) for a in apps):
        raise ValueError("compat_center.json: missing or invalid apps list")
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



# Offline category -> verified `Works` corpus app IDs (strictly validated against compat_center.json at runtime).
CATEGORY_ALTERNATIVES: tuple[dict[str, Any], ...] = (
    {
        "category": "SQLite GUI",
        "keywords": ("sqlite", "sqlite gui", "db browser", "db4s", "database"),
        "app_ids": ("sqlite-tools-3.55.0",),
        "note": "DB Browser for SQLite (x86) is currently Unstable; use the verified SQLite CLI tools instead.",
    },
    {
        "category": "PDF reader",
        "keywords": ("pdf", "pdf reader", "acrobat", "foxit", "document viewer"),
        "app_ids": ("sumatrapdf-3.6.1-x64",),
        "note": "SumatraPDF is verified Works for fast offline PDF and e-book viewing.",
    },
    {
        "category": "Archive manager",
        "keywords": ("archive", "archive manager", "zip", "unzip", "rar", "7z", "winrar", "winzip", "tar"),
        "app_ids": ("peazip-portable-11.5.0", "7zip-7zr-26.06", "7zip-7za-x64-26.06"),
        "note": "PeaZip Portable (GUI) and 7-Zip (CLI) are verified Works for archives.",
    },
    {
        "category": "Web browser",
        "keywords": ("browser", "web browser", "chrome", "edge", "firefox", "brave", "web"),
        "app_ids": ("sumatrapdf-3.6.1-x64", "notepadpp-x64-8.9.9.1"),
        "note": "No Windows web browser is verified Works on WCOS yet (browser sandbox/GPU bring-up is out of scope for offline Phase 6). For reading local PDFs or HTML/text files offline, SumatraPDF and Notepad++ are verified Works.",
    },
    {
        "category": "Text & code editor",
        "keywords": ("editor", "text editor", "notepad", "code editor", "vscode", "sublime"),
        "app_ids": ("notepadpp-x64-8.9.9.1", "notepadpp-x86-8.9.9.1"),
        "note": "Notepad++ (x64 and x86) is verified Works for text and code editing.",
    },
    {
        "category": "Password manager",
        "keywords": ("password", "password manager", "vault", "keepass", "1password", "bitwarden"),
        "app_ids": ("keepassxc-portable-2.7.12",),
        "note": "KeePassXC Portable is verified Works for offline password vaults.",
    },
    {
        "category": "SSH & SFTP client",
        "keywords": ("ssh", "sftp", "scp", "ftp", "terminal", "filezilla", "winscp", "putty"),
        "app_ids": ("putty-0.85", "winscp-portable-6.7.2"),
        "note": "PuTTY and WinSCP Portable are verified Works for SSH and file transfers.",
    },
    {
        "category": "Image viewer",
        "keywords": ("image", "image viewer", "photo", "photos", "picture", "irfanview"),
        "app_ids": ("qview-7.1-x64",),
        "note": "qView is verified Works for lightweight offline image viewing.",
    },
    {
        "category": "Disk usage analyzer",
        "keywords": ("disk", "disk usage", "storage", "treesize", "wiztree", "space"),
        "app_ids": ("windirstat-2.9.3-x64",),
        "note": "WinDirStat is verified Works for inspecting folder and disk usage.",
    },
)


def suggest_alternatives(
    query: str,
    *,
    compat_center_path: pathlib.Path = DEFAULT_COMPAT_CENTER,
) -> dict[str, Any]:
    """Return plain-language tested `Works` alternatives for an unstable app or unsupported category."""
    q = query.strip().lower()
    apps = _load_compat_center(compat_center_path)
    by_id = {str(a.get("id", "")): a for a in apps if isinstance(a, dict)}

    matched_unstable: list[dict[str, Any]] = []
    suggestions_by_id: dict[str, dict[str, Any]] = {}
    notes: list[str] = []
    categories: list[str] = []

    def _add_verified(app_id: str, reason: str) -> None:
        entry = by_id.get(app_id)
        if not entry or str(entry.get("status", "")).lower() != "works":
            return
        if app_id not in suggestions_by_id:
            suggestions_by_id[app_id] = {
                "id": entry["id"],
                "name": entry["name"],
                "status": entry["status"],
                "label": entry["label"],
                "reason": reason,
            }

    # 1. Check direct matches against Unstable corpus entries
    for app in apps:
        if str(app.get("status", "")).lower() == "works":
            continue
        haystack = " ".join(
            str(app.get(k, "") or "") for k in ("id", "name", "exe", "summary")
        ).lower()
        if q and q in haystack:
            matched_unstable.append({
                "id": app["id"],
                "name": app["name"],
                "status": app["status"],
                "summary": app.get("summary", ""),
            })
            alt = app.get("alternative")
            if isinstance(alt, dict) and isinstance(alt.get("id"), str):
                _add_verified(alt["id"], str(alt.get("reason") or app.get("summary") or "Verified Works alternative."))

    # 2. Check curated category mappings (strictly verified Works targets only)
    for cat in CATEGORY_ALTERNATIVES:
        if not q:
            continue
        kws = cat["keywords"]
        if any(kw in q or q in kw for kw in kws):
            categories.append(str(cat["category"]))
            notes.append(str(cat["note"]))
            for aid in cat["app_ids"]:
                _add_verified(aid, str(cat["note"]))

    suggestions = list(suggestions_by_id.values())
    if notes:
        summary_note = " ".join(dict.fromkeys(notes))
    elif matched_unstable and suggestions:
        summary_note = f"{matched_unstable[0]['name']} is currently Unstable; try the verified Works alternative listed below."
    elif suggestions:
        summary_note = "Try one of the verified Works alternatives below."
    else:
        summary_note = (
            "No direct tested alternative matched that query yet. "
            "Run 'compat_cli.py search' to browse all verified Works apps in Compatibility Center."
        )

    return {
        "ok": True,
        "query": query.strip(),
        "matched_unstable": matched_unstable,
        "matched_categories": categories,
        "suggestions": suggestions,
        "note": summary_note,
    }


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

    import_preflight: dict[str, Any] = {"ok": True, "parse_status": "skipped", "imports": [], "known_gaps": []}
    if not is_msi and not is_unsupported_non_pe and hasattr(ip, "inspect_pe_known_gaps"):
        import_preflight = ip.inspect_pe_known_gaps(str(file_path))
    prompt = ip.build_graceful_prompt(
        preflight,
        matched_app,
        apps,
        known_gaps=import_preflight.get("known_gaps", []),
    )

    return {
        "ok": True,
        "file": file_path.name,
        "sha256": digest,
        "preflight": preflight,
        "import_preflight": import_preflight,
        "known_gaps": import_preflight.get("known_gaps", []),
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



def triage_bundle(
    compat_report_path: pathlib.Path,
    *,
    hw_report_path: pathlib.Path | None = None,
    compat_center_path: pathlib.Path = DEFAULT_COMPAT_CENTER,
) -> dict[str, Any]:
    """Offline Phase 6 Exit 4 triage-bundle combining wcos-compat-report-v1 + optional wcos-hw-report-v1."""
    tb = _load_module(
        "wcos_triage_bridge",
        _resolve_companion("triage_bridge.py", "compat/apps/triage_bridge.py"),
    )
    summary = tb.merge_intake_reports(
        compat_report_path,
        hw_report_path=hw_report_path,
        compat_center_path=compat_center_path,
    )
    markdown = tb.render_bridge_markdown(summary)
    return {
        "schema": summary["schema"],
        "summary": summary,
        "markdown": markdown,
    }


def _merge_known_gaps(
    pe_gaps: list[dict[str, Any]],
    hint_gaps: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Merge and deduplicate known-gap hits from PE import scan and symptom hints."""
    merged: dict[str, dict[str, Any]] = {}
    for g in pe_gaps:
        gid = str(g.get("gap_id", ""))
        if not gid:
            continue
        dlls = [str(d) for d in g.get("matched_dlls", [])]
        merged[gid] = {
            "gap_id": gid,
            "matched_dlls": sorted(set(dlls)),
            "matched_signals": sorted(f"pe_import:{d.lower()}" for d in dlls),
            "summary": str(g.get("summary", "")),
            "warning": str(g.get("warning", "")),
            "workaround": str(g.get("workaround", "")),
            "doc": str(g.get("doc", "docs/compat/WINE_KNOWN_GAPS.md")),
        }
    for g in hint_gaps:
        gid = str(g.get("gap_id", ""))
        if not gid:
            continue
        if gid not in merged:
            merged[gid] = {
                "gap_id": gid,
                "matched_dlls": sorted(set(str(d) for d in g.get("matched_dlls", []))),
                "matched_signals": sorted(set(str(s) for s in g.get("matched_signals", []))),
                "summary": str(g.get("summary", "")),
                "warning": str(g.get("warning", "")),
                "workaround": str(g.get("workaround", "")),
                "doc": str(g.get("doc", "docs/compat/WINE_KNOWN_GAPS.md")),
            }
        else:
            merged[gid]["matched_dlls"] = sorted(
                set(merged[gid]["matched_dlls"]) | set(str(d) for d in g.get("matched_dlls", []))
            )
            merged[gid]["matched_signals"] = sorted(
                set(merged[gid]["matched_signals"]) | set(str(s) for s in g.get("matched_signals", []))
            )
    return [merged[k] for k in sorted(merged.keys())]


def triage_target(
    *,
    file_path: pathlib.Path | None = None,
    dlls: list[str] | None = None,
    exit_code: int | None = None,
    comment: str = "",
    query: str = "",
    compat_center_path: pathlib.Path = DEFAULT_COMPAT_CENTER,
) -> dict[str, Any]:
    """Pre-report offline triage combining PE known-gap inspection, symptom hints, and verified alternatives."""
    dll_list = [d.strip() for d in (dlls or []) if isinstance(d, str) and d.strip()]
    if file_path is None and not dll_list and exit_code is None and not comment.strip() and not query.strip():
        raise ValueError("triage requires at least one of --file, --exit-code, --dll, --comment, or --query")

    ip = _load_module(
        "installer_preflight",
        _resolve_companion("installer_preflight.py", "compat/launcher/installer_preflight.py"),
    )

    check_res: dict[str, Any] | None = None
    pe_gaps: list[dict[str, Any]] = []
    import_preflight: dict[str, Any] | None = None
    matched_app: dict[str, Any] | None = None
    if file_path is not None:
        check_res = check_file(file_path, compat_center_path=compat_center_path)
        pe_gaps = list(check_res.get("known_gaps", []))
        import_preflight = check_res.get("import_preflight")
        matched_app = check_res.get("matched_app")

    hint_gaps: list[dict[str, Any]] = []
    if hasattr(ip, "match_known_gap_hints"):
        hint_gaps = ip.match_known_gap_hints(dlls=dll_list, exit_code=exit_code, note=comment)

    known_gaps = _merge_known_gaps(pe_gaps, hint_gaps)

    alternatives: list[dict[str, Any]] = []
    seen_alt_ids: set[str] = set()
    if check_res and isinstance(check_res.get("alternative"), dict):
        alt = check_res["alternative"]
        aid = str(alt.get("id", ""))
        if aid:
            seen_alt_ids.add(aid)
            alternatives.append({
                "id": aid,
                "name": str(alt.get("name", aid)),
                "status": "works",
                "reason": str(alt.get("reason", "Verified Works alternative.")),
            })
    if query.strip():
        alt_res = suggest_alternatives(query, compat_center_path=compat_center_path)
        for s in alt_res.get("suggestions", []):
            aid = str(s.get("id", ""))
            if aid and aid not in seen_alt_ids:
                seen_alt_ids.add(aid)
                alternatives.append(s)

    if known_gaps:
        triage_status = "known_gap"
        gap_ids = ", ".join(g["gap_id"] for g in known_gaps)
        before_filing = (
            f"Matches known Wine 10.0 compatibility gap ({gap_ids}). "
            "Try the workaround or verified Works alternative above before filing a new report; "
            "if you still export a report, mention the gap ID in your note."
        )
    elif check_res is not None and (
        (isinstance(import_preflight, dict) and import_preflight.get("ok") is False)
        or (check_res.get("preflight", {}).get("supported") is False)
    ):
        triage_status = "malformed_or_unsupported"
        before_filing = (
            "File failed offline PE/installer preflight (unsupported .msi or malformed/truncated PE header). "
            "Verify the download and prefer a portable or standalone Windows .exe before filing a report."
        )
    elif matched_app and str(matched_app.get("status", "")).lower() != "works":
        triage_status = "known_unstable"
        before_filing = (
            f"{matched_app['name']} is already tracked as Unstable in Compatibility Center. "
            "Try the verified Works alternative above, or export a report with 'compat_cli.py report --opt-in' "
            "if you observe new behaviour."
        )
    else:
        triage_status = "no_known_gap"
        before_filing = (
            "No known Wine 10.0 DLL gap matched. Test the app via wcos-run, then preview and optionally "
            "save a redacted report with 'compat_cli.py report --app <id> --status <status> --opt-in'."
        )

    return {
        "ok": True,
        "triage_status": triage_status,
        "file": file_path.name if file_path is not None else None,
        "matched_app": matched_app,
        "import_preflight": import_preflight,
        "known_gaps": known_gaps,
        "alternatives": alternatives,
        "before_filing_report": before_filing,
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


def _load_recent_crashes(crashes_dir: pathlib.Path | None, *, limit: int = 20) -> list[dict[str, Any]]:
    """Safely load bounded local redacted crash explanations (O_NOFOLLOW, <= 64 KiB each)."""
    if crashes_dir is None:
        return []
    _assert_safe_path_no_symlinks(crashes_dir, "crashes_dir")
    if crashes_dir.is_symlink():
        raise ValueError(f"refusing symlink crashes dir: {_scrub_user_path(crashes_dir)}")
    if not crashes_dir.exists():
        return []
    entries: list[dict[str, Any]] = []
    for fp in sorted(crashes_dir.glob("*.json"), reverse=True):
        if len(entries) >= limit:
            break
        if fp.is_symlink():
            raise ValueError(f"refusing symlink crash report: {_scrub_user_path(fp)}")
        fd = os.open(
            str(fp),
            os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
        )
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > 65536:
                continue
            raw_crash = os.read(fd, 65537)
            if len(raw_crash) > 65536:
                continue
            parsed = json.loads(
                raw_crash.decode("utf-8"),
                parse_constant=_reject_json_constant,
                object_pairs_hook=_strict_json_pairs,
            )
        except (OSError, UnicodeDecodeError, ValueError):
            continue
        finally:
            os.close(fd)
        if isinstance(parsed, dict) and parsed.get("schema") == "wcos-crash-explanation-v1":
            entries.append(parsed)
    return entries


def build_compat_dashboard(
    *,
    state_root: pathlib.Path = pathlib.Path("/var/lib/wcos-app/installed"),
    profiles_dir: pathlib.Path | None = None,
    cache_root: pathlib.Path = pathlib.Path("/var/lib/wcos-app/shader-cache"),
    crashes_dir: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Aggregate Phase 7 compat state into one offline JSON payload (`wcos-compat-dashboard-v1`)."""
    inst_mod = _load_module("app_installer", _resolve_companion("app_installer.py", "compat/apps/app_installer.py"))
    cp_mod = _load_module("compat_profile", _resolve_companion("compat_profile.py", "compat/apps/compat_profile.py"))
    undo_mod = _load_module("prefix_undo", _resolve_companion("prefix_undo.py", "compat/apps/prefix_undo.py"))
    sc_mod = _load_module("shader_cache", _resolve_companion("shader_cache.py", "compat/apps/shader_cache.py"))

    effective_profiles_dir = profiles_dir if profiles_dir is not None else (state_root / "profiles")
    installed = inst_mod.list_apps(state_root=state_root)
    profiles = cp_mod.list_profiles(effective_profiles_dir)
    profile_by_app = {pr["app_id"]: pr for pr in profiles}

    app_ids = sorted({a["app_id"] for a in installed} | set(profile_by_app.keys()))
    undo_summary: dict[str, dict[str, int]] = {}
    total_snapshots = 0
    for aid in app_ids:
        snaps = undo_mod.list_snapshots(aid, state_root=state_root)
        undo_summary[aid] = {
            "snapshot_count": len(snaps),
            "total_bytes": sum(int(s.get("total_bytes", 0)) for s in snaps),
        }
        total_snapshots += len(snaps)

    shader_summary = sc_mod.inspect_all(cache_root=cache_root)
    recent_crashes = _load_recent_crashes(crashes_dir)

    return {
        "schema": "wcos-compat-dashboard-v1",
        "offline_only": True,
        "telemetry_enabled": False,
        "counts": {
            "installed_apps": len(installed),
            "profiles": len(profiles),
            "undo_snapshots": total_snapshots,
            "shader_cache_apps": shader_summary["app_count"],
            "shader_cache_bytes": shader_summary["total_bytes"],
            "recent_crashes": len(recent_crashes),
        },
        "installed_apps": installed,
        "profiles": profiles,
        "undo_snapshots": undo_summary,
        "shader_cache": shader_summary,
        "recent_crashes": recent_crashes,
    }


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Offline WCOS Compatibility CLI (search, check, report).")
    ap.add_argument("--compat-center", type=_raw_cli_path, default=DEFAULT_COMPAT_CENTER)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_search = sub.add_parser("search", help="Search compat_center.json")
    p_search.add_argument("query", nargs="?", default="")
    p_search.add_argument("--json", action="store_true")

    p_check = sub.add_parser("check", help="Safely preflight a .exe or .msi file")
    p_check.add_argument("file", type=_raw_cli_path)
    p_check.add_argument("--json", action="store_true")

    p_alt = sub.add_parser("alternatives", help="Suggest verified Works alternatives for an unstable app or category")
    p_alt.add_argument("query", help="App name or category (e.g. 'SQLite GUI', 'PDF reader', 'web browser')")
    p_alt.add_argument("--json", action="store_true")

    p_tri = sub.add_parser(
        "triage",
        help="Check known Wine gaps (PE imports, exit code, missing DLL) and alternatives before filing a report",
    )
    p_tri.add_argument("--file", type=_raw_cli_path, default=None, help="Optional Windows .exe to inspect offline")
    p_tri.add_argument("--exit-code", type=int, default=None, help="Observed Wine exit code (e.g. 53)")
    p_tri.add_argument("--dll", action="append", default=[], help="Missing DLL name (repeatable, e.g. icuuc.dll)")
    p_tri.add_argument("--comment", default="", help="Short failure note or symptom text")
    p_tri.add_argument("--query", default="", help="Optional app name or category to look up Works alternatives")
    p_tri.add_argument("--json", action="store_true")

    p_rep = sub.add_parser("report", help="Preview (and optionally opt-in save) a redacted feedback JSON")
    p_rep.add_argument("--app", required=True, help="App ID or display name")
    p_rep.add_argument("--status", required=True, choices=("works", "unstable", "broken"))
    p_rep.add_argument("--comment", default="")
    p_rep.add_argument("--save", type=_raw_cli_path, default=None, help="Output JSON path (requires --opt-in)")
    p_rep.add_argument("--opt-in", action="store_true", help="Explicit consent to write the redacted report JSON")

    p_prof = sub.add_parser("profile", help="Manage per-app compatibility, graphics, and Mixed-DPI profiles (P7-21/23/30)")
    p_prof.add_argument("--profiles-dir", type=_raw_cli_path, default=pathlib.Path("/var/lib/wcos-app/profiles"))
    p_prof.add_argument("action", choices=("show", "set", "plan", "reset", "list"))
    p_prof.add_argument("app_id", nargs="?", default=None)
    p_prof.add_argument("--d3d-backend", choices=("auto", "dxvk", "vkd3d", "wined3d"))
    p_prof.add_argument("--gpu-preference", choices=("auto", "integrated", "discrete"))
    p_prof.add_argument("--hud-overlay", choices=("none", "fps", "full"))
    p_prof.add_argument("--dpi-override", type=int)
    p_prof.add_argument("--scale-factor", type=float)
    p_prof.add_argument("--windows-version", choices=("win10", "win11", "win81", "win7"))
    p_prof.add_argument("--gpu-tier", default=None)

    p_sc = sub.add_parser("shader-cache", help="Inspect, prune, clear, or export offline shader caches (P7-35)")
    p_sc.add_argument("--cache-root", type=_raw_cli_path, default=pathlib.Path("/var/lib/wcos-app/shader-cache"))
    p_sc.add_argument("action", choices=("inspect", "list", "env", "prune", "clear", "check-driver"))
    p_sc.add_argument("app_id", nargs="?", default=None)
    p_sc.add_argument("--cap-bytes", type=int, default=512 * 1024 * 1024)
    p_sc.add_argument("--backend", choices=("all", "dxvk", "vkd3d", "mesa"), default="all")
    p_sc.add_argument("--driver-stamp", default=None)

    p_sum = sub.add_parser("summary", help="Emit unified offline Compatibility Center dashboard JSON")
    p_sum.add_argument("--state-root", type=_raw_cli_path, default=pathlib.Path("/var/lib/wcos-app/installed"))
    p_sum.add_argument("--profiles-dir", type=_raw_cli_path, default=None)
    p_sum.add_argument("--cache-root", type=_raw_cli_path, default=pathlib.Path("/var/lib/wcos-app/shader-cache"))
    p_sum.add_argument("--crashes-dir", type=_raw_cli_path, default=None)
    p_sum.add_argument("--json", action="store_true")

    p_man = sub.add_parser("manifest", help="Export, validate, or restore metadata-only Windows app setup manifest (P7-38)")
    p_man.add_argument("--state-root", type=_raw_cli_path, default=pathlib.Path("/var/lib/wcos-app/installed"))
    p_man.add_argument("--profiles-dir", type=_raw_cli_path, default=None)
    p_man.add_argument("action", choices=("export", "validate", "restore"))
    p_man.add_argument("manifest_path", nargs="?", type=_raw_cli_path, default=None)
    p_man.add_argument("--output", type=_raw_cli_path, default=None)
    p_man.add_argument("--overwrite", action="store_true")
    p_man.add_argument("--dry-run", action="store_true")

    p_ctrl = sub.add_parser("controller", help="Manage controller-friendly full-screen game/app launch metadata (P7-36)")
    p_ctrl.add_argument("--state-root", type=_raw_cli_path, default=pathlib.Path("/var/lib/wcos-app/installed"))
    p_ctrl.add_argument("--profiles-dir", type=_raw_cli_path, default=None)
    p_ctrl.add_argument("--controller-dir", type=_raw_cli_path, default=None)
    p_ctrl.add_argument("action", choices=("show", "set", "reset", "catalog"))
    p_ctrl.add_argument("app_id", nargs="?", default=None)
    p_ctrl.add_argument("--fullscreen-mode", choices=("borderless", "exclusive", "windowed"))
    p_ctrl.add_argument("--controller-profile", choices=("auto", "gamepad", "kb-mouse-emulated", "disabled"))
    p_ctrl.add_argument("--hud-preset", choices=("inherit", "none", "fps", "full"))
    p_ctrl.add_argument("--sort-category", choices=("game", "app", "utility"))
    p_ctrl.add_argument("--visible", choices=("true", "false"))
    p_ctrl.add_argument("--launch-arg", action="append", default=None)
    p_ctrl.add_argument("--gpu-tier", default=None)
    p_ctrl.add_argument("--cache-root", type=_raw_cli_path, default=None)
    p_ctrl.add_argument("--input-dir", type=_raw_cli_path, default=pathlib.Path("/dev/input/by-id"))
    p_ctrl.add_argument("--only-visible", action="store_true")

    p_tb = sub.add_parser(
        "triage-bundle",
        help="Merge a wcos-compat-report-v1 with an optional wcos-hw-report-v1 bundle offline (Phase 6 Exit 4)",
    )
    p_tb.add_argument("--compat-report", type=_raw_cli_path, required=True, help="Path to wcos-compat-report-v1 JSON")
    p_tb.add_argument("--hw-report", type=_raw_cli_path, default=None, help="Optional path to wcos-hw-report-v1 JSON")
    p_tb.add_argument("--format", choices=("json", "markdown", "both"), default="both")
    p_tb.add_argument("--json", action="store_true", help="Shorthand for --format json")
    p_tb.add_argument("--out-json", type=_raw_cli_path, default=None, help="Optional atomic 0600 JSON output path")
    p_tb.add_argument("--out-md", type=_raw_cli_path, default=None, help="Optional atomic 0600 Markdown output path")

    args = ap.parse_args(argv)
    try:
        if args.compat_center is not None:
            _assert_safe_path_no_symlinks(args.compat_center, "compat_center")
        if args.cmd == "search":
            hits = search_apps(args.query, compat_center_path=args.compat_center)
            if args.json:
                print(_strict_json_dumps(hits, indent=2))
            else:
                if not hits:
                    print(f"No Compatibility Center entries matched {args.query!r}.")
                    alt_res = suggest_alternatives(args.query, compat_center_path=args.compat_center)
                    if alt_res["suggestions"] or alt_res["matched_categories"]:
                        print(f"Suggested alternatives: {alt_res['note']}")
                        for s in alt_res["suggestions"]:
                            print(f"  - {s['name']} ({s['id']}): {s['label']} -- {s['reason']}")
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

        if args.cmd == "alternatives":
            alt_res = suggest_alternatives(args.query, compat_center_path=args.compat_center)
            if args.json:
                print(_strict_json_dumps(alt_res, indent=2))
            else:
                print(f"Alternatives for {alt_res['query']!r}: {alt_res['note']}")
                for s in alt_res["suggestions"]:
                    print(f"- {s['name']} ({s['id']}): {s['label']} -- {s['reason']}")
            return 0

        if args.cmd == "check":
            res = check_file(args.file, compat_center_path=args.compat_center)
            if args.json:
                print(_strict_json_dumps(res, indent=2))
            else:
                pf = res["preflight"]
                kind = pf.get("installer_kind") or pf.get("kind") or "unknown"
                print(f"File: {res['file']} (arch={pf.get('arch', 'unknown')}, kind={kind})")
                print(f"Verdict: {res['verdict']}")
                if res["alternative"]:
                    alt = res["alternative"]
                    print(f"Tested alternative: {alt['name']} ({alt['id']}) -- {alt.get('reason', '')}")
                for gap in res.get("known_gaps", []):
                    dlls = ", ".join(gap.get("matched_dlls", []))
                    print(f"Known Wine gap [{gap['gap_id']}] ({dlls}): {gap['warning']}")
                    print(f"Workaround: {gap['workaround']}")
                if res.get("known_gaps"):
                    print(
                        "Before filing a report: this matches a tracked Wine 10.0 gap in "
                        "docs/compat/WINE_KNOWN_GAPS.md; try the workaround above first."
                    )
                elif isinstance(res.get("import_preflight"), dict) and res["import_preflight"].get("ok") is False:
                    print(f"Import preflight (fail-closed): {res['import_preflight'].get('error', 'unreadable PE imports')}")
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

        if args.cmd == "triage":
            res = triage_target(
                file_path=args.file,
                dlls=args.dll,
                exit_code=args.exit_code,
                comment=args.comment,
                query=args.query,
                compat_center_path=args.compat_center,
            )
            if args.json:
                print(_strict_json_dumps(res, indent=2))
            else:
                print(f"Triage status: {res['triage_status']}")
                if res["file"]:
                    print(f"File: {res['file']}")
                if res["matched_app"]:
                    ma = res["matched_app"]
                    print(f"Matched corpus app: {ma['name']} ({ma['id']}) [{ma['status']}]")
                for gap in res.get("known_gaps", []):
                    dlls = ", ".join(gap.get("matched_dlls", [])) or "exit-code/symptom hint"
                    print(f"Known Wine gap [{gap['gap_id']}] ({dlls}): {gap['warning']}")
                    print(f"Workaround: {gap['workaround']}")
                    print(f"Reference: {gap['doc']}")
                if isinstance(res.get("import_preflight"), dict) and res["import_preflight"].get("ok") is False:
                    print(f"Import preflight (fail-closed): {res['import_preflight'].get('error', 'unreadable PE imports')}")
                for alt in res.get("alternatives", []):
                    print(f"Tested alternative: {alt['name']} ({alt['id']}) -- {alt.get('reason', '')}")
                print(f"Before filing a report: {res['before_filing_report']}")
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
                print(f"Saved redacted report (0600) to {_scrub_user_path(args.save)}", file=sys.stderr)
            return 0

        if args.cmd == "profile":
            cp_mod = _load_module("compat_profile", _resolve_companion("compat_profile.py", "compat/apps/compat_profile.py"))
            pb_mod = _load_module("profile_bridge", _resolve_companion("profile_bridge.py", "compat/launcher/profile_bridge.py"))
            if args.action == "list":
                print(_strict_json_dumps(cp_mod.list_profiles(args.profiles_dir), indent=2, sort_keys=True))
                return 0
            if not args.app_id:
                raise ValueError("app_id is required for this profile action")
            if args.action == "show":
                print(_strict_json_dumps(cp_mod.load_profile(args.profiles_dir, args.app_id), indent=2, sort_keys=True))
                return 0
            if args.action == "set":
                prof = cp_mod.load_profile(args.profiles_dir, args.app_id)
                if args.d3d_backend is not None:
                    prof["d3d_backend"] = args.d3d_backend
                if args.gpu_preference is not None:
                    prof["gpu_preference"] = args.gpu_preference
                if args.hud_overlay is not None:
                    prof["hud_overlay"] = args.hud_overlay
                if args.dpi_override is not None:
                    prof["dpi_override"] = args.dpi_override
                if args.windows_version is not None:
                    prof["windows_version"] = args.windows_version
                cp_mod.save_profile(args.profiles_dir, prof)
                print(_strict_json_dumps(prof, indent=2, sort_keys=True))
                return 0
            if args.action == "reset":
                removed = cp_mod.delete_profile(args.profiles_dir, args.app_id)
                print(_strict_json_dumps({"app_id": args.app_id, "removed": removed}))
                return 0
            if args.action == "plan":
                plan = pb_mod.build_launch_plan(
                    args.app_id,
                    profiles_dir=args.profiles_dir,
                    gpu_tier=args.gpu_tier,
                    scale_factor=args.scale_factor,
                )
                print(_strict_json_dumps(plan, indent=2, sort_keys=True))
                return 0

        if args.cmd == "shader-cache":
            sc_mod = _load_module("shader_cache", _resolve_companion("shader_cache.py", "compat/apps/shader_cache.py"))
            if args.action == "list":
                print(_strict_json_dumps(sc_mod.inspect_all(cache_root=args.cache_root), indent=2, sort_keys=True))
                return 0
            if not args.app_id:
                raise ValueError("app_id is required for this shader-cache action")
            if args.action == "inspect":
                print(
                    _strict_json_dumps(
                        sc_mod.inspect_app_cache(args.app_id, cache_root=args.cache_root, cap_bytes=args.cap_bytes),
                        indent=2,
                        sort_keys=True,
                    )
                )
                return 0
            if args.action == "env":
                print(
                    _strict_json_dumps(
                        sc_mod.export_cache_env(args.app_id, cache_root=args.cache_root, cap_bytes=args.cap_bytes),
                        indent=2,
                        sort_keys=True,
                    )
                )
                return 0
            if args.action == "prune":
                print(
                    _strict_json_dumps(
                        sc_mod.enforce_budget(args.app_id, cache_root=args.cache_root, cap_bytes=args.cap_bytes),
                        indent=2,
                        sort_keys=True,
                    )
                )
                return 0
            if args.action == "clear":
                print(
                    _strict_json_dumps(
                        sc_mod.clear_app_cache(args.app_id, cache_root=args.cache_root, backend=args.backend),
                        indent=2,
                        sort_keys=True,
                    )
                )
                return 0
            if args.action == "check-driver":
                if not args.driver_stamp:
                    raise ValueError("--driver-stamp is required for check-driver")
                print(
                    _strict_json_dumps(
                        sc_mod.check_driver_invalidation(
                            args.app_id, args.driver_stamp, cache_root=args.cache_root
                        ),
                        indent=2,
                        sort_keys=True,
                    )
                )
                return 0

        if args.cmd == "summary":
            dash = build_compat_dashboard(
                state_root=args.state_root,
                profiles_dir=args.profiles_dir,
                cache_root=args.cache_root,
                crashes_dir=args.crashes_dir,
            )
            if args.json:
                print(_strict_json_dumps(dash, indent=2, sort_keys=True))
            else:
                c = dash["counts"]
                print(
                    f"WCOS Compatibility Summary: installed={c['installed_apps']}, "
                    f"profiles={c['profiles']}, undo_snapshots={c['undo_snapshots']}, "
                    f"shader_cache_bytes={c['shader_cache_bytes']}, recent_crashes={c['recent_crashes']}"
                )
            return 0

        if args.cmd == "manifest":
            sm_mod = _load_module(
                "wcos_setup_manifest",
                _resolve_companion("setup_manifest.py", "compat/apps/setup_manifest.py"),
            )
            if args.action == "export":
                manifest = sm_mod.export_manifest(
                    state_root=args.state_root,
                    profiles_dir=args.profiles_dir,
                )
                if args.output is not None:
                    sm_mod.write_manifest(manifest, args.output)
                print(_strict_json_dumps(manifest, indent=2, sort_keys=True))
                return 0
            if args.manifest_path is None:
                raise ValueError("manifest_path is required for validate/restore")
            if args.action == "validate":
                manifest = sm_mod.load_manifest(args.manifest_path)
                print(_strict_json_dumps({"ok": True, "schema": manifest["schema"], "counts": manifest["counts"]}, indent=2))
                return 0
            if args.action == "restore":
                res = sm_mod.restore_manifest(
                    args.manifest_path,
                    state_root=args.state_root,
                    profiles_dir=args.profiles_dir,
                    overwrite=args.overwrite,
                    dry_run=args.dry_run,
                )
                print(_strict_json_dumps(res, indent=2, sort_keys=True))
                return 0

        if args.cmd == "controller":
            cl_mod = _load_module(
                "wcos_controller_launch",
                _resolve_companion("controller_launch.py", "compat/apps/controller_launch.py"),
            )
            cdir = args.controller_dir if args.controller_dir is not None else (args.state_root / "controller")
            if args.action == "catalog":
                cat = cl_mod.build_controller_catalog(
                    state_root=args.state_root,
                    profiles_dir=args.profiles_dir,
                    controller_dir=cdir,
                    cache_root=args.cache_root,
                    gpu_tier=args.gpu_tier,
                    input_dir=args.input_dir,
                    only_visible=args.only_visible,
                )
                print(_strict_json_dumps(cat, indent=2, sort_keys=True))
                return 0
            if not args.app_id:
                raise ValueError("app_id is required for controller show/set/reset")
            if args.action == "show":
                print(_strict_json_dumps(cl_mod.load_controller_config(cdir, args.app_id), indent=2, sort_keys=True))
                return 0
            if args.action == "set":
                cfg = cl_mod.load_controller_config(cdir, args.app_id)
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
                cl_mod.save_controller_config(cdir, cfg)
                print(_strict_json_dumps(cfg, indent=2, sort_keys=True))
                return 0
            if args.action == "reset":
                removed = cl_mod.delete_controller_config(cdir, args.app_id)
                print(_strict_json_dumps({"app_id": args.app_id, "reset": True, "removed_file": removed}, indent=2))
                return 0
        if args.cmd == "triage-bundle":
            tb_mod = _load_module(
                "wcos_triage_bridge",
                _resolve_companion("triage_bridge.py", "compat/apps/triage_bridge.py"),
            )
            res = triage_bundle(
                args.compat_report,
                hw_report_path=args.hw_report,
                compat_center_path=args.compat_center,
            )
            summary_json = _strict_json_dumps(res["summary"], indent=2, sort_keys=True) + "\n"
            markdown_text = res["markdown"]
            if args.out_json is not None:
                tb_mod._write_atomic_0600(args.out_json, summary_json)
            if args.out_md is not None:
                tb_mod._write_atomic_0600(args.out_md, markdown_text)
            fmt = "json" if args.json else args.format
            if fmt == "json":
                sys.stdout.write(summary_json)
            elif fmt == "markdown":
                sys.stdout.write(markdown_text)
            else:
                sys.stdout.write(_strict_json_dumps(res, indent=2, sort_keys=True) + "\n")
            return 0
    except (OSError, ValueError) as exc:
        msg = _scrub_user_path(format_plain_error(exc))
        print(f"compat-cli: {msg}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
