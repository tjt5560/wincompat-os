#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline 10-minute Live-ISO USB Tester Quickstart & verified graceful-alternative catalog.

Zero network imports. Derives every app recommendation live from compat_center.json so
only tested, verified `Works` corpus entries are ever suggested as graceful alternatives.
Emits deterministic clean-room JSON (schema: wcos-demo-smoke-plan-v1) and Markdown
(zero PII, zero hostnames, zero bot names, zero local paths).
"""

from __future__ import annotations

import argparse
import json
import errno
import os
import re
import pathlib
import secrets
import stat
import sys
from typing import Any

SCHEMA_VERSION = "wcos-demo-smoke-plan-v1"
REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_COMPAT_CENTER = REPO_ROOT / "compat" / "apps" / "compat_center.json"
FORBIDDEN_SYSTEM_PREFIXES = ("/dev", "/proc", "/sys")

# Curated Windows app category -> verified Works corpus IDs (validated live against compat_center.json).
GRACEFUL_ALTERNATIVE_MAPPINGS: tuple[dict[str, Any], ...] = (
    {
        "category": "Archive manager",
        "common_windows_apps": ("WinRAR", "WinZip", "Bandizip"),
        "alternative_ids": ("peazip-portable-11.5.0", "7zip-7za-x64-26.06"),
        "note": "Graphical archive manager (PeaZip) and fast command-line archiver (7-Zip).",
    },
    {
        "category": "PDF & eBook reader",
        "common_windows_apps": ("Adobe Acrobat Reader", "Foxit PDF Reader"),
        "alternative_ids": ("sumatrapdf-3.6.1-x64",),
        "note": "Lightweight offline PDF, EPUB, and document viewer.",
    },
    {
        "category": "Text & code editor",
        "common_windows_apps": ("Windows Notepad", "Sublime Text", "UltraEdit"),
        "alternative_ids": ("notepadpp-x64-8.9.9.1",),
        "note": "Fast tabbed text and code editor verified on WCOS.",
    },
    {
        "category": "SSH & serial terminal",
        "common_windows_apps": ("Tera Term", "KiTTY", "MobaXterm"),
        "alternative_ids": ("putty-0.85", "plink-0.85"),
        "note": "Graphical SSH/serial client (PuTTY) and CLI companion (Plink).",
    },
    {
        "category": "SFTP & file transfer",
        "common_windows_apps": ("FileZilla", "Cyberduck", "CoreFTP"),
        "alternative_ids": ("winscp-portable-6.7.2", "psftp-0.85"),
        "note": "Graphical SFTP/SCP browser (WinSCP) and CLI client (PSFTP).",
    },
    {
        "category": "Password manager",
        "common_windows_apps": ("KeePass", "1Password", "Bitwarden"),
        "alternative_ids": ("keepassxc-portable-2.7.12",),
        "note": "Offline KeePass-compatible password vault.",
    },
    {
        "category": "Image viewer",
        "common_windows_apps": ("IrfanView", "FastStone Image Viewer", "XnView"),
        "alternative_ids": ("qview-7.1-x64",),
        "note": "Minimal, fast offline image viewer.",
    },
    {
        "category": "Disk usage analyzer",
        "common_windows_apps": ("TreeSize", "WizTree", "SpaceSniffer"),
        "alternative_ids": ("windirstat-2.9.3-x64",),
        "note": "Visual folder-size treemap analyzer.",
    },
    {
        "category": "SQLite database tool",
        "common_windows_apps": ("DB Browser for SQLite", "HeidiSQL", "Navicat"),
        "alternative_ids": ("sqlite-tools-3.55.0",),
        "note": "Works with the same SQLite database files via command line while DB Browser stays Unstable.",
    },
    {
        "category": "Folder sync",
        "common_windows_apps": ("OneDrive", "Dropbox", "Resilio Sync"),
        "alternative_ids": ("syncthing-2.2.0-x64",),
        "note": "Peer-to-peer local-network folder sync with no cloud account required.",
    },
    {
        "category": "File encryption",
        "common_windows_apps": ("Gpg4win", "AxCrypt", "VeraCrypt CLI"),
        "alternative_ids": ("age-1.4.0-x64",),
        "note": "Simple, audited offline file encryption tool.",
    },
    {
        "category": "Fast text search",
        "common_windows_apps": ("Agent Ransack", "AstroGrep", "findstr"),
        "alternative_ids": ("ripgrep-16.0.0",),
        "note": "High-speed recursive file and regex search tool.",
    },
    {
        "category": "JSON command-line tool",
        "common_windows_apps": ("JSONBuddy CLI", "PowerShell ConvertFrom-Json"),
        "alternative_ids": ("jq-1.8.2",),
        "note": "Portable offline JSON filter and formatter.",
    },
    {
        "category": "Lossless audio encoder",
        "common_windows_apps": ("Exact Audio Copy CLI", "dBpoweramp CLI"),
        "alternative_ids": ("flac-1.5.0-x64",),
        "note": "Reference offline FLAC lossless audio encoder and decoder.",
    },
    {
        "category": "HTTP transfer CLI",
        "common_windows_apps": ("wget", "HTTPie CLI", "Invoke-WebRequest"),
        "alternative_ids": ("curl-8.24.0_1",),
        "note": "Standard curl CLI verified on WCOS (offline/loopback tested).",
    },
    {
        "category": "Python runtime",
        "common_windows_apps": ("ActivePython", "Anaconda", "WinPython"),
        "alternative_ids": ("cpython-3.13.17-x64",),
        "note": "Official embeddable CPython 3.13 x64 runtime verified on WCOS.",
    },
    {
        "category": "x86/x64 assembler",
        "common_windows_apps": ("MASM", "FASM", "TASM"),
        "alternative_ids": ("nasm-3.02",),
        "note": "Portable Netwide Assembler (NASM) verified on WCOS.",
    },
)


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
    return _USER_PATH_RE.sub("/<user-dir><user-path>", str(text))


def _scrub_user_path(text: object) -> str:
    return _scrub_user_path_raw(_scrub_pct_tokens(str(text), _scrub_user_path_raw))

def _check_not_system_path(path: pathlib.Path | str, label: str) -> pathlib.Path:
    raw = str(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"{label}: refusing empty, whitespace-only, or control-character path")
    p_obj = pathlib.Path(raw)
    if ".." in p_obj.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: refusing parent traversal {_scrub_user_path(raw)}")
    for cand in (raw, re.sub(r"/+", "/", raw), os.path.abspath(raw), str(p_obj.resolve(strict=False))):
        for prefix in FORBIDDEN_SYSTEM_PREFIXES:
            if cand == prefix or cand.startswith(prefix + "/"):
                raise ValueError(f"{label}: refusing system path {_scrub_user_path(raw)}")
    cur = pathlib.Path(os.path.abspath(raw))
    for anc in cur.parents:
        if anc == pathlib.Path(anc.anchor):
            break
        try:
            ast_st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: refusing non-directory ancestor {anc}") from exc
        if stat.S_ISLNK(ast_st.st_mode):
            raise ValueError(f"{label}: refusing symlinked ancestor {anc}")
        if not stat.S_ISDIR(ast_st.st_mode):
            raise ValueError(f"{label}: refusing non-directory ancestor {anc}")
    try:
        st = os.lstat(raw)
    except FileNotFoundError:
        return p_obj
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: refusing non-directory ancestor in {_scrub_user_path(raw)}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"{label}: refusing symlink {_scrub_user_path(raw)}")
    if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode) or not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        raise ValueError(f"{label}: refusing special file {_scrub_user_path(raw)}")
    return p_obj


def _read_regular_text_bounded(path: pathlib.Path, label: str, max_bytes: int = 4 * 1024 * 1024) -> str:
    _check_not_system_path(path, label)
    st = os.lstat(str(path))
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label}: refusing unsafe path {_scrub_user_path(path)}")
    if (st.st_mode & 0o444) == 0:
        raise PermissionError(errno.EACCES, f"{label}: file is unreadable", _scrub_user_path(path))
    if st.st_size > max_bytes:
        raise ValueError(f"{label}: exceeds {max_bytes} byte limit")
    fd = os.open(
        str(path),
        os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0),
    )
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or (fst.st_mode & 0o444) == 0:
            raise PermissionError(errno.EACCES, f"{label}: file is unreadable", _scrub_user_path(path))
        raw = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(raw) > max_bytes:
        raise ValueError(f"{label}: exceeds {max_bytes} byte limit")
    return raw.decode("utf-8")


def _load_compat_center(cc_path: pathlib.Path = DEFAULT_COMPAT_CENTER) -> dict[str, dict[str, Any]]:
    raw_text = _read_regular_text_bounded(cc_path, "compat_center")
    data = json.loads(
        raw_text,
        parse_constant=_reject_json_constant,
        object_pairs_hook=_strict_json_pairs,
    )
    apps = data.get("apps", [])
    if not isinstance(apps, list):
        raise ValueError("compat_center.json missing apps list")
    return {a["id"]: a for a in apps if isinstance(a, dict) and isinstance(a.get("id"), str)}


def resolve_verified_alternatives(cc_index: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Validate and materialize graceful alternatives; fail closed if any target is not `works`."""
    resolved: list[dict[str, Any]] = []
    for mapping in GRACEFUL_ALTERNATIVE_MAPPINGS:
        alts: list[dict[str, str]] = []
        for aid in mapping["alternative_ids"]:
            entry = cc_index.get(aid)
            if entry is None:
                raise ValueError(f"graceful alternative {aid!r} not found in compat_center.json")
            if entry.get("status") != "works":
                raise ValueError(f"graceful alternative {aid!r} is not verified Works (status={entry.get('status')!r})")
            alts.append({
                "id": entry["id"],
                "name": entry["name"],
                "version": entry["version"],
                "arch": entry["arch"],
                "kind": entry["kind"],
            })
        resolved.append({
            "category": mapping["category"],
            "common_windows_apps": list(mapping["common_windows_apps"]),
            "verified_alternatives": alts,
            "note": mapping["note"],
        })
    return resolved


def lookup_graceful_alternatives(
    query: str,
    *,
    compat_center_path: pathlib.Path = DEFAULT_COMPAT_CENTER,
) -> list[dict[str, Any]]:
    """Return verified Works alternatives matching a Windows app name or category."""
    q = query.strip().lower()
    if not q:
        return []
    cc_index = _load_compat_center(compat_center_path)
    all_alts = resolve_verified_alternatives(cc_index)
    hits: list[dict[str, Any]] = []
    for item in all_alts:
        hay = " ".join([item["category"], *item["common_windows_apps"]]).lower()
        if q in hay:
            hits.append(item)
    return hits


def build_demo_smoke_plan(*, compat_center_path: pathlib.Path = DEFAULT_COMPAT_CENTER) -> dict[str, Any]:
    """Build the deterministic 10-minute Live-ISO USB Tester Quickstart plan."""
    cc_index = _load_compat_center(compat_center_path)
    works = sorted((a for a in cc_index.values() if a.get("status") == "works"), key=lambda a: a["id"])
    unstable = sorted((a for a in cc_index.values() if a.get("status") == "unstable"), key=lambda a: a["id"])
    alternatives = resolve_verified_alternatives(cc_index)

    featured_ids = ("putty-0.85", "notepadpp-x64-8.9.9.1", "7zip-7zr-26.06", "sumatrapdf-3.6.1-x64")
    featured = [
        {"id": cc_index[i]["id"], "name": cc_index[i]["name"], "version": cc_index[i]["version"], "arch": cc_index[i]["arch"]}
        for i in featured_ids
        if i in cc_index and cc_index[i].get("status") == "works"
    ]
    unstable_demo = unstable[0] if unstable else None

    steps = [
        {
            "step": 1,
            "minutes": 2,
            "title": "Boot the Live ISO offline",
            "goal": "Select 'Try WCOS without installing' from the UEFI menu and reach the desktop with no network or account prompt.",
            "commands": [],
            "expected": "Desktop loads offline; Settings > About shows 'Live session' and all telemetry toggles are OFF by default.",
        },
        {
            "step": 2,
            "minutes": 2,
            "title": "Search and inspect apps with compat_cli.py",
            "goal": "Check offline compatibility metadata directly from the Live-ISO tester bundle.",
            "commands": [
                "python3 compat_cli.py search sqlite",
                "python3 compat_cli.py search putty",
            ],
            "expected": "Lists verified Works apps and flags sqlitebrowser-3.13.1-x86 as Unstable with tested alternative sqlite-tools-3.55.0.",
        },
        {
            "step": 3,
            "minutes": 2,
            "title": "Run a verified Windows .exe and confirm .msi fails closed",
            "goal": "Launch a verified Works app through wcos-open/wcos-run (local security scan runs automatically) and inspect a .msi file.",
            "commands": [
                "python3 compat_cli.py check /path/to/app.exe",
                "wcos-open start /path/to/app.exe",
            ],
            "expected": "Verified .exe starts in an offline Wine prefix (no Gecko/Mono downloads); .msi files are refused fail-closed (msi-unsupported).",
        },
        {
            "step": 4,
            "minutes": 2,
            "title": "Inspect graceful Unstable guidance and tested alternatives",
            "goal": "Verify that Unstable or unfamiliar Windows apps offer tested Works alternatives and route 'Try anyway' through wcos-run.",
            "commands": [
                "python3 compat_cli.py search winrar",
            ],
            "expected": "Unstable prompt clearly warns before launch and lists only tested Works alternatives from the local Compatibility Center.",
        },
        {
            "step": 5,
            "minutes": 2,
            "title": "Preview and optionally save a redacted feedback JSON",
            "goal": "Generate a privacy-checked wcos-compat-report-v1 file (strictly opt-in; nothing is sent automatically).",
            "commands": [
                'python3 compat_cli.py report --app putty-0.85 --status works --comment "Clean launch on Live USB"',
                'python3 compat_cli.py report --app putty-0.85 --status works --comment "Clean launch on Live USB" --save /tmp/wcos-feedback.json --opt-in',
            ],
            "expected": "Exact JSON is shown first; personal paths, emails, IPs, and tokens are redacted; file is written mode 0600 only with --opt-in.",
        },
    ]

    return {
        "schema": SCHEMA_VERSION,
        "ok": True,
        "duration_minutes": sum(s["minutes"] for s in steps),
        "offline_only": True,
        "corpus_summary": {
            "total": len(cc_index),
            "works": len(works),
            "unstable": len(unstable),
        },
        "featured_works_apps": featured,
        "unstable_example": {
            "id": unstable_demo["id"],
            "name": unstable_demo["name"],
            "alternative_id": (unstable_demo.get("alternative") or {}).get("id"),
        }
        if unstable_demo
        else None,
        "steps": steps,
        "graceful_alternatives": alternatives,
    }


def render_quickstart_markdown(plan: dict[str, Any]) -> str:
    """Render deterministic, clean-room 10-minute USB Tester Quickstart Markdown."""
    cs = plan["corpus_summary"]
    lines: list[str] = [
        f"# WCOS Live-USB Tester Quickstart ({plan['duration_minutes']} Minutes, Offline)",
        "",
        "Welcome! This short guide walks you through testing Windows apps on the WCOS Live USB",
        f"with zero internet connection and zero accounts. Local Compatibility Center snapshot: "
        f"**{cs['works']} verified Works**, **{cs['unstable']} known Unstable** ({cs['total']} total).",
        "",
    ]

    for s in plan["steps"]:
        lines.append(f"## Step {s['step']} ({s['minutes']} min) — {s['title']}")
        lines.append("")
        lines.append(s["goal"])
        lines.append("")
        if s["commands"]:
            lines.append("```bash")
            lines.extend(s["commands"])
            lines.append("```")
            lines.append("")
        lines.append(f"**What to expect:** {s['expected']}")
        lines.append("")

    lines.extend([
        "## Verified Graceful Alternatives (Tested on WCOS)",
        "",
        "If a familiar Windows app is unavailable or unstable, every alternative below is",
        "verified **Works** in our local Compatibility Center:",
        "",
        "| Category | Common Windows Apps | Verified WCOS Alternative(s) | Note |",
        "|---|---|---|---|",
    ])
    for alt in plan["graceful_alternatives"]:
        common = ", ".join(alt["common_windows_apps"])
        recs = ", ".join(f"{a['name']} (`{a['id']}`)" for a in alt["verified_alternatives"])
        lines.append(f"| {alt['category']} | {common} | {recs} | {alt['note']} |")
    lines.append("")
    return "\n".join(lines)


def _atomic_write_text(dest: pathlib.Path, content: str, mode: int = 0o600) -> None:
    _check_not_system_path(dest, "output")
    if dest.is_symlink():
        raise ValueError(f"output: refusing symlink {_scrub_user_path(dest)}")
    if dest.exists() and dest.is_dir():
        raise ValueError(f"output: path is a directory {_scrub_user_path(dest)}")
    probe = dest.parent
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    if probe.exists():
        st_par = os.lstat(str(probe))
        if stat.S_ISLNK(st_par.st_mode):
            raise ValueError(f"output: refusing symlinked parent {_scrub_user_path(probe)}")
        fl = None
        try:
            fl = os.statvfs(str(probe)).f_flag
        except OSError:
            fl = None
        if isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1)):
            raise PermissionError(errno.EROFS, "output directory is read-only", _scrub_user_path(probe))
        if (st_par.st_mode & 0o222) == 0 or not os.access(str(probe), os.W_OK | os.X_OK):
            raise PermissionError(errno.EACCES, "output directory is not writable", _scrub_user_path(probe))
    if not dest.parent.exists():
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = dest.parent / f".{dest.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    fd = os.open(
        str(tmp),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0),
        mode,
    )
    try:
        try:
            os.fchmod(fd, mode)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, errno.ENOSYS):
                raise
        view = memoryview(content.encode("utf-8"))
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(str(tmp), str(dest))
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise



DEMO_EVIDENCE_SCHEMA = "wcos-phase6-demo-evidence-v1"
ALLOWED_DEMO_ACCELS = frozenset({"kvm", "bare-metal"})
DEFAULT_COMPAT_LIST_DOC = REPO_ROOT / "docs" / "compat" / "COMPATIBILITY_LIST.md"


def build_demo_evidence(
    *,
    boot_passed: bool,
    qemu_accel: str,
    demo_apps_passed: int,
    demo_apps_failed: int,
    recorded_artifact: str,
    demo_apps: list[str] | None = None,
    iso_sha256: str = "",
) -> dict[str, Any]:
    """Build and validate a wcos-phase6-demo-evidence-v1 payload matching check_phase6_exits.py."""
    ev: dict[str, Any] = {
        "schema": DEMO_EVIDENCE_SCHEMA,
        "boot_passed": bool(boot_passed),
        "qemu_accel": str(qemu_accel).strip().lower(),
        "demo_apps_passed": int(demo_apps_passed),
        "demo_apps_failed": int(demo_apps_failed),
        "recorded_artifact": str(recorded_artifact).strip(),
        "demo_apps": list(demo_apps or []),
    }
    if iso_sha256:
        ev["iso_sha256"] = str(iso_sha256).strip().lower()
    errors = validate_demo_evidence(ev)
    if errors:
        raise ValueError("; ".join(errors))
    return ev


def validate_demo_evidence(ev: dict[str, Any]) -> list[str]:
    """Validate a wcos-phase6-demo-evidence-v1 dict against check_phase6_exits.py Exit 2 rules."""
    errors: list[str] = []
    if ev.get("schema") != DEMO_EVIDENCE_SCHEMA:
        errors.append(f"unexpected schema: {ev.get('schema')!r}")
    if ev.get("boot_passed") is not True:
        errors.append("boot_passed must be true")
    accel = str(ev.get("qemu_accel", "")).lower()
    if accel not in ALLOWED_DEMO_ACCELS:
        errors.append(f"qemu_accel must be one of {sorted(ALLOWED_DEMO_ACCELS)}, got {accel!r}")
    if not isinstance(ev.get("demo_apps_passed"), int) or ev["demo_apps_passed"] < 1:
        errors.append("demo_apps_passed must be >= 1")
    if not isinstance(ev.get("demo_apps_failed"), int) or ev["demo_apps_failed"] != 0:
        errors.append("demo_apps_failed must be 0")
    if not isinstance(ev.get("recorded_artifact"), str) or not ev["recorded_artifact"].strip():
        errors.append("recorded_artifact must be a non-empty string")
    return errors


def render_compatibility_list_markdown(
    *,
    compat_center_path: pathlib.Path = DEFAULT_COMPAT_CENTER,
) -> str:
    """Render deterministic public docs/compat/COMPATIBILITY_LIST.md directly from compat_center.json."""
    cc_index = _load_compat_center(compat_center_path)
    works = sorted((a for a in cc_index.values() if a.get("status") == "works"), key=lambda a: a["id"])
    unstable = sorted((a for a in cc_index.values() if a.get("status") == "unstable"), key=lambda a: a["id"])
    alternatives = resolve_verified_alternatives(cc_index)

    lines: list[str] = [
        "# WCOS Windows App Compatibility List",
        "<!-- SPDX-License-Identifier: MPL-2.0 -->",
        "",
        "<!-- Generated directly from compat/apps/compat_center.json via compat/apps/demo_smoke_plan.py --write-compat-list -->",
        "",
        "This public compatibility list is derived directly from the pinned local Compatibility Center",
        f"(`compat/apps/compat_center.json`). Current verified corpus: **{len(works)} Works**,",
        f"**{len(unstable)} Unstable** ({len(cc_index)} total pinned entries, all tested offline).",
        "",
        "## Verified Works Apps",
        "",
        "| App ID | Name | Version | Arch | Kind |",
        "|---|---|---|---|---|",
    ]
    for a in works:
        lines.append(f"| `{a['id']}` | {a['name']} | {a['version']} | {a['arch']} | {a['kind']} |")

    lines.extend([
        "",
        "## Known Unstable Apps",
        "",
        "| App ID | Name | Version | Arch | Tested Alternative | Notes |",
        "|---|---|---|---|---|---|",
    ])
    for a in unstable:
        alt = a.get("alternative") or {}
        alt_txt = f"{alt['name']} (`{alt['id']}`)" if alt.get("id") else "None"
        if alt.get("reason"):
            alt_txt += f" — {alt['reason']}"
        summary = str(a.get("summary") or a.get("note", "")).replace("|", "/")
        lines.append(f"| `{a['id']}` | {a['name']} | {a['version']} | {a['arch']} | {alt_txt.replace('|', '/')} | {summary} |")

    lines.extend([
        "",
        "## Graceful Alternatives (Tested on WCOS)",
        "",
        "When an unfamiliar or unstable Windows app is encountered, WCOS only suggests alternatives",
        "that are verified **Works** in the local corpus:",
        "",
        "| Category | Common Windows Apps | Verified WCOS Alternative(s) | Note |",
        "|---|---|---|---|",
    ])
    for alt in alternatives:
        common = ", ".join(alt["common_windows_apps"])
        recs = ", ".join(f"{a['name']} (`{a['id']}`)" for a in alt["verified_alternatives"])
        lines.append(f"| {alt['category']} | {common} | {recs} | {alt['note']} |")

    lines.extend([
        "",
        "## Exporting an Opt-In Redacted Compatibility Report",
        "",
        "WCOS never sends telemetry or app reports automatically. To generate a privacy-checked",
        "`wcos-compat-report-v1` file locally from the Live-USB tester bundle:",
        "",
        "```bash",
        "# 1. Preview the exact redacted JSON first (nothing is written):",
        'python3 compat_cli.py report --app putty-0.85 --status works --comment "Clean launch on Live USB"',
        "",
        "# 2. Save locally (mode 0600) only after reviewing the preview:",
        'python3 compat_cli.py report --app putty-0.85 --status works --comment "Clean launch on Live USB" \\',
        "  --save /tmp/wcos-compat-feedback.json --opt-in",
        "```",
        "",
        "Personal file paths, emails, IP addresses, MAC addresses, UUIDs, and tokens are automatically",
        "redacted before preview or save.",
        "",
    ])
    return "\n".join(lines)

def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Generate the 10-minute offline WCOS USB Tester Quickstart.")
    ap.add_argument("--compat-center", type=str, default=str(DEFAULT_COMPAT_CENTER))
    ap.add_argument("--json", action="store_true", help="Print plan JSON to stdout")
    ap.add_argument("--markdown", action="store_true", help="Print Quickstart Markdown to stdout")
    ap.add_argument("--out-json", type=str, default=None, help="Write deterministic JSON (0600)")
    ap.add_argument("--out-md", type=str, default=None, help="Write deterministic Markdown (0600)")
    ap.add_argument("--write-compat-list", type=str, default=None, help="Write public COMPATIBILITY_LIST.md (0644)")
    ap.add_argument("--check-compat-list", type=str, default=None, help="Verify COMPATIBILITY_LIST.md matches compat_center.json")
    args = ap.parse_args(argv)

    try:
        cc_path = _check_not_system_path(args.compat_center, "compat_center")
        out_json = _check_not_system_path(args.out_json, "out_json") if args.out_json is not None else None
        out_md = _check_not_system_path(args.out_md, "out_md") if args.out_md is not None else None
        write_cl = _check_not_system_path(args.write_compat_list, "write_compat_list") if args.write_compat_list is not None else None
        check_cl = _check_not_system_path(args.check_compat_list, "check_compat_list") if args.check_compat_list is not None else None
        plan = build_demo_smoke_plan(compat_center_path=cc_path)
        json_text = json.dumps(plan, indent=2, sort_keys=True, allow_nan=False) + "\n"
        md_text = render_quickstart_markdown(plan)
        if out_json is not None:
            _atomic_write_text(out_json, json_text, mode=0o600)
        if out_md is not None:
            _atomic_write_text(out_md, md_text, mode=0o600)
        if write_cl is not None:
            cl_text = render_compatibility_list_markdown(compat_center_path=cc_path)
            _atomic_write_text(write_cl, cl_text, mode=0o644)
        if check_cl is not None:
            expected = render_compatibility_list_markdown(compat_center_path=cc_path)
            actual = _read_regular_text_bounded(check_cl, "compat_list")
            if actual != expected:
                raise ValueError(f"{check_cl} is out of sync with {cc_path}")
    except (OSError, ValueError) as exc:
        msg = _scrub_user_path(exc)
        print(f"demo-smoke-plan: error: {msg}", file=sys.stderr)
        return 2

    if args.json:
        print(json_text, end="")
    elif args.markdown:
        print(md_text, end="")
    else:
        cs = plan["corpus_summary"]
        print(
            f"DEMO-SMOKE-PLAN: OK (minutes={plan['duration_minutes']}, steps={len(plan['steps'])}, "
            f"works={cs['works']}, unstable={cs['unstable']}, alternatives={len(plan['graceful_alternatives'])})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
