#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline Live-USB Compatibility Tester Bundle stager & fail-closed verifier.

Zero network imports. Runs compat_gate.py before staging, emits:
  - compat_center.json       (verified copy)
  - HOW_TO_REPORT_APP_COMPAT.md (offline guide for testing and reporting app compatibility)
  - QUICKSTART.md            (10-minute plain-language Live-USB Tester Quickstart)
  - TESTER_COMPAT_GUIDE.md   (clean-room plain-language tester guide, zero PII/hostnames)
  - compat_cli.py            (self-contained offline search/alternatives/check/report CLI)
  - compat_report.py         (redacted opt-in feedback preview & exporter)
  - installer_preflight.py   (offline .exe/.msi preflight classifier)
  - MANIFEST.sha256          (deterministic sorted SHA-256 manifest)

verify_tester_bundle() enforces exact file-set parity, SHA-256 integrity, O_NOFOLLOW,
regular-file checks, refuses symlinks/FIFOs//dev|/proc|/sys paths, and verifies the
staged compat_cli.py offline (search, check, report) against the bundled compat_center.json.
"""

from __future__ import annotations

import argparse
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
import hashlib
import importlib.util
import errno
import json
import os
import pathlib
import secrets
import re
import stat
import struct
import sys
import tempfile
from typing import Any

def _scrub_user_path(text: object) -> str:
    return _scrub_user_path_raw(_scrub_pct_tokens(str(text), _scrub_user_path_raw))

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_CORPUS = REPO_ROOT / "compat" / "apps" / "corpus.toml"
DEFAULT_COMPAT_CENTER = REPO_ROOT / "compat" / "apps" / "compat_center.json"
DEFAULT_STATUS_DOC = REPO_ROOT / "docs" / "compat" / "COMPATIBILITY_STATUS.md"
DEFAULT_REPORT_GUIDE = REPO_ROOT / "docs" / "compat" / "HOW_TO_REPORT_APP_COMPAT.md"
DEFAULT_COMPAT_CLI = REPO_ROOT / "compat" / "apps" / "compat_cli.py"
DEFAULT_COMPAT_REPORT = REPO_ROOT / "compat" / "apps" / "compat_report.py"
DEFAULT_FEEDBACK_TRIAGE = REPO_ROOT / "compat" / "apps" / "feedback_triage.py"
DEFAULT_INSTALLER_PREFLIGHT = REPO_ROOT / "compat" / "launcher" / "installer_preflight.py"
DEFAULT_TRIAGE_BRIDGE = REPO_ROOT / "compat" / "apps" / "triage_bridge.py"

BUNDLE_PAYLOAD_FILES = (
    "HOW_TO_REPORT_APP_COMPAT.md",
    "QUICKSTART.md",
    "TESTER_COMPAT_GUIDE.md",
    "compat_center.json",
    "compat_cli.py",
    "compat_report.py",
    "feedback_triage.py",
    "installer_preflight.py",
    "triage_bridge.py",
)
EXECUTABLE_FILES = frozenset({"compat_cli.py", "compat_report.py", "feedback_triage.py", "triage_bridge.py"})
MANIFEST_FILENAME = "MANIFEST.sha256"
EXPECTED_ALL_FILES = frozenset((*BUNDLE_PAYLOAD_FILES, MANIFEST_FILENAME))

FORBIDDEN_SYSTEM_PREFIXES = ("/dev", "/proc", "/sys")
MAX_BUNDLE_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per file cap
MANIFEST_LINE_RE = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9._-]+)$")


def _load_module(name: str, path: pathlib.Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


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


def _check_safe_path_boundary(path: pathlib.Path, label: str) -> None:
    raw = str(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"{label}: refusing empty, whitespace-only, or control-character path")
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: refusing parent traversal in {_scrub_user_path(path)}")
    for candidate in (str(path), re.sub(r"/+", "/", raw), os.path.abspath(str(path)), str(path.resolve(strict=False))):
        for prefix in FORBIDDEN_SYSTEM_PREFIXES:
            if candidate == prefix or candidate.startswith(prefix + "/"):
                raise ValueError(f"{label}: refusing system path {_scrub_user_path(path)}")
    cur = pathlib.Path(os.path.abspath(str(path)))
    for anc in cur.parents:
        if anc == pathlib.Path(anc.anchor):
            break
        try:
            st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_path(anc)}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: refusing symlinked ancestor {_scrub_user_path(anc)}")
        if not stat.S_ISDIR(st.st_mode):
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
            raise ValueError(f"{label}: refusing non-regular special file {_scrub_user_path(path)}")


def _check_safe_dir(path: pathlib.Path, label: str) -> None:
    _check_safe_path_boundary(path, label)
    if path.is_symlink():
        raise ValueError(f"{label}: refusing symlink directory {path}")
    if path.exists() and not path.is_dir():
        raise ValueError(f"{label}: path exists and is not a directory: {path}")


def _atomic_write_bytes(dest: pathlib.Path, data: bytes, mode: int = 0o644) -> None:
    _check_safe_path_boundary(dest, "output")
    try:
        st_dst = os.lstat(str(dest))
        if stat.S_ISLNK(st_dst.st_mode):
            raise ValueError(f"refusing symlink target: {_scrub_user_path(dest)}")
        if not stat.S_ISREG(st_dst.st_mode):
            raise ValueError(f"refusing non-regular target: {_scrub_user_path(dest)}")
    except FileNotFoundError:
        pass
    existing_anc = None
    for cand in (dest.parent, *dest.parent.parents):
        if cand.exists():
            existing_anc = cand
            break
    if existing_anc is not None:
        st_anc = os.lstat(str(existing_anc))
        if stat.S_ISLNK(st_anc.st_mode):
            raise ValueError(f"output: refusing symlinked parent {_scrub_user_path(existing_anc)}")
        fl = None
        try:
            fl = os.statvfs(str(existing_anc)).f_flag
        except OSError:
            fl = None
        if isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1)):
            raise PermissionError(errno.EROFS, "output directory is read-only", _scrub_user_path(existing_anc))
        if (st_anc.st_mode & 0o222) == 0 or not os.access(str(existing_anc), os.W_OK | os.X_OK):
            raise PermissionError(errno.EACCES, "output directory is not writable", _scrub_user_path(existing_anc))
    if not dest.parent.exists():
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = dest.parent / f".{dest.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0), mode)
    try:
        try:
            os.fchmod(fd, mode)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, errno.ENOSYS):
                raise
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while writing tester bundle file")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(str(tmp), str(dest))
    except BaseException:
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


def _read_regular_bytes(path: pathlib.Path, label: str) -> bytes:
    _check_safe_path_boundary(path, label)
    st = os.lstat(str(path))
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"{label}: refusing symlink {path.name}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label}: refusing non-regular file {path.name}")
    if (st.st_mode & 0o444) == 0:
        raise ValueError(f"{label}: refusing unreadable file (mode 0000) {path.name}")
    if st.st_size > MAX_BUNDLE_FILE_BYTES:
        raise ValueError(f"{label}: file exceeds {MAX_BUNDLE_FILE_BYTES} bytes")
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
    try:
        raw = os.read(fd, MAX_BUNDLE_FILE_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_BUNDLE_FILE_BYTES:
        raise ValueError(f"{label}: file exceeds {MAX_BUNDLE_FILE_BYTES} bytes")
    return raw


def render_tester_guide(cc_data: dict[str, Any]) -> str:
    """Deterministically generate clean-room TESTER_COMPAT_GUIDE.md from compat_center.json."""
    apps = sorted(cc_data.get("apps", []), key=lambda a: a.get("id", ""))
    works = [a for a in apps if a.get("status") == "works"]
    unstable = [a for a in apps if a.get("status") == "unstable"]

    lines: list[str] = [
        "# WCOS Live-USB Windows App Compatibility Guide",
        "",
        "This offline guide and CLI bundle is included on the WCOS Live USB to help you",
        "test Windows applications safely without an internet connection.",
        "",
        "## 1. Running `.exe` and `.msi` files",
        "",
        "- **Windows `.exe` apps:** Double-click an `.exe` file in the file manager or run",
        "  `wcos-open start <file.exe>`. WCOS checks Compatibility Center status, runs its",
        "  mandatory local security scan through `wcos-run`, and starts the app in an",
        "  offline Wine prefix (no automatic Gecko/Mono downloads).",
        "- **Windows `.msi` installers:** `.msi` packages are currently refused fail-closed",
        "  (`msi-unsupported`) until package-level scanning is enabled. Prefer portable or",
        "  standalone `.exe` builds during testing.",
        '- **"Try anyway" safety rule:** Choosing **Try anyway** on an Unstable or unknown',
        "  `.exe` always goes through `wcos-run` and its local security scan.",
        "",
        "## 2. Offline Compatibility CLI (`compat_cli.py`)",
        "",
        "Run these commands directly from this bundle directory with zero internet access:",
        "",
        "```bash",
        "python3 compat_cli.py search sqlite",
        "python3 compat_cli.py alternatives \"SQLite GUI\" [--json]",
        "python3 compat_cli.py check /path/to/app.exe",
        "python3 compat_cli.py triage --file /path/to/app.exe [--exit-code 53 --dll icuuc.dll]",
        "python3 compat_cli.py report --app putty-0.85 --status works \\",
        '  --comment "Launched cleanly on live USB"',
        "",
        "# Only when you have reviewed the exact redacted JSON above and want to save it:",
        "python3 compat_cli.py report --app putty-0.85 --status works \\",
        "  --save /tmp/wcos-compat-feedback.json --opt-in",
        "",
        "# Combine a saved compatibility report with an optional wcos-hw-report-v1 bundle offline:",
        "python3 compat_cli.py triage-bundle --compat-report /tmp/wcos-compat-feedback.json \\",
        "  --hw-report /tmp/wcos-hw-report.json",
        "```",
        "",
        f"## 3. Verified Works ({len(works)} apps)",
        "",
        "| App ID | Name | Version | Arch | Kind |",
        "|---|---|---|---|---|",
    ]
    for a in works:
        lines.append(
            f"| `{a['id']}` | {a['name']} | {a['version']} | {a['arch']} | {a['kind']} |"
        )

    lines.extend([
        "",
        f"## 4. Known Unstable ({len(unstable)} app{'s' if len(unstable) != 1 else ''})",
        "",
    ])
    if not unstable:
        lines.append("- None.")
    else:
        for a in unstable:
            alt = a.get("alternative")
            alt_note = ""
            if isinstance(alt, dict) and alt.get("id"):
                alt_note = f" Tested alternative: `{alt['id']}` ({alt.get('name', alt['id'])})."
            lines.append(
                f"- **`{a['id']}`** ({a['name']} {a['version']}, {a['arch']}): {a.get('summary', 'Known stability issue.')}{alt_note}"
            )

    lines.extend([
        "",
        "## 5. Redacted feedback via `compat_report.py`",
        "",
        "Feedback is **strictly opt-in** and never sent automatically. Both `compat_cli.py report`",
        "and `compat_report.py` redact personal paths, emails, IPs, hostnames, and tokens before",
        "showing the exact JSON payload.",
        "",
    ])
    return "\n".join(lines)


def stage_tester_bundle(
    out_dir: pathlib.Path,
    *,
    corpus_path: pathlib.Path = DEFAULT_CORPUS,
    compat_center_path: pathlib.Path = DEFAULT_COMPAT_CENTER,
    status_doc_path: pathlib.Path = DEFAULT_STATUS_DOC,
    compat_cli_path: pathlib.Path = DEFAULT_COMPAT_CLI,
    compat_report_path: pathlib.Path = DEFAULT_COMPAT_REPORT,
    feedback_triage_path: pathlib.Path = DEFAULT_FEEDBACK_TRIAGE,
    installer_preflight_path: pathlib.Path = DEFAULT_INSTALLER_PREFLIGHT,
    triage_bridge_path: pathlib.Path = DEFAULT_TRIAGE_BRIDGE,
) -> dict[str, Any]:
    """Run compat_gate.py, then stage the self-contained Live-USB Tester Bundle + MANIFEST.sha256."""
    _check_safe_dir(out_dir, "bundle_out_dir")

    gate_mod = _load_module("compat_gate", REPO_ROOT / "compat" / "apps" / "compat_gate.py")
    gate_res = gate_mod.run_gate(
        corpus_path=corpus_path,
        compat_center_path=compat_center_path,
        status_doc_path=status_doc_path,
    )
    if not gate_res["ok"]:
        return {
            "ok": False,
            "out_dir": str(out_dir),
            "files": {},
            "errors": [f"compat_gate failed: {e}" for e in gate_res["errors"]],
        }

    cc_bytes = _read_regular_bytes(compat_center_path, "compat_center.json")
    cc_data = json.loads(cc_bytes.decode("utf-8"), object_pairs_hook=_strict_json_pairs, parse_constant=_reject_json_constant)
    guide_bytes = render_tester_guide(cc_data).encode("utf-8")
    report_guide_bytes = _read_regular_bytes(DEFAULT_REPORT_GUIDE, "HOW_TO_REPORT_APP_COMPAT.md")
    dsp_mod = _load_module("demo_smoke_plan", REPO_ROOT / "compat" / "apps" / "demo_smoke_plan.py")
    quickstart_bytes = dsp_mod.render_quickstart_markdown(
        dsp_mod.build_demo_smoke_plan(compat_center_path=compat_center_path)
    ).encode("utf-8")
    cli_bytes = _read_regular_bytes(compat_cli_path, "compat_cli.py")
    report_bytes = _read_regular_bytes(compat_report_path, "compat_report.py")
    feedback_triage_bytes = _read_regular_bytes(feedback_triage_path, "feedback_triage.py")
    preflight_bytes = _read_regular_bytes(installer_preflight_path, "installer_preflight.py")
    triage_bridge_bytes = _read_regular_bytes(triage_bridge_path, "triage_bridge.py")

    existing_out_anc = None
    for cand in (out_dir, *out_dir.parents):
        if cand.exists():
            existing_out_anc = cand
            break
    if existing_out_anc is not None:
        st_anc = os.lstat(str(existing_out_anc))
        if stat.S_ISLNK(st_anc.st_mode):
            raise ValueError(f"output: refusing symlinked parent {_scrub_user_path(existing_out_anc)}")
        fl = None
        try:
            fl = os.statvfs(str(existing_out_anc)).f_flag
        except OSError:
            fl = None
        if isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1)):
            raise PermissionError(errno.EROFS, "output directory is read-only", _scrub_user_path(existing_out_anc))
        if (st_anc.st_mode & 0o222) == 0 or not os.access(str(existing_out_anc), os.W_OK | os.X_OK):
            raise PermissionError(errno.EACCES, "output directory is not writable", _scrub_user_path(existing_out_anc))
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload_map = {
        "HOW_TO_REPORT_APP_COMPAT.md": report_guide_bytes,
        "QUICKSTART.md": quickstart_bytes,
        "TESTER_COMPAT_GUIDE.md": guide_bytes,
        "compat_center.json": cc_bytes,
        "compat_cli.py": cli_bytes,
        "compat_report.py": report_bytes,
        "feedback_triage.py": feedback_triage_bytes,
        "installer_preflight.py": preflight_bytes,
        "triage_bridge.py": triage_bridge_bytes,
    }

    hashes: dict[str, str] = {}
    manifest_lines: list[str] = []
    for fname in sorted(payload_map):
        raw = payload_map[fname]
        mode = 0o755 if fname in EXECUTABLE_FILES else 0o644
        _atomic_write_bytes(out_dir / fname, raw, mode=mode)
        digest = hashlib.sha256(raw).hexdigest()
        hashes[fname] = digest
        manifest_lines.append(f"{digest}  {fname}")

    manifest_bytes = ("\n".join(manifest_lines) + "\n").encode("utf-8")
    _atomic_write_bytes(out_dir / MANIFEST_FILENAME, manifest_bytes, mode=0o644)

    return {
        "ok": True,
        "out_dir": str(out_dir),
        "files": hashes,
        "entry_count": gate_res["entry_count"],
        "errors": [],
    }


def verify_bundled_cli_offline(bundle_dir: pathlib.Path) -> dict[str, Any]:
    """Load the staged compat_cli.py in-process and verify search/check/report against bundled compat_center.json."""
    errors: list[str] = []
    cc_path = bundle_dir / "compat_center.json"
    cli_path = bundle_dir / "compat_cli.py"
    try:
        cli_mod = _load_module("bundled_compat_cli", cli_path)
    except Exception as exc:  # fail-closed on syntax/import error
        return {"ok": False, "subcommands_verified": [], "errors": [f"cannot load bundled compat_cli.py: {exc}"]}

    verified_subs: list[str] = []

    # 1. search
    try:
        hits = cli_mod.search_apps("sqlite", compat_center_path=cc_path)
        hit_ids = {a.get("id") for a in hits}
        if not {"sqlitebrowser-3.13.1-x86", "sqlite-tools-3.55.0"}.issubset(hit_ids):
            errors.append(f"bundled compat_cli search missing expected sqlite entries: {sorted(hit_ids)}")
        else:
            verified_subs.append("search")
    except Exception as exc:
        errors.append(f"bundled compat_cli search failed: {exc}")

    # 2. check (minimal valid x64 PE fixture in temp dir)
    try:
        with tempfile.TemporaryDirectory(prefix="wcos-bcli-chk-") as td:
            pe = pathlib.Path(td) / "DB Browser for SQLite.exe"
            buf = bytearray(0x100)
            buf[0:2] = b"MZ"
            struct.pack_into("<I", buf, 0x3C, 0x80)
            buf[0x80:0x84] = b"PE\x00\x00"
            struct.pack_into("<H", buf, 0x84, 0x8664)
            pe.write_bytes(bytes(buf))
            chk = cli_mod.check_file(pe, compat_center_path=cc_path)
            if not chk.get("ok") or not chk.get("wcos_run_command"):
                errors.append("bundled compat_cli check did not return wcos-run guidance")
            elif (chk.get("alternative") or {}).get("id") != "sqlite-tools-3.55.0":
                errors.append("bundled compat_cli check missing sqlite-tools-3.55.0 alternative")
            else:
                verified_subs.append("check")
    except Exception as exc:
        errors.append(f"bundled compat_cli check failed: {exc}")

    # 3. report (preview only, opt_in=False, no file write)
    try:
        rep = cli_mod.build_and_optionally_save_report(
            app_query="putty-0.85",
            status="works",
            comment="offline bundle verify",
            save_path=None,
            opt_in=False,
            compat_center_path=cc_path,
        )
        if not rep.get("ok") or rep.get("saved") or rep.get("payload", {}).get("schema") != "wcos-compat-report-v1":
            errors.append("bundled compat_cli report preview failed schema/opt-in check")
        else:
            verified_subs.append("report")
    except Exception as exc:
        errors.append(f"bundled compat_cli report failed: {exc}")

    return {"ok": len(errors) == 0, "subcommands_verified": verified_subs, "errors": errors}


def verify_tester_bundle(bundle_dir: pathlib.Path) -> dict[str, Any]:
    """Fail-closed verifier for a staged Live-USB Compatibility Tester Bundle."""
    errors: list[str] = []
    try:
        _check_safe_dir(bundle_dir, "bundle_dir")
    except ValueError as exc:
        return {"ok": False, "verified_files": [], "cli_verified": False, "errors": [str(exc)]}

    if not bundle_dir.is_dir():
        return {
            "ok": False,
            "verified_files": [],
            "cli_verified": False,
            "errors": [f"bundle directory not found: {_scrub_user_path(bundle_dir)}"],
        }

    try:
        with os.scandir(bundle_dir) as it:
            actual_entries = {e.name for e in it}
    except OSError as exc:
        return {"ok": False, "verified_files": [], "cli_verified": False, "errors": [f"cannot read bundle directory: {exc.strerror or exc}"]}
    missing = sorted(EXPECTED_ALL_FILES - actual_entries)
    extra = sorted(actual_entries - EXPECTED_ALL_FILES)
    if missing:
        errors.append(f"missing bundle files: {missing}")
    if extra:
        errors.append(f"unexpected extra files in bundle: {extra}")
    if errors:
        return {"ok": False, "verified_files": [], "cli_verified": False, "errors": errors}

    try:
        manifest_raw = _read_regular_bytes(bundle_dir / MANIFEST_FILENAME, MANIFEST_FILENAME)
        manifest_text = manifest_raw.decode("utf-8")
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return {"ok": False, "verified_files": [], "cli_verified": False, "errors": [f"invalid manifest: {exc}"]}

    expected_hashes: dict[str, str] = {}
    for ln in manifest_text.splitlines():
        m = MANIFEST_LINE_RE.match(ln)
        if not m:
            errors.append(f"malformed manifest line: {ln!r}")
            continue
        digest, fname = m.group(1), m.group(2)
        if fname in expected_hashes:
            errors.append(f"duplicate manifest entry: {fname}")
        expected_hashes[fname] = digest

    if set(expected_hashes.keys()) != set(BUNDLE_PAYLOAD_FILES):
        errors.append(
            f"manifest file set mismatch: got {sorted(expected_hashes)} expected {sorted(BUNDLE_PAYLOAD_FILES)}"
        )

    verified: list[str] = []
    for fname in sorted(BUNDLE_PAYLOAD_FILES):
        fpath = bundle_dir / fname
        try:
            raw = _read_regular_bytes(fpath, fname)
        except (OSError, ValueError) as exc:
            errors.append(str(exc))
            continue
        actual_sha = hashlib.sha256(raw).hexdigest()
        if expected_hashes.get(fname) != actual_sha:
            errors.append(f"SHA-256 mismatch for {fname}: expected {expected_hashes.get(fname)} got {actual_sha}")
            continue
        if fname == "compat_center.json":
            try:
                parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_json_pairs, parse_constant=_reject_json_constant)
                if not isinstance(parsed, dict) or not isinstance(parsed.get("apps"), list):
                    errors.append("compat_center.json missing apps list")
                    continue
            except (UnicodeDecodeError, ValueError) as exc:
                errors.append(f"compat_center.json invalid JSON: {exc}")
                continue
        verified.append(fname)

    cli_verified = False
    if not errors:
        cli_res = verify_bundled_cli_offline(bundle_dir)
        cli_verified = bool(cli_res["ok"])
        if not cli_verified:
            errors.extend(cli_res["errors"])

    return {"ok": len(errors) == 0, "verified_files": verified, "cli_verified": cli_verified, "errors": errors}


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Stage and verify the offline Live-USB Compatibility Tester Bundle.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("stage", help="Stage verified tester bundle into a directory")
    p_st.add_argument("out_dir", type=_raw_cli_path)
    p_st.add_argument("--json", action="store_true")

    p_ver = sub.add_parser("verify", help="Verify a staged tester bundle fail-closed")
    p_ver.add_argument("bundle_dir", type=_raw_cli_path)
    p_ver.add_argument("--json", action="store_true")

    args = ap.parse_args(argv)
    try:
        if args.cmd == "stage":
            _check_safe_path_boundary(args.out_dir, "out_dir")
            res = stage_tester_bundle(args.out_dir)
        else:
            _check_safe_path_boundary(args.bundle_dir, "bundle_dir")
            res = verify_tester_bundle(args.bundle_dir)
    except (OSError, ValueError) as exc:
        print(f"tester-bundle: error: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(res, indent=2, allow_nan=False))
    else:
        verdict = "PASS" if res["ok"] else "FAIL"
        print(f"TESTER-BUNDLE ({args.cmd}): {verdict} (errors={len(res['errors'])})")
        for err in res["errors"]:
            print(f"  - {_scrub_user_path(err)}", file=sys.stderr)
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
