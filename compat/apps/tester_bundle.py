#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline Live-USB Compatibility Tester Bundle stager & fail-closed verifier.

Zero network imports. Runs compat_gate.py before staging, emits:
  - compat_center.json       (verified copy)
  - TESTER_COMPAT_GUIDE.md   (clean-room plain-language tester guide, zero PII/hostnames)
  - MANIFEST.sha256          (deterministic sorted SHA-256 manifest)

verify_tester_bundle() enforces exact file-set parity, SHA-256 integrity, O_NOFOLLOW,
regular-file checks, and refuses symlinks, FIFOs, and /dev|/proc|/sys paths.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import stat
import sys
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_CORPUS = REPO_ROOT / "compat" / "apps" / "corpus.toml"
DEFAULT_COMPAT_CENTER = REPO_ROOT / "compat" / "apps" / "compat_center.json"
DEFAULT_STATUS_DOC = REPO_ROOT / "docs" / "compat" / "COMPATIBILITY_STATUS.md"

BUNDLE_PAYLOAD_FILES = ("TESTER_COMPAT_GUIDE.md", "compat_center.json")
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


def _check_safe_dir(path: pathlib.Path, label: str) -> None:
    s = str(path)
    for prefix in FORBIDDEN_SYSTEM_PREFIXES:
        if s == prefix or s.startswith(prefix + "/"):
            raise ValueError(f"{label}: refusing system path {path}")
    if path.is_symlink():
        raise ValueError(f"{label}: refusing symlink directory {path}")
    if path.exists() and not path.is_dir():
        raise ValueError(f"{label}: path exists and is not a directory: {path}")


def _atomic_write_bytes(dest: pathlib.Path, data: bytes, mode: int = 0o644) -> None:
    if dest.is_symlink():
        raise ValueError(f"refusing symlink target: {dest}")
    tmp = dest.parent / f".{dest.name}.tmp.{os.getpid()}"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(str(tmp), str(dest))


def _read_regular_bytes(path: pathlib.Path, label: str) -> bytes:
    st = os.lstat(str(path))
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"{label}: refusing symlink {path.name}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label}: refusing non-regular file {path.name}")
    if st.st_size > MAX_BUNDLE_FILE_BYTES:
        raise ValueError(f"{label}: file exceeds {MAX_BUNDLE_FILE_BYTES} bytes")
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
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
        "This offline guide is included on the WCOS Live USB to help you test Windows",
        "applications safely without an internet connection.",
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
        f"## 2. Verified Works ({len(works)} apps)",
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
        f"## 3. Known Unstable ({len(unstable)} app{'s' if len(unstable) != 1 else ''})",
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
        "## 4. Sending optional, redacted feedback",
        "",
        "Feedback is **strictly opt-in** and never sent automatically. To preview and save",
        "a privacy-verified feedback JSON file locally (redacting personal paths, emails,",
        "IPs, hostnames, and tokens):",
        "",
        "```bash",
        "python3 compat/apps/compat_report.py preview \\",
        "  --app-id putty-0.85 --app-version 0.85 --status works \\",
        '  --comment "Launched cleanly on live USB"',
        "",
        "# Only when you have reviewed the exact JSON above and want to save it:",
        "python3 compat/apps/compat_report.py preview \\",
        "  --app-id putty-0.85 --app-version 0.85 --status works \\",
        "  --write /tmp/wcos-compat-feedback.json --opt-in",
        "```",
        "",
    ])
    return "\n".join(lines)


def stage_tester_bundle(
    out_dir: pathlib.Path,
    *,
    corpus_path: pathlib.Path = DEFAULT_CORPUS,
    compat_center_path: pathlib.Path = DEFAULT_COMPAT_CENTER,
    status_doc_path: pathlib.Path = DEFAULT_STATUS_DOC,
) -> dict[str, Any]:
    """Run compat_gate.py, then stage compat_center.json, TESTER_COMPAT_GUIDE.md, and MANIFEST.sha256."""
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
    cc_data = json.loads(cc_bytes.decode("utf-8"))
    guide_bytes = render_tester_guide(cc_data).encode("utf-8")

    out_dir.mkdir(parents=True, exist_ok=True)
    payload_map = {
        "TESTER_COMPAT_GUIDE.md": guide_bytes,
        "compat_center.json": cc_bytes,
    }

    hashes: dict[str, str] = {}
    manifest_lines: list[str] = []
    for fname in sorted(payload_map):
        raw = payload_map[fname]
        _atomic_write_bytes(out_dir / fname, raw, mode=0o644)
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


def verify_tester_bundle(bundle_dir: pathlib.Path) -> dict[str, Any]:
    """Fail-closed verifier for a staged Live-USB Compatibility Tester Bundle."""
    errors: list[str] = []
    try:
        _check_safe_dir(bundle_dir, "bundle_dir")
    except ValueError as exc:
        return {"ok": False, "verified_files": [], "errors": [str(exc)]}

    if not bundle_dir.is_dir():
        return {"ok": False, "verified_files": [], "errors": [f"bundle directory not found: {bundle_dir}"]}

    actual_entries = {e.name for e in os.scandir(bundle_dir)}
    missing = sorted(EXPECTED_ALL_FILES - actual_entries)
    extra = sorted(actual_entries - EXPECTED_ALL_FILES)
    if missing:
        errors.append(f"missing bundle files: {missing}")
    if extra:
        errors.append(f"unexpected extra files in bundle: {extra}")
    if errors:
        return {"ok": False, "verified_files": [], "errors": errors}

    try:
        manifest_raw = _read_regular_bytes(bundle_dir / MANIFEST_FILENAME, MANIFEST_FILENAME)
        manifest_text = manifest_raw.decode("utf-8")
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return {"ok": False, "verified_files": [], "errors": [f"invalid manifest: {exc}"]}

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
        errors.append(f"manifest file set mismatch: got {sorted(expected_hashes)} expected {sorted(BUNDLE_PAYLOAD_FILES)}")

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
                parsed = json.loads(raw.decode("utf-8"))
                if not isinstance(parsed, dict) or not isinstance(parsed.get("apps"), list):
                    errors.append("compat_center.json missing apps list")
                    continue
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                errors.append(f"compat_center.json invalid JSON: {exc}")
                continue
        verified.append(fname)

    return {"ok": len(errors) == 0, "verified_files": verified, "errors": errors}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Stage and verify the offline Live-USB Compatibility Tester Bundle.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("stage", help="Stage verified tester bundle into a directory")
    p_st.add_argument("out_dir", type=pathlib.Path)
    p_st.add_argument("--json", action="store_true")

    p_ver = sub.add_parser("verify", help="Verify a staged tester bundle fail-closed")
    p_ver.add_argument("bundle_dir", type=pathlib.Path)
    p_ver.add_argument("--json", action="store_true")

    args = ap.parse_args(argv)
    if args.cmd == "stage":
        res = stage_tester_bundle(args.out_dir)
    else:
        res = verify_tester_bundle(args.bundle_dir)

    if args.json:
        print(json.dumps(res, indent=2))
    else:
        verdict = "PASS" if res["ok"] else "FAIL"
        print(f"TESTER-BUNDLE ({args.cmd}): {verdict} (errors={len(res['errors'])})")
        for err in res["errors"]:
            print(f"  - {err}", file=sys.stderr)
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
