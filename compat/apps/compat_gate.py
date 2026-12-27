#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Compatibility Center integrity & release-readiness gate.

Cross-checks:
  - compat/apps/corpus.toml
  - compat/apps/compat_center.json
  - docs/compat/COMPATIBILITY_STATUS.md
  - compat/apps/gpu_tiers.py
  - compat/launcher/installer_preflight.py

Fail-closed checks:
  1. Recommended alternatives: every recommended alternative in compat_center.json
     must exist, be verified Works (never Unstable / unverified), and pass
     installer_preflight.build_graceful_prompt() filtering (e.g. an Unstable app
     such as sqlitebrowser-3.13.1-x86 can never be surfaced as a working alternative).
  2. 100% parity across all corpus entries on pinned SHA-256s, clean-room licenses,
     architectures, kinds, and GPU-tier badges (min_gpu_tier, d3d_backend,
     gpu_fallback_note, and gpu_tiers catalog).
  3. Unstable tester-facing documentation: every Unstable entry must be marked
     Unstable in docs/compat/COMPATIBILITY_STATUS.md, carry a non-empty summary,
     and have a dedicated repro/status + evidence bullet under "## Open issues".
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import pathlib
import stat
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
import sys
import tomllib
from typing import Any

def _scrub_user_path(text: object) -> str:
    return _scrub_user_path_raw(_scrub_pct_tokens(str(text), _scrub_user_path_raw))

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_CORPUS = REPO_ROOT / "compat" / "apps" / "corpus.toml"
DEFAULT_COMPAT_CENTER = REPO_ROOT / "compat" / "apps" / "compat_center.json"
DEFAULT_STATUS_DOC = REPO_ROOT / "docs" / "compat" / "COMPATIBILITY_STATUS.md"

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
VALID_ARCHES = frozenset({"x86", "x64", "arm64"})
VALID_KINDS = frozenset({"console", "gui", "installer"})
WORKING_CC_STATUSES = frozenset({"works"})
WORKING_CORPUS_STATUSES = frozenset({"passes-in-guest", "verified"})


def _load_module(name: str, path: pathlib.Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module {name} from {_scrub_user_path(path)}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _parse_status_doc(text: str) -> dict[str, Any]:
    """Parse Summary counts, Apps table rows, Open issues bullets, and GPU tiers from COMPATIBILITY_STATUS.md."""
    summary: dict[str, int] = {}
    apps_rows: dict[str, dict[str, str]] = {}
    open_issues: dict[str, str] = {}
    gpu_tiers_seen: set[str] = set()

    section = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("## "):
            section = line[3:].strip().lower()
            continue

        if section == "summary":
            m_ent = re.match(r"^- Entries:\s*(\d+)\b", line)
            if m_ent:
                summary["entries"] = int(m_ent.group(1))
            for key, label in (("works", "Works"), ("unstable", "Unstable")):
                m = re.match(rf"^- {label}:\s*(\d+)\b", line)
                if m:
                    summary[key] = int(m.group(1))

        elif section == "apps" and line.startswith("| `"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if len(cells) >= 10:
                app_id = cells[0].strip("`")
                apps_rows[app_id] = {
                    "id": app_id,
                    "name": cells[1],
                    "version": cells[2],
                    "arch": cells[3],
                    "kind": cells[4],
                    "status": cells[5],
                    "latest_check": cells[8],
                    "evidence": cells[9],
                }

        elif section == "open issues" and line.startswith("- `"):
            m = re.match(r"^- `([^`]+)`:\s*(.+)$", line)
            if m:
                open_issues[m.group(1)] = m.group(2).strip()

        elif section.startswith("gpu tiers") and line.startswith("| **"):
            m = re.match(r"^\|\s*\*\*([^*]+)\*\*\s*\|", line)
            if m:
                gpu_tiers_seen.add(m.group(1).strip())

    return {
        "summary": summary,
        "apps_rows": apps_rows,
        "open_issues": open_issues,
        "gpu_tiers_seen": gpu_tiers_seen,
    }


def _corpus_entries(corpus_data: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    errors: list[str] = []
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for section in ("app", "bundle"):
        for item in corpus_data.get(section, []):
            app_id = item.get("id")
            if not isinstance(app_id, str) or not app_id.strip():
                errors.append(f"corpus.toml: {section} entry missing non-empty id")
                continue
            if app_id in seen:
                errors.append(f"corpus.toml: duplicate entry id {app_id!r}")
                continue
            seen.add(app_id)
            rec = dict(item)
            rec["_section"] = section
            entries.append(rec)
    return entries, errors


def run_gate(
    *,
    corpus_path: pathlib.Path = DEFAULT_CORPUS,
    compat_center_path: pathlib.Path = DEFAULT_COMPAT_CENTER,
    status_doc_path: pathlib.Path = DEFAULT_STATUS_DOC,
) -> dict[str, Any]:
    """Run all Compatibility Center integrity & release-readiness checks. Fail-closed."""
    errors: list[str] = []

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"disallowed JSON constant: {tok}")

    def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _read_safe_gate_text(path: pathlib.Path, label: str, max_bytes: int = 4 * 1024 * 1024) -> str:
        raw_path = str(path)
        if not raw_path or not raw_path.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_path):
            raise ValueError(f"{label}: refusing empty or control-char path")
        if ".." in path.parts or ".." in raw_path.replace("\\", "/").split("/"):
            raise ValueError(f"{label}: refusing parent traversal in {_scrub_user_path(path)}")
        for cand in (str(path), re.sub(r"/+", "/", str(path)), os.path.abspath(str(path)), str(path.resolve(strict=False))):
            for pref in ("/dev", "/proc", "/sys"):
                if cand == pref or cand.startswith(pref + "/"):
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
        st = os.lstat(str(path))
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: refusing symlink {_scrub_user_path(path)}")
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: refusing non-regular file {_scrub_user_path(path)}")
        if (st.st_mode & 0o444) == 0:
            raise ValueError(f"{label}: refusing unreadable file {_scrub_user_path(path)}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: exceeds {max_bytes} byte limit")
        fd = os.open(
            str(path),
            os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
        )
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or (fst.st_mode & 0o444) == 0:
                raise ValueError(f"{label}: refusing non-regular or unreadable file {_scrub_user_path(path)}")
            raw = os.read(fd, max_bytes + 1)
        finally:
            os.close(fd)
        if len(raw) > max_bytes:
            raise ValueError(f"{label}: exceeds {max_bytes} byte limit")
        return raw.decode("utf-8")

    try:
        corpus_text = _read_safe_gate_text(corpus_path, "corpus.toml")
        cc_text = _read_safe_gate_text(compat_center_path, "compat_center.json")
        status_text = _read_safe_gate_text(status_doc_path, "COMPATIBILITY_STATUS.md")
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return {"ok": False, "entry_count": 0, "unstable_count": 0, "errors": [f"unsafe or missing input: {_scrub_user_path(exc)}"]}

    try:
        corpus_data = tomllib.loads(corpus_text)
    except Exception as exc:
        return {"ok": False, "entry_count": 0, "unstable_count": 0, "errors": [f"invalid corpus.toml: {_scrub_user_path(exc)}"]}

    try:
        cc_data = json.loads(cc_text, object_pairs_hook=_strict_pairs, parse_constant=_reject_const)
    except Exception as exc:
        return {"ok": False, "entry_count": 0, "unstable_count": 0, "errors": [f"invalid compat_center.json: {_scrub_user_path(exc)}"]}

    status_doc = _parse_status_doc(status_text)
    gpu_tiers_mod = _load_module("gpu_tiers", REPO_ROOT / "compat" / "apps" / "gpu_tiers.py")
    preflight_mod = _load_module("installer_preflight", REPO_ROOT / "compat" / "launcher" / "installer_preflight.py")

    corpus_list, corpus_errs = _corpus_entries(corpus_data)
    errors.extend(corpus_errs)
    corpus_by_id = {e["id"]: e for e in corpus_list}

    if not isinstance(cc_data, dict):
        return {"ok": False, "entry_count": len(corpus_list), "unstable_count": 0, "errors": ["compat_center.json: root must be a JSON object"]}
    cc_apps = cc_data.get("apps")
    if not isinstance(cc_apps, list):
        return {"ok": False, "entry_count": len(corpus_list), "unstable_count": 0, "errors": ["compat_center.json: missing apps list"]}

    cc_by_id: dict[str, dict[str, Any]] = {}
    for a in cc_apps:
        if not isinstance(a, dict):
            errors.append("compat_center.json: app entry is not an object")
            continue
        aid = a.get("id")
        if not isinstance(aid, str) or not aid:
            errors.append("compat_center.json: app entry missing id")
            continue
        if aid in cc_by_id:
            errors.append(f"compat_center.json: duplicate id {aid!r}")
            continue
        cc_by_id[aid] = a

    # --- 1. Entry-set parity across corpus.toml, compat_center.json, COMPATIBILITY_STATUS.md ---
    corpus_ids = set(corpus_by_id)
    cc_ids = set(cc_by_id)
    doc_ids = set(status_doc["apps_rows"])

    if corpus_ids != cc_ids:
        missing = sorted(corpus_ids - cc_ids)
        extra = sorted(cc_ids - corpus_ids)
        errors.append(f"id parity mismatch corpus.toml vs compat_center.json: missing={missing} extra={extra}")
    if corpus_ids != doc_ids:
        missing = sorted(corpus_ids - doc_ids)
        extra = sorted(doc_ids - corpus_ids)
        errors.append(f"id parity mismatch corpus.toml vs COMPATIBILITY_STATUS.md: missing={missing} extra={extra}")

    # --- 2. GPU-tier catalog parity ---
    expected_tiers = gpu_tiers_mod.gpu_tiers_catalog()
    if cc_data.get("gpu_tiers") != expected_tiers:
        errors.append("compat_center.json: gpu_tiers catalog out of sync with compat/apps/gpu_tiers.py")
    expected_tier_names = {t["tier"] for t in expected_tiers}
    if not expected_tier_names.issubset(status_doc["gpu_tiers_seen"]):
        missing_tiers = sorted(expected_tier_names - status_doc["gpu_tiers_seen"])
        errors.append(f"COMPATIBILITY_STATUS.md: missing GPU tiers {missing_tiers}")

    # --- 3. Per-entry parity: SHA-256, license, arch, kind, GPU badges ---
    for app_id, entry in corpus_by_id.items():
        # Pinned SHA-256
        sha = entry.get("sha256")
        if not isinstance(sha, str) or not SHA256_RE.match(sha):
            errors.append(f"{app_id}: invalid or missing pinned sha256 in corpus.toml")
        expected_cc_sha = entry.get("exe_sha256") or entry.get("member_sha256") or sha
        if "member_sha256" in entry and (not isinstance(entry["member_sha256"], str) or not SHA256_RE.match(entry["member_sha256"])):
            errors.append(f"{app_id}: invalid member_sha256 in corpus.toml")
        if entry.get("_section") == "bundle" and "exe_sha256" in entry:
            if not isinstance(entry["exe_sha256"], str) or not SHA256_RE.match(entry["exe_sha256"]):
                errors.append(f"{app_id}: invalid exe_sha256 in corpus.toml")

        # Clean-room license
        lic = entry.get("license")
        if not isinstance(lic, str) or not lic.strip() or lic.strip().lower() in ("unknown", "tbd", "none", "proprietary"):
            errors.append(f"{app_id}: missing or invalid clean-room license in corpus.toml ({lic!r})")

        # Arch & Kind
        arch = entry.get("arch")
        kind = entry.get("kind")
        if arch not in VALID_ARCHES:
            errors.append(f"{app_id}: invalid arch {arch!r} in corpus.toml")
        if kind not in VALID_KINDS:
            errors.append(f"{app_id}: invalid kind {kind!r} in corpus.toml")

        cc_app = cc_by_id.get(app_id)
        if cc_app is not None:
            if cc_app.get("sha256") != expected_cc_sha:
                errors.append(f"{app_id}: sha256 mismatch corpus.toml ({expected_cc_sha}) vs compat_center.json ({cc_app.get('sha256')})")
            if cc_app.get("arch") != arch:
                errors.append(f"{app_id}: arch mismatch corpus.toml ({arch}) vs compat_center.json ({cc_app.get('arch')})")
            if cc_app.get("kind") != kind:
                errors.append(f"{app_id}: kind mismatch corpus.toml ({kind}) vs compat_center.json ({cc_app.get('kind')})")
            # GPU-tier badge parity
            try:
                expected_gpu = gpu_tiers_mod.gpu_metadata_for_app(entry)
            except ValueError as exc:
                errors.append(f"{app_id}: invalid GPU tier metadata in corpus.toml: {exc}")
            else:
                for field in ("min_gpu_tier", "d3d_backend", "gpu_fallback_note"):
                    if cc_app.get(field) != expected_gpu[field]:
                        errors.append(
                            f"{app_id}: GPU badge mismatch on {field}: "
                            f"compat_center.json={cc_app.get(field)!r} expected={expected_gpu[field]!r}"
                        )

        doc_row = status_doc["apps_rows"].get(app_id)
        if doc_row is not None:
            if doc_row["arch"] != arch:
                errors.append(f"{app_id}: arch mismatch corpus.toml ({arch}) vs COMPATIBILITY_STATUS.md ({doc_row['arch']})")
            if doc_row["kind"] != kind:
                errors.append(f"{app_id}: kind mismatch corpus.toml ({kind}) vs COMPATIBILITY_STATUS.md ({doc_row['kind']})")

    # --- 4. Recommended alternatives fail-closed gate (including installer_preflight wiring) ---
    dummy_pf = {
        "installer_kind": "app-exe",
        "arch": "x86",
        "is_installer": False,
        "can_try_anyway": True,
        "try_anyway_via": "wcos-run",
        "code": "ok",
        "message": "Windows PE executable (x86).",
    }
    for app_id, cc_app in cc_by_id.items():
        alt = cc_app.get("alternative")
        if alt is None:
            continue
        if not isinstance(alt, dict):
            errors.append(f"{app_id}: alternative must be an object or null")
            continue
        alt_id = alt.get("id")
        if not isinstance(alt_id, str) or not alt_id:
            errors.append(f"{app_id}: alternative missing non-empty id")
            continue
        if alt_id == app_id:
            errors.append(f"{app_id}: alternative cannot point to itself")
            continue
        alt_target = cc_by_id.get(alt_id)
        if alt_target is None:
            errors.append(f"{app_id}: recommended alternative {alt_id!r} not found in compat_center.json")
            continue
        if alt_target.get("status") not in WORKING_CC_STATUSES:
            errors.append(
                f"{app_id}: recommended alternative {alt_id!r} is not verified Works "
                f"(status={alt_target.get('status')!r})"
            )
        corpus_alt = corpus_by_id.get(alt_id)
        corpus_status = str(corpus_alt.get("status", "")).strip().lower() if corpus_alt else ""
        if not any(corpus_status.startswith(prefix) for prefix in WORKING_CORPUS_STATUSES):
            errors.append(
                f"{app_id}: recommended alternative {alt_id!r} is not passing in corpus.toml "
                f"(status={corpus_alt.get('status') if corpus_alt else None!r})"
            )
        if not isinstance(alt.get("reason"), str) or not alt["reason"].strip():
            errors.append(f"{app_id}: recommended alternative {alt_id!r} missing plain-language reason")
        # Cross-check installer_preflight.build_graceful_prompt()
        prompt = preflight_mod.build_graceful_prompt(dummy_pf, cc_app, cc_apps)
        if prompt["tested_alternative"] is None or prompt["tested_alternative"]["id"] != alt_id:
            errors.append(f"{app_id}: installer_preflight rejected valid alternative {alt_id!r}")

    # --- 5. Unstable entries tester-facing status & repro/workaround gate ---
    unstable_ids = sorted(aid for aid, a in cc_by_id.items() if a.get("status") == "unstable")
    works_ids = sorted(aid for aid, a in cc_by_id.items() if a.get("status") == "works")

    # Verify Summary counts in COMPATIBILITY_STATUS.md
    if status_doc["summary"].get("entries") != len(corpus_by_id):
        errors.append(
            f"COMPATIBILITY_STATUS.md Summary Entries={status_doc['summary'].get('entries')} != {len(corpus_by_id)}"
        )
    if status_doc["summary"].get("works") != len(works_ids):
        errors.append(
            f"COMPATIBILITY_STATUS.md Summary Works={status_doc['summary'].get('works')} != {len(works_ids)}"
        )
    if status_doc["summary"].get("unstable") != len(unstable_ids):
        errors.append(
            f"COMPATIBILITY_STATUS.md Summary Unstable={status_doc['summary'].get('unstable')} != {len(unstable_ids)}"
        )

    for uid in unstable_ids:
        cc_app = cc_by_id[uid]
        if not isinstance(cc_app.get("summary"), str) or not cc_app["summary"].strip():
            errors.append(f"{uid}: Unstable entry missing tester-facing summary in compat_center.json")

        doc_row = status_doc["apps_rows"].get(uid)
        if doc_row is None or doc_row["status"] != "Unstable":
            errors.append(f"{uid}: must be marked Unstable in COMPATIBILITY_STATUS.md Apps table")

        issue_note = status_doc["open_issues"].get(uid)
        if not issue_note or len(issue_note) < 20:
            errors.append(f"{uid}: Unstable entry missing repro/status bullet under '## Open issues' in COMPATIBILITY_STATUS.md")
        elif "Record:" not in issue_note and "testing/regression/" not in issue_note:
            errors.append(f"{uid}: Open issues bullet in COMPATIBILITY_STATUS.md missing evidence record link")

        # Verify installer_preflight never surfaces an Unstable entry as a working alternative
        bad_prompt = preflight_mod.build_graceful_prompt(dummy_pf, {"alternative": {"id": uid, "name": uid}}, cc_apps)
        if bad_prompt["tested_alternative"] is not None:
            errors.append(f"{uid}: installer_preflight surfaced Unstable app as a working alternative")

    return {
        "ok": len(errors) == 0,
        "entry_count": len(corpus_by_id),
        "works_count": len(works_ids),
        "unstable_count": len(unstable_ids),
        "errors": errors,
    }


def _raw_cli_path(raw: str) -> pathlib.Path:
    if not raw or not raw.strip() or "\x00" in raw or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise argparse.ArgumentTypeError("empty, whitespace-only, or control-character path refused")
    return pathlib.Path(raw)


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Compatibility Center integrity & release-readiness gate.")
    ap.add_argument("--corpus", type=_raw_cli_path, default=DEFAULT_CORPUS)
    ap.add_argument("--compat-center", type=_raw_cli_path, default=DEFAULT_COMPAT_CENTER)
    ap.add_argument("--status-doc", type=_raw_cli_path, default=DEFAULT_STATUS_DOC)
    ap.add_argument("--json", action="store_true", help="Emit JSON report")
    args = ap.parse_args(argv)

    for label, p_arg in (("--corpus", args.corpus), ("--compat-center", args.compat_center), ("--status-doc", args.status_doc)):
        if p_arg is None:
            continue
        raw_p = str(p_arg)
        if not raw_p or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_p) or ".." in raw_p.replace("\\", "/").split("/"):
            print(f"error: unsafe {label} path", file=sys.stderr)
            return 2
        if not raw_p.strip():
            print(f"error: unsafe {label} path", file=sys.stderr)
            return 2
        norm_p = os.path.normpath(os.path.abspath(raw_p))
        if any(norm_p == pref or norm_p.startswith(pref + "/") for pref in ("/dev", "/proc", "/sys")):
            print(f"error: virtual-fs {label} path refused", file=sys.stderr)
            return 2
        cur_p = pathlib.Path(norm_p)
        for anc in cur_p.parents:
            if anc == pathlib.Path(anc.anchor):
                break
            try:
                ast_st = os.lstat(str(anc))
            except FileNotFoundError:
                continue
            except NotADirectoryError:
                print(f"error: non-directory ancestor in {label} path refused", file=sys.stderr)
                return 2
            except OSError:
                print(f"error: unreadable ancestor in {label} path refused", file=sys.stderr)
                return 2
            if stat.S_ISLNK(ast_st.st_mode) or not stat.S_ISDIR(ast_st.st_mode):
                print(f"error: unsafe ancestor in {label} path refused", file=sys.stderr)
                return 2
        try:
            t_st = os.lstat(norm_p)
        except FileNotFoundError:
            t_st = None
        except NotADirectoryError:
            print(f"error: non-directory ancestor in {label} path refused", file=sys.stderr)
            return 2
        except OSError:
            print(f"error: unreadable {label} path refused", file=sys.stderr)
            return 2
        if t_st is not None and (
            stat.S_ISLNK(t_st.st_mode)
            or stat.S_ISFIFO(t_st.st_mode)
            or stat.S_ISSOCK(t_st.st_mode)
            or stat.S_ISBLK(t_st.st_mode)
            or stat.S_ISCHR(t_st.st_mode)
        ):
            print(f"error: symlink or special file {label} path refused", file=sys.stderr)
            return 2
    result = run_gate(
        corpus_path=args.corpus,
        compat_center_path=args.compat_center,
        status_doc_path=args.status_doc,
    )
    if args.json:
        print(json.dumps(result, indent=2, allow_nan=False))
    else:
        verdict = "PASS" if result["ok"] else "FAIL"
        print(
            f"COMPAT-GATE: {verdict} "
            f"(entries={result['entry_count']}, works={result.get('works_count', 0)}, "
            f"unstable={result['unstable_count']}, errors={len(result['errors'])})"
        )
        for err in result["errors"]:
            print(f"  - {_scrub_user_path(err)}", file=sys.stderr)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
