#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Consolidated Phase 6 exit-criteria checker (Exits 1-4, docs/roadmap/PHASES.md).

Offline, zero-network-import, fail-closed verifier supporting:
  --dry-run                Validate repo readiness + synthetic Phase 6 schemas without external evidence
  --demo-evidence PATH     Recorded public demo boot + demo-apps run evidence JSON (Exit 2)
  --feedback-evidence PATH Outside-tester feedback triage JSON or report directory (Exit 4)
  --strict-spdx            Fail closed on Exit 3 if any tracked first-party source file lacks SPDX header
  --json                   Emit structured JSON report
"""

from __future__ import annotations

import argparse
import json
import re
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
MAX_JSON_BYTES = 1024 * 1024
SOURCE_EXTS = {".py", ".sh", ".c", ".h", ".rs"}
EXCLUDED_PREFIXES = (
    "security/rust-verifier/vendor/",
    "shell/native/vendor/",
    "third_party/",
    "vendor/",
)
FORBIDDEN_PREFIXES = ("/dev/", "/proc/", "/sys/")

_PII_PATH_RE = re.compile(
    r"""(?:[/\\]root(?:[/\\][^/\\\s'"\):]+)?(?![A-Za-z0-9_-])|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'"\):]+|[A-Za-z]:[/\\]+Users[/\\]+[^/\\\s'"\):]+)""",
    re.IGNORECASE,
)


def _scrub_pii(text: str) -> str:
    s = str(text)
    if "%" not in s and "&" not in s:
        return _PII_PATH_RE.sub("/<user-dir>", s)
    chars = list(s)
    starts = list(range(len(s)))
    ends = [i + 1 for i in range(len(s))]
    for _ in range(4):
        dec: list[str] = []
        nstarts: list[int] = []
        nends: list[int] = []
        i = 0
        n = len(chars)
        changed = False
        while i < n:
            if chars[i] == "%":
                if i + 5 < n and chars[i + 1] in ("u", "U"):
                    h4 = "".join(chars[i + 2 : i + 6])
                    if all(c in "0123456789abcdefABCDEF" for c in h4):
                        val = int(h4, 16)
                        if 0x20 <= val <= 0x7E:
                            dec.append(chr(val))
                            nstarts.append(starts[i])
                            nends.append(ends[i + 5])
                            i += 6
                            changed = True
                            continue
                if i + 2 < n:
                    h = chars[i + 1] + chars[i + 2]
                    if h[0] in "0123456789abcdefABCDEF" and h[1] in "0123456789abcdefABCDEF":
                        val = int(h, 16)
                        if 0x20 <= val <= 0x7E:
                            dec.append(chr(val))
                            nstarts.append(starts[i])
                            nends.append(ends[i + 2])
                            i += 3
                            changed = True
                            continue
            elif chars[i] == "&":
                semi = -1
                limit = min(n, i + 10)
                for j in range(i + 1, limit):
                    if chars[j] == ";":
                        semi = j
                        break
                    if chars[j] in ("&", " ", "\t", "\n", "\r"):
                        break
                if semi > i + 1:
                    ent = "".join(chars[i + 1 : semi])
                    ent_l = ent.lower()
                    rep = ""
                    if ent_l == "bsol":
                        rep = "\\"
                    elif ent_l == "sol":
                        rep = "/"
                    elif ent_l.startswith("#x") and len(ent_l) > 2 and all(c in "0123456789abcdef" for c in ent_l[2:]):
                        val = int(ent_l[2:], 16)
                        if 0x20 <= val <= 0x7E:
                            rep = chr(val)
                    elif ent_l.startswith("#") and len(ent_l) > 1 and ent_l[1:].isdigit():
                        val = int(ent_l[1:], 10)
                        if 0x20 <= val <= 0x7E:
                            rep = chr(val)
                    if rep:
                        dec.append(rep)
                        nstarts.append(starts[i])
                        nends.append(ends[semi])
                        i = semi + 1
                        changed = True
                        continue
            dec.append(chars[i])
            nstarts.append(starts[i])
            nends.append(ends[i])
            i += 1
        chars, starts, ends = dec, nstarts, nends
        if not changed:
            break
    decoded = "".join(chars)
    out: list[str] = []
    last = 0
    for m in _PII_PATH_RE.finditer(decoded):
        if m.start() == m.end():
            continue
        os_ = starts[m.start()]
        oe = ends[m.end() - 1]
        out.append(s[last:os_])
        out.append("/<user-dir>")
        last = oe
    out.append(s[last:])
    return "".join(out)


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)


def _reject_special_or_symlink(path: Path | str) -> Path:
    raw = os.fspath(path)
    if not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise ValueError(f"refusing invalid path: {path!r}")
    path = Path(raw)
    if ".." in raw.replace("\\", "/").split("/") or ".." in path.parts:
        raise ValueError(f"refusing parent traversal in path: {_scrub_pii(str(path))}")
    collapsed = "/" + raw.lstrip("/") if raw.startswith("/") else raw
    abs_norm = os.path.normpath(os.path.abspath(collapsed))
    real_norm = os.path.normpath(os.path.realpath(abs_norm))
    for cand in (raw, abs_norm, real_norm):
        if any(cand == p.rstrip("/") or cand.startswith(p) for p in FORBIDDEN_PREFIXES):
            raise ValueError(f"refusing special device/proc/sys path: {_scrub_pii(str(path))}")
    cur = Path(abs_norm)
    for node in (cur, *cur.parents):
        try:
            st = os.lstat(node)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"refusing non-directory ancestor: {_scrub_pii(str(node))}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink: {_scrub_pii(str(node))}")
        if node != cur and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor: {_scrub_pii(str(node))}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"refusing special file: {_scrub_pii(str(node))}")
    return path


def _read_regular_bytes(path: Path, max_bytes: int = MAX_JSON_BYTES) -> bytes:
    _reject_special_or_symlink(path)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {_scrub_pii(str(path))}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"file has no read permission bits: {_scrub_pii(str(path))}")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds size cap ({st.st_size} > {max_bytes}): {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ValueError(f"file exceeded size cap while reading: {path}")
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)



def _read_regular_prefix(path: Path, max_bytes: int = 4096) -> bytes:
    _reject_special_or_symlink(path)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {_scrub_pii(str(path))}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"file has no read permission bits: {_scrub_pii(str(path))}")
        chunks: list[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            buf = os.read(fd, remaining)
            if not buf:
                break
            chunks.append(buf)
            remaining -= len(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _load_json_safe(path: Path) -> dict[str, Any]:
    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key in {path}: {k!r}")
            out[k] = v
        return out

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"non-finite JSON constant in {path}: {tok!r}")

    data = json.loads(
        _read_regular_bytes(path).decode("utf-8"),
        object_pairs_hook=_no_dups,
        parse_constant=_reject_const,
    )
    if not isinstance(data, dict):
        raise ValueError(f"expected JSON object in {path}")
    return data


def _list_tracked_source_files(repo_root: Path) -> list[Path]:
    cp = subprocess.run(
        ["git", "-C", str(repo_root), "ls-files"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if cp.returncode == 0 and cp.stdout.strip():
        rel_paths = [ln.strip() for ln in cp.stdout.splitlines() if ln.strip()]
    elif not (repo_root / ".git").exists():
        skip_dirs = {".git", "vendor", "third_party", "target", "work", "build", "out", "results", "__pycache__"}
        rel_paths = []
        for dirpath, dirnames, filenames in os.walk(repo_root, followlinks=False):
            dirnames[:] = sorted(
                d for d in dirnames
                if d not in skip_dirs and not (Path(dirpath) / d).is_symlink()
            )
            for fname in sorted(filenames):
                p = Path(dirpath) / fname
                if not p.is_symlink():
                    rel_paths.append(p.relative_to(repo_root).as_posix())
    else:
        raise RuntimeError(f"git ls-files failed: {cp.stderr.strip()}")
    out: list[Path] = []
    for rel in rel_paths:
        parts = Path(rel).parts
        if any(rel.startswith(pfx) for pfx in EXCLUDED_PREFIXES) or "vendor" in parts or "third_party" in parts:
            continue
        p = repo_root / rel
        if p.suffix.lower() in SOURCE_EXTS and p.is_file() and not p.is_symlink():
            out.append(p)
    return out


def audit_spdx_headers(repo_root: Path) -> dict[str, Any]:
    files = _list_tracked_source_files(repo_root)
    missing: list[str] = []
    covered = 0
    for p in files:
        try:
            raw = _read_regular_prefix(p, max_bytes=4096)
            head = raw.decode("utf-8", errors="replace").splitlines()[:10]
        except Exception:
            missing.append(str(p.relative_to(repo_root)))
            continue
        if any("SPDX-License-Identifier:" in ln for ln in head):
            covered += 1
        else:
            missing.append(str(p.relative_to(repo_root)))
    return {
        "total_source_files": len(files),
        "covered": covered,
        "missing_count": len(missing),
        "missing_sample": missing[:20],
    }


def check_exit1_corpus(repo_root: Path) -> dict[str, Any]:
    cc_path = repo_root / "compat" / "apps" / "compat_center.json"
    if not cc_path.exists():
        return {
            "exit": 1,
            "name": "corpus_ten_green_apps",
            "passed": False,
            "detail": "missing compat/apps/compat_center.json",
        }
    data = _load_json_safe(cc_path)
    apps = data.get("apps")
    if not isinstance(apps, list):
        return {
            "exit": 1,
            "name": "corpus_ten_green_apps",
            "passed": False,
            "detail": "compat_center.json missing 'apps' list",
        }
    green = [a for a in apps if isinstance(a, dict) and str(a.get("status", "")).lower() == "works"]
    list_candidates = [
        repo_root / "docs" / "compat" / "COMPATIBILITY_LIST.md",
        repo_root / "docs" / "appdb" / "COMPATIBILITY_LIST.md",
        repo_root / "compat" / "apps" / "compat_center.json",
    ]
    published = [str(p.relative_to(repo_root)) for p in list_candidates if p.is_file() and not p.is_symlink()]
    ok = len(green) >= 10 and bool(published)
    return {
        "exit": 1,
        "name": "corpus_ten_green_apps",
        "passed": ok,
        "detail": f"{len(green)}/{len(apps)} corpus apps green (>= 10 required); published={', '.join(published)}",
    }


def check_exit2_demo(
    repo_root: Path,
    demo_evidence: Path | None,
    *,
    dry_run: bool,
) -> dict[str, Any]:
    if demo_evidence is None:
        if dry_run:
            return {
                "exit": 2,
                "name": "public_demo_recorded_run",
                "passed": True,
                "detail": "dry-run schema check OK (live mode requires --demo-evidence JSON with recorded boot + demo apps run)",
            }
        return {
            "exit": 2,
            "name": "public_demo_recorded_run",
            "passed": False,
            "detail": "missing --demo-evidence JSON (fail-closed: recorded public demo boot + demo apps run required)",
        }

    ev = _load_json_safe(demo_evidence)
    if ev.get("schema") != "wcos-phase6-demo-evidence-v1":
        return {
            "exit": 2,
            "name": "public_demo_recorded_run",
            "passed": False,
            "detail": f"unexpected demo evidence schema: {ev.get('schema')!r}",
        }
    boot_ok = ev.get("boot_passed") is True
    accel = str(ev.get("qemu_accel", "")).lower()
    accel_ok = accel in {"kvm", "bare-metal"}
    passed_apps = int(ev.get("demo_apps_passed", 0))
    failed_apps = int(ev.get("demo_apps_failed", 1))
    recording = str(ev.get("recorded_artifact", "")).strip()
    ok = boot_ok and accel_ok and passed_apps >= 1 and failed_apps == 0 and bool(recording)
    return {
        "exit": 2,
        "name": "public_demo_recorded_run",
        "passed": ok,
        "detail": (
            f"boot_passed={boot_ok}, accel={accel!r}, demo_apps_passed={passed_apps}, "
            f"demo_apps_failed={failed_apps}, recorded_artifact={bool(recording)}"
        ),
    }


def check_exit3_contributing_spdx(
    repo_root: Path,
    *,
    dry_run: bool,
    strict_spdx: bool,
) -> dict[str, Any]:
    contrib = repo_root / "CONTRIBUTING.md"
    contrib_ok = contrib.is_file() and not contrib.is_symlink() and contrib.stat().st_size > 0
    licenses_dir = repo_root / "LICENSES"
    mpl_files = (
        sorted(p.name for p in licenses_dir.glob("MPL-2.0*") if p.is_file() and not p.is_symlink())
        if licenses_dir.is_dir() and not licenses_dir.is_symlink()
        else []
    )
    licenses_ok = bool(mpl_files)
    audit = audit_spdx_headers(repo_root)
    spdx_ok = audit["missing_count"] == 0

    if dry_run:
        ok = contrib_ok and (spdx_ok if strict_spdx else True)
    else:
        ok = contrib_ok and licenses_ok and (spdx_ok if strict_spdx else True)

    return {
        "exit": 3,
        "name": "contributing_licenses_spdx",
        "passed": ok,
        "detail": (
            f"CONTRIBUTING.md={'ok' if contrib_ok else 'missing'}, "
            f"LICENSES/MPL-2.0={'ok (' + ','.join(mpl_files) + ')' if licenses_ok else 'missing'}, "
            f"spdx={audit['covered']}/{audit['total_source_files']} "
            f"(missing={audit['missing_count']})"
        ),
        "spdx_audit": audit,
    }



_UNREDACTED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("windows_user_path", re.compile(r"[A-Za-z]:[\\/]Users[\\/][^\\/\s\"]+", re.IGNORECASE)),
    ("unix_home_path", re.compile(r"(?<![A-Za-z0-9._-])/(?:home|Users)/[A-Za-z0-9._-]+")),
    ("email_address", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("ipv4_address", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")),
)
_PII_KEY_NAMES = frozenset({"email", "ip", "ip_address", "username", "real_name", "home_dir", "hostname"})
_REDACTED_SENTINELS = frozenset({"", "[redacted]", "<redacted>", "redacted", "anonymous", "anon"})


def _find_unredacted_feedback_markers(obj: Any, path: str = "$") -> list[str]:
    findings: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_lower = str(k).strip().lower()
            child_path = f"{path}.{k}"
            if key_lower in {"redacted", "anonymized"} and v is False:
                findings.append(f"{child_path}=false")
            elif key_lower in _PII_KEY_NAMES and isinstance(v, str):
                if v.strip().lower() not in _REDACTED_SENTINELS:
                    findings.append(f"raw_{key_lower}@{child_path}")
            findings.extend(_find_unredacted_feedback_markers(v, child_path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            findings.extend(_find_unredacted_feedback_markers(item, f"{path}[{idx}]"))
    elif isinstance(obj, str):
        for label, rx in _UNREDACTED_PATTERNS:
            if rx.search(obj):
                findings.append(f"{label}@{path}")
    return findings


def check_exit4_tester_feedback(
    repo_root: Path,
    feedback_evidence: Path | None,
    *,
    dry_run: bool,
) -> dict[str, Any]:
    guide_candidates = [
        repo_root / "installer" / "README.md",
        repo_root / "docs" / "security" / "LIVE_ISO_VERIFICATION.md",
    ]
    guides = [str(p.relative_to(repo_root)) for p in guide_candidates if p.is_file() and not p.is_symlink()]
    guides_ok = bool(guides)

    if feedback_evidence is None:
        if dry_run:
            return {
                "exit": 4,
                "name": "outside_tester_guide_and_feedback",
                "passed": guides_ok,
                "detail": (
                    f"dry-run guide check OK ({', '.join(guides)}); live mode requires "
                    "--feedback-evidence (wcos-compat-feedback-triage-v1 or verified tester feedback)"
                ),
            }
        return {
            "exit": 4,
            "name": "outside_tester_guide_and_feedback",
            "passed": False,
            "detail": (
                f"guides={', '.join(guides) or 'missing'}; missing --feedback-evidence "
                "(fail-closed: recorded outside-tester feedback required)"
            ),
        }

    try:
        ev = _load_json_safe(feedback_evidence)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {
            "exit": 4,
            "name": "outside_tester_guide_and_feedback",
            "passed": False,
            "detail": f"invalid --feedback-evidence file (fail-closed): {_scrub_pii(str(exc))}",
        }

    schema = ev.get("schema")
    if schema == "wcos-compat-feedback-triage-v1":
        unredacted = _find_unredacted_feedback_markers(ev)
        if unredacted:
            return {
                "exit": 4,
                "name": "outside_tester_guide_and_feedback",
                "passed": False,
                "detail": (
                    "unredacted feedback evidence rejected (fail-closed): "
                    + ", ".join(unredacted[:5])
                ),
            }
        raw_counts = ev.get("counts", {})
        if not isinstance(raw_counts, dict):
            return {
                "exit": 4,
                "name": "outside_tester_guide_and_feedback",
                "passed": False,
                "detail": "invalid --feedback-evidence counts object (fail-closed)",
            }
        counts = raw_counts
        raw_total = ev.get("total_reports", counts.get("total", 0))
        raw_reg = counts.get("new_regression", ev.get("new_regression", 0))
        raw_conf = counts.get("confirmed_works", ev.get("confirmed_works", 0))
        if (
            any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in (raw_total, raw_reg, raw_conf))
        ):
            return {
                "exit": 4,
                "name": "outside_tester_guide_and_feedback",
                "passed": False,
                "detail": "incomplete or non-integer --feedback-evidence counts (fail-closed)",
            }
        total, regressions, confirmed = raw_total, raw_reg, raw_conf
        desktop_ok = ev.get("outside_tester_desktop_reached") is True
        ok = guides_ok and total >= 1 and confirmed >= 1 and regressions == 0 and desktop_ok
        return {
            "exit": 4,
            "name": "outside_tester_guide_and_feedback",
            "passed": ok,
            "detail": (
                f"guides={len(guides)}, total_reports={total}, confirmed_works={confirmed}, "
                f"new_regression={regressions}, desktop_reached={desktop_ok}"
            ),
        }

    return {
        "exit": 4,
        "name": "outside_tester_guide_and_feedback",
        "passed": False,
        "detail": f"unexpected feedback evidence schema: {schema!r}",
    }


def evaluate_phase6(
    repo_root: Path,
    *,
    dry_run: bool = False,
    demo_evidence: Path | None = None,
    feedback_evidence: Path | None = None,
    strict_spdx: bool = False,
) -> dict[str, Any]:
    exits = [
        check_exit1_corpus(repo_root),
        check_exit2_demo(repo_root, demo_evidence, dry_run=dry_run),
        check_exit3_contributing_spdx(repo_root, dry_run=dry_run, strict_spdx=strict_spdx),
        check_exit4_tester_feedback(repo_root, feedback_evidence, dry_run=dry_run),
    ]
    passed_count = sum(1 for e in exits if e["passed"])
    return {
        "schema": "wcos-phase6-exits-report-v1",
        "mode": "dry-run" if dry_run else "live",
        "passed": passed_count == len(exits),
        "passed_count": passed_count,
        "total_exits": len(exits),
        "exits": exits,
    }


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Verify Phase 6 exit criteria (Exits 1-4).")
    ap.add_argument("--repo-root", type=str, default=str(REPO_ROOT), help="Repository root path")
    ap.add_argument("--dry-run", action="store_true", help="Run dry-run readiness & schema verification")
    ap.add_argument("--demo-evidence", type=str, default=None, help="Path to wcos-phase6-demo-evidence-v1 JSON")
    ap.add_argument(
        "--feedback-evidence",
        type=str,
        default=None,
        help="Path to wcos-compat-feedback-triage-v1 JSON",
    )
    ap.add_argument("--strict-spdx", action="store_true", help="Fail closed on Exit 3 if any tracked source file lacks SPDX")
    ap.add_argument("--json", action="store_true", dest="as_json", help="Print JSON report")
    args = ap.parse_args(argv)

    try:
        repo_root = _reject_special_or_symlink(args.repo_root)
        demo_ev = _reject_special_or_symlink(args.demo_evidence) if args.demo_evidence is not None else None
        fb_ev = _reject_special_or_symlink(args.feedback_evidence) if args.feedback_evidence is not None else None
        rep = evaluate_phase6(
            repo_root.resolve(),
            dry_run=args.dry_run,
            demo_evidence=demo_ev,
            feedback_evidence=fb_ev,
            strict_spdx=args.strict_spdx,
        )
    except Exception as exc:
        print(f"PHASE6-EXITS: ERROR - {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(rep, indent=2, sort_keys=True, allow_nan=False))
    else:
        for e in rep["exits"]:
            status = "PASS" if e["passed"] else "FAIL"
            print(f"  Exit {e['exit']} ({e['name']}): {status} - {e['detail']}")
        tag = "PHASE6-EXITS-1-4-DRYRUN" if args.dry_run else "PHASE6-EXITS-1-4"
        verdict = "PASS" if rep["passed"] else "FAIL"
        print(f"{tag}: {verdict} ({rep['passed_count']}/{rep['total_exits']} exits)")
    return 0 if rep["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
