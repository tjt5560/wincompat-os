#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Consolidated Phase 7 exit-criteria checker (Exits 1-5, docs/roadmap/PHASE7_PLAN.md).

Offline, zero-network-import, fail-closed verifier supporting:
  --dry-run        Validate plan inventory parity (41 features + P7-DRV) and exit schemas
  --strict-spdx    Fail closed on Exit 5 if any tracked first-party source file lacks SPDX header
  --plan PATH      Override path to PHASE7_PLAN.md (regular non-symlink file <= 1 MiB)
  --json           Emit structured JSON report
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import os
import tempfile
import json
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PLAN = REPO_ROOT / "docs" / "roadmap" / "PHASE7_PLAN.md"
MAX_FILE_BYTES = 1024 * 1024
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

TIER_RANGES: dict[int, tuple[int, int]] = {
    1: (1, 11),
    2: (12, 32),
    3: (33, 41),
}
EXPECTED_FEATURE_IDS = [f"P7-{i:02d}" for i in range(1, 42)]
VALID_OWNERS = {"Shell", "Compat", "Security", "Kernel"}
VALID_EFFORTS = {"S", "M", "L"}
VALID_STATUSES = {"PLANNED", "IN_PROGRESS", "VERIFIED"}
REQUIRED_DRV_SUBSYSTEMS = (
    "GPUs",
    "Wi-Fi",
    "Bluetooth",
    "Ethernet",
    "Storage & Buses",
    "Audio",
    "Input & Gaming",
    "Webcams",
    "Printers",
    "ACPI, Power & Suspend",
)

FEATURE_ROW_RE = re.compile(r"^\|\s*`(P7-\d{2})`\s*\|(.+)\|$")
DRV_ROW_RE = re.compile(r"^\|\s*`(P7-DRV)`\s*\|(.+)\|$")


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


def _read_regular_prefix(path: Path, max_bytes: int = 4096) -> str:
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
        return b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        os.close(fd)


def _read_regular_text(path: Path, max_bytes: int = MAX_FILE_BYTES) -> str:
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
            raise ValueError(f"refusing non-regular file: {_scrub_pii(str(path))}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"file has no read permission bits: {_scrub_pii(str(path))}")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} byte cap: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ValueError(f"file exceeds {max_bytes} byte cap: {path}")
            chunks.append(buf)
        return b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)


def _split_md_cells(rest: str) -> list[str]:
    # Split on unescaped pipe characters.
    cells = re.split(r"(?<!\\)\|", rest)
    return [c.strip() for c in cells]


def parse_phase7_plan(plan_path: Path) -> dict[str, Any]:
    text = _read_regular_text(plan_path)
    features: dict[str, dict[str, Any]] = {}
    duplicates: list[str] = []
    drv_entry: dict[str, Any] | None = None
    current_tier: int | None = None

    for line in text.splitlines():
        s = line.strip()
        if s.startswith("## Tier 1"):
            current_tier = 1
            continue
        if s.startswith("## Tier 2"):
            current_tier = 2
            continue
        if s.startswith("## Tier 3"):
            current_tier = 3
            continue
        if s.startswith("## ") and not s.startswith("## Tier "):
            current_tier = None

        m_drv = DRV_ROW_RE.match(s)
        if m_drv:
            cells = _split_md_cells(m_drv.group(2))
            if len(cells) >= 6:
                owner_primary = cells[1].split("(")[0].strip()
                drv_entry = {
                    "id": "P7-DRV",
                    "track": cells[0],
                    "owner": owner_primary,
                    "effort": cells[2],
                    "dependencies": cells[3],
                    "deliverables": cells[4],
                    "status": cells[5],
                }
            continue

        m_feat = FEATURE_ROW_RE.match(s)
        if m_feat:
            fid = m_feat.group(1)
            cells = _split_md_cells(m_feat.group(2))
            if fid in features:
                duplicates.append(fid)
            if len(cells) >= 9:
                features[fid] = {
                    "id": fid,
                    "tier": current_tier,
                    "name": cells[0],
                    "category": cells[1],
                    "owner": cells[2],
                    "supporting": cells[3],
                    "impact": cells[4],
                    "effort": cells[5],
                    "dependencies": cells[6],
                    "design": cells[7],
                    "status": cells[8],
                }

    missing_subsystems = [
        sub for sub in REQUIRED_DRV_SUBSYSTEMS if f"| {sub} |" not in text
    ]

    return {
        "features": features,
        "duplicates": duplicates,
        "drv": drv_entry,
        "missing_subsystems": missing_subsystems,
    }


def check_repo_spdx(repo_root: Path) -> tuple[int, int, list[str]]:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "ls-files"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0 and proc.stdout.strip():
        rel_paths = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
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
        raise RuntimeError(f"git ls-files failed: {proc.stderr.strip()}")
    covered = 0
    missing: list[str] = []
    for rel in rel_paths:
        parts = Path(rel).parts
        if not rel or any(rel.startswith(pref) for pref in EXCLUDED_PREFIXES) or "vendor" in parts or "third_party" in parts:
            continue
        p = repo_root / rel
        if p.suffix not in SOURCE_EXTS or not p.is_file() or p.is_symlink():
            continue
        head = "\n".join(_read_regular_prefix(p).splitlines()[:5])
        if "SPDX-License-Identifier:" in head:
            covered += 1
        else:
            missing.append(rel)
    total = covered + len(missing)
    return covered, total, missing


def evaluate_phase7_exits(
    plan_path: Path,
    *,
    repo_root: Path = REPO_ROOT,
    dry_run: bool = False,
    strict_spdx: bool = False,
) -> dict[str, Any]:
    parsed = parse_phase7_plan(plan_path)
    features: dict[str, dict[str, Any]] = parsed["features"]
    duplicates: list[str] = parsed["duplicates"]
    drv = parsed["drv"]
    missing_subsystems: list[str] = parsed["missing_subsystems"]

    missing_ids = [fid for fid in EXPECTED_FEATURE_IDS if fid not in features]
    extra_ids = sorted(fid for fid in features if fid not in EXPECTED_FEATURE_IDS)

    schema_errors: list[str] = []
    if duplicates:
        schema_errors.append(f"duplicate IDs: {duplicates}")
    if missing_ids:
        schema_errors.append(f"missing IDs: {missing_ids}")
    if extra_ids:
        schema_errors.append(f"unexpected IDs: {extra_ids}")
    if drv is None:
        schema_errors.append("missing P7-DRV row")
    else:
        if drv["owner"] not in VALID_OWNERS:
            schema_errors.append(f"P7-DRV invalid owner: {drv['owner']!r}")
        if drv["effort"] not in VALID_EFFORTS:
            schema_errors.append(f"P7-DRV invalid effort: {drv['effort']!r}")
        if drv["status"] not in VALID_STATUSES:
            schema_errors.append(f"P7-DRV invalid status: {drv['status']!r}")
    if missing_subsystems:
        schema_errors.append(f"missing P7-DRV subsystems: {missing_subsystems}")

    for tier, (lo, hi) in TIER_RANGES.items():
        for num in range(lo, hi + 1):
            fid = f"P7-{num:02d}"
            item = features.get(fid)
            if item is None:
                continue
            if item["tier"] != tier:
                schema_errors.append(f"{fid} expected Tier {tier}, got {item['tier']}")
            if item["owner"] not in VALID_OWNERS:
                schema_errors.append(f"{fid} invalid owner: {item['owner']!r}")
            if item["effort"] not in VALID_EFFORTS:
                schema_errors.append(f"{fid} invalid effort: {item['effort']!r}")
            if item["status"] not in VALID_STATUSES:
                schema_errors.append(f"{fid} invalid status: {item['status']!r}")

    exits: list[dict[str, Any]] = []

    # Exit 1: plan & inventory parity
    exits.append(
        {
            "number": 1,
            "id": "plan_and_inventory_parity",
            "passed": len(schema_errors) == 0,
            "detail": (
                f"41/41 features (11/21/9 across Tiers 1-3) + P7-DRV (10/10 subsystems) valid"
                if not schema_errors
                else "; ".join(schema_errors)
            ),
        }
    )

    # Exits 2, 3, 4: Tier 1, Tier 2, Tier 3 completion
    tier_exit_meta = {
        1: (2, "tier1_polish_and_privacy_indicators"),
        2: (3, "tier2_compat_security_and_reliability"),
        3: (4, "tier3_ecosystem_and_portability"),
    }
    for tier, (lo, hi) in TIER_RANGES.items():
        num, exit_id = tier_exit_meta[tier]
        tier_ids = [f"P7-{i:02d}" for i in range(lo, hi + 1)]
        verified = [fid for fid in tier_ids if features.get(fid, {}).get("status") == "VERIFIED"]
        in_prog = [fid for fid in tier_ids if features.get(fid, {}).get("status") == "IN_PROGRESS"]
        planned = [fid for fid in tier_ids if features.get(fid, {}).get("status") == "PLANNED"]
        if dry_run:
            passed = len(schema_errors) == 0
            detail = (
                f"dry-run schema OK (Tier {tier}: {len(verified)}/{len(tier_ids)} VERIFIED, "
                f"{len(in_prog)} IN_PROGRESS, {len(planned)} PLANNED)"
            )
        else:
            passed = len(schema_errors) == 0 and len(verified) == len(tier_ids)
            detail = (
                f"Tier {tier}: {len(verified)}/{len(tier_ids)} VERIFIED"
                if passed
                else f"Tier {tier}: {len(verified)}/{len(tier_ids)} VERIFIED "
                     f"({len(in_prog)} IN_PROGRESS, {len(planned)} PLANNED; fail-closed until all VERIFIED)"
            )
        exits.append({"number": num, "id": exit_id, "passed": passed, "detail": detail})

    # Exit 5: P7-DRV hardware driver matrix + strict SPDX
    spdx_covered = spdx_total = 0
    spdx_missing: list[str] = []
    if strict_spdx:
        spdx_covered, spdx_total, spdx_missing = check_repo_spdx(repo_root)

    matrix_doc = repo_root / "docs" / "kernel" / "HARDWARE_DRIVER_MATRIX.md"
    hw_dir = repo_root / "kernel" / "config" / "hardware"
    hw_frags = (
        sorted(p.name for p in hw_dir.iterdir() if p.is_file() and not p.is_symlink())
        if hw_dir.is_dir()
        else []
    )
    drv_status = drv["status"] if drv else "MISSING"
    spdx_ok = (not strict_spdx) or (len(spdx_missing) == 0)
    spdx_note = f"spdx={spdx_covered}/{spdx_total} (missing={len(spdx_missing)})" if strict_spdx else "spdx=not-requested"

    if dry_run:
        exit5_pass = len(schema_errors) == 0 and spdx_ok
        exit5_detail = (
            f"dry-run schema OK (P7-DRV={drv_status}, matrix_doc={matrix_doc.is_file()}, "
            f"hw_fragments={len(hw_frags)}, {spdx_note})"
        )
    else:
        exit5_pass = (
            len(schema_errors) == 0
            and drv_status == "VERIFIED"
            and matrix_doc.is_file()
            and len(hw_frags) > 0
            and spdx_ok
        )
        exit5_detail = (
            f"P7-DRV={drv_status}, matrix_doc={matrix_doc.is_file()}, hw_fragments={len(hw_frags)}, {spdx_note}"
            if exit5_pass
            else f"P7-DRV={drv_status}, matrix_doc={matrix_doc.is_file()}, hw_fragments={len(hw_frags)}, {spdx_note} "
                 "(fail-closed until P7-DRV=VERIFIED, driver matrix & fragments present, and SPDX clean)"
        )
    exits.append(
        {
            "number": 5,
            "id": "hardware_driver_matrix_and_spdx",
            "passed": exit5_pass,
            "detail": exit5_detail,
        }
    )

    passed_count = sum(1 for e in exits if e["passed"])
    return {
        "schema": "wcos-phase7-exits-v1",
        "dry_run": dry_run,
        "strict_spdx": strict_spdx,
        "passed": passed_count == len(exits),
        "passed_count": passed_count,
        "total_count": len(exits),
        "exits": exits,
    }



def _git_head_short(repo_root: Path) -> str:
    try:
        r = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    except OSError:
        pass
    return "unknown"


def _assert_writable_dir(path: Path, label: str = "directory") -> Path:
    p = _reject_special_or_symlink(path)
    target = p
    while not target.exists() and target != target.parent:
        target = target.parent
    try:
        st = os.lstat(target)
    except OSError as exc:
        raise ValueError(f"{label}: inaccessible directory ({_scrub_pii(str(target))})") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{label}: not a directory ({_scrub_pii(str(target))})")
    if (stat.S_IMODE(st.st_mode) & 0o222) == 0 or not os.access(target, os.W_OK):
        raise PermissionError(f"{label}: read-only directory ({_scrub_pii(str(target))})")
    try:
        vfs = os.statvfs(target)
    except OSError:
        vfs = None
    if vfs is not None and hasattr(os, "ST_RDONLY"):
        fl = getattr(vfs, "f_flag", None)
        if isinstance(fl, int) and (fl & os.ST_RDONLY):
            raise PermissionError(f"{label}: read-only filesystem ({_scrub_pii(str(target))})")
    return p


def write_evidence_bundle(
    dest: Path,
    report: dict,
    *,
    plan_path: Path,
    repo_root: Path = REPO_ROOT,
) -> Path:
    """Atomically write a wcos-phase7-exit-evidence-v1 JSON bundle, refusing symlinks."""
    dest = _reject_special_or_symlink(dest)
    try:
        st_existing = os.lstat(dest)
    except FileNotFoundError:
        st_existing = None
    if st_existing is not None and not stat.S_ISREG(st_existing.st_mode):
        raise ValueError(f"refusing non-regular evidence destination: {_scrub_pii(str(dest))}")
    _assert_writable_dir(dest.parent, label="evidence directory")
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        rel_plan = str(plan_path.resolve().relative_to(repo_root.resolve()))
    except ValueError:
        rel_plan = plan_path.name
    bundle = {
        "schema": "wcos-phase7-exit-evidence-v1",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_commit": _git_head_short(repo_root),
        "plan": rel_plan,
        "dry_run": report["dry_run"],
        "strict_spdx": report["strict_spdx"],
        "passed": report["passed"],
        "passed_count": report["passed_count"],
        "total_count": report["total_count"],
        "exits": report["exits"],
    }
    payload = json.dumps(bundle, indent=2, sort_keys=True, allow_nan=False) + "\n"
    _assert_writable_dir(dest.parent, label="evidence directory")
    fd, tmp_name = tempfile.mkstemp(prefix=".phase7-evidence-", suffix=".tmp", dir=str(dest.parent))
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, dest)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return dest


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Verify WCOS Phase 7 exit criteria (Exits 1-5).")
    ap.add_argument("--dry-run", action="store_true", help="Validate plan parity and exit schemas without requiring all features VERIFIED.")
    ap.add_argument("--strict-spdx", action="store_true", help="Verify 100%% SPDX header coverage on tracked first-party source files.")
    ap.add_argument("--plan", type=str, default=str(DEFAULT_PLAN), help="Path to PHASE7_PLAN.md.")
    ap.add_argument("--json", action="store_true", help="Output structured JSON report.")
    ap.add_argument("--write-evidence", type=str, default=None, help="Atomically write a wcos-phase7-exit-evidence-v1 JSON bundle to PATH (refuses symlinks).")
    args = ap.parse_args(argv)

    try:
        plan_path = _reject_special_or_symlink(args.plan)
        evidence_path = _reject_special_or_symlink(args.write_evidence) if args.write_evidence is not None else None
        report = evaluate_phase7_exits(
            plan_path,
            repo_root=REPO_ROOT,
            dry_run=args.dry_run,
            strict_spdx=args.strict_spdx,
        )
    except Exception as exc:
        if args.json:
            print(json.dumps({"schema": "wcos-phase7-exits-v1", "passed": False, "error": _scrub_pii(str(exc))}, allow_nan=False))
        else:
            print(f"PHASE7-EXITS-ERROR: {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2

    if evidence_path is not None:
        try:
            write_evidence_bundle(evidence_path, report, plan_path=plan_path, repo_root=REPO_ROOT)
        except Exception as exc:
            if args.json:
                print(json.dumps({"schema": "wcos-phase7-exits-v1", "passed": False, "error": _scrub_pii(str(exc))}, allow_nan=False))
            else:
                print(f"PHASE7-EXITS-ERROR: {_scrub_pii(str(exc))}", file=sys.stderr)
            return 2

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    else:
        for e in report["exits"]:
            tag = "PASS" if e["passed"] else "FAIL"
            print(f"  Exit {e['number']} ({e['id']}): {tag} - {e['detail']}")
        mode = "PHASE7-EXITS-1-5-DRYRUN" if args.dry_run else "PHASE7-EXITS-1-5"
        overall = "PASS" if report["passed"] else "FAIL"
        print(f"{mode}: {overall} ({report['passed_count']}/{report['total_count']} exits)")

    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
