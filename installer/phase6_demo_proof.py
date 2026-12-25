#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 Exit 2 public demo boot + demo-apps evidence builder & verifier.

Offline, zero-network-import, fail-closed parser that turns recorded KVM boot
and Wine demo-app serial logs into a verified `wcos-phase6-demo-evidence-v1`
JSON record compatible with `testing/phase6/check_phase6_exits.py --demo-evidence`
and `compat/apps/demo_smoke_plan.py`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import stat
import sys
import tempfile
from typing import Any

SCHEMA_VERSION = "wcos-phase6-demo-evidence-v1"
REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_COMPAT_CENTER = REPO_ROOT / "compat" / "apps" / "compat_center.json"
FORBIDDEN_PREFIXES = ("/dev/", "/proc/", "/sys/")
MAX_LOG_BYTES = 16 * 1024 * 1024

RE_APP = re.compile(r"^PHASE6-DEMO-APP\s+(\S+)\s+(PASS|FAIL)\s+(\d+)ms\s*$")
RE_SUMMARY = re.compile(r"^PHASE6-DEMO-SUMMARY:\s+passed=(\d+)\s+failed=(\d+)\s*$")
RE_DONE = re.compile(r"^PHASE6-DEMO-DONE:\s+rc=(\d+)\s*$")
RE_GUEST = re.compile(r"^PHASE6-DEMO-GUEST:\s+uname=(\S+)\s+uid=(\d+)\s+wine=(.+?)\s*$")


def _strict_json_loads(raw: str, label: str) -> Any:
    def _no_dup(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"{label}: duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"{label}: non-standard JSON constant {tok!r}")

    return json.loads(raw, object_pairs_hook=_no_dup, parse_constant=_reject_const)


def _reject_unsafe_path(path: pathlib.Path, label: str) -> None:
    raw = str(path)
    if not raw.strip() or "\x00" in raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"{label}: empty, NUL, or control-character path refused")
    if ".." in path.parts:
        raise ValueError(f"{label}: refusing path traversal {path}")
    if path.is_symlink():
        raise ValueError(f"{label}: refusing symlink {path}")
    for ancestor in path.parents:
        if ancestor == pathlib.Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise ValueError(f"{label}: refusing symlinked ancestor {ancestor}")
    for candidate in (raw, str(path.resolve(strict=False))):
        if any(candidate == p.rstrip("/") or candidate.startswith(p) for p in FORBIDDEN_PREFIXES):
            raise ValueError(f"{label}: refusing system path {path}")


def _read_regular_bytes(path: pathlib.Path, label: str, max_bytes: int = MAX_LOG_BYTES) -> bytes:
    _reject_unsafe_path(path, label)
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
            raise ValueError(f"{label}: not a regular file: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: exceeds {max_bytes} byte cap: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ValueError(f"{label}: exceeded {max_bytes} byte cap while reading: {path}")
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _atomic_write_json(dest: pathlib.Path, payload: dict[str, Any], mode: int = 0o600) -> None:
    _reject_unsafe_path(dest, "output")
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".phase6-demo-", suffix=".tmp", dir=str(dest.parent))
    tmp_path = pathlib.Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp_path), str(dest))
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _load_works_ids(compat_center_path: pathlib.Path) -> set[str]:
    raw = _read_regular_bytes(compat_center_path, "compat_center", max_bytes=4 * 1024 * 1024)
    data = _strict_json_loads(raw.decode("utf-8"), "compat_center")
    apps = data.get("apps")
    if not isinstance(apps, list):
        raise ValueError("compat_center.json missing 'apps' list")
    return {
        str(a["id"])
        for a in apps
        if isinstance(a, dict)
        and isinstance(a.get("id"), str)
        and str(a.get("status", "")).lower() == "works"
    }


def parse_demo_logs(
    *,
    iso_log_path: pathlib.Path,
    wine_log_path: pathlib.Path,
    meta_path: pathlib.Path,
    compat_center_path: pathlib.Path = DEFAULT_COMPAT_CENTER,
    qemu_accel: str = "kvm",
    recorded_artifact_label: str = "wine-demo-kvm.log",
) -> dict[str, Any]:
    """Parse recorded KVM boot + demo-app logs and emit wcos-phase6-demo-evidence-v1."""
    accel = qemu_accel.strip().lower()
    if accel not in {"kvm", "bare-metal"}:
        raise ValueError(f"unsupported qemu_accel: {qemu_accel!r}")
    if (
        not isinstance(recorded_artifact_label, str)
        or not recorded_artifact_label.strip()
        or len(recorded_artifact_label) > 256
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in recorded_artifact_label)
        or "/" in recorded_artifact_label
        or "\\" in recorded_artifact_label
        or ".." in recorded_artifact_label
    ):
        raise ValueError(f"unsafe recorded_artifact_label: {recorded_artifact_label!r}")

    iso_bytes = _read_regular_bytes(iso_log_path, "iso_log")
    wine_bytes = _read_regular_bytes(wine_log_path, "wine_log")
    meta_bytes = _read_regular_bytes(meta_path, "run_meta", max_bytes=1024 * 1024)

    meta = _strict_json_loads(meta_bytes.decode("utf-8"), "run_meta")
    if not isinstance(meta, dict):
        raise ValueError("run_meta must be a JSON object")

    iso_text = iso_bytes.decode("utf-8", errors="replace").replace("\r", "")
    wine_text = wine_bytes.decode("utf-8", errors="replace").replace("\r", "")

    def _meta_int(key: str, default: int) -> int:
        val = meta.get(key, default)
        if isinstance(val, bool) or not isinstance(val, int):
            raise ValueError(f"run_meta field {key!r} must be an integer")
        return val

    iso_boot_rc = _meta_int("iso_boot_rc", 1)
    wine_boot_rc = _meta_int("wine_boot_rc", 1)
    iso_boot_ms = _meta_int("iso_boot_ms", 0)
    wine_boot_ms = _meta_int("wine_boot_ms", 0)
    iso_boot_ok = ("WCOS-BOOT-OK" in iso_text) and iso_boot_rc == 0
    offline_ok = "PHASE6-DEMO-NET: PASS offline loopback-only" in wine_text
    wineboot_ok = "PHASE6-DEMO-WINEBOOT: PASS" in wine_text

    guest_uname = ""
    guest_uid = -1
    wine_version = ""
    done_rc: int | None = None
    summary_passed: int | None = None
    summary_failed: int | None = None
    app_rows: list[dict[str, Any]] = []

    for line in wine_text.splitlines():
        s = line.strip()
        m_guest = RE_GUEST.match(s)
        if m_guest:
            guest_uname = m_guest.group(1)
            guest_uid = int(m_guest.group(2))
            wine_version = m_guest.group(3)
            continue
        m_app = RE_APP.match(s)
        if m_app:
            app_rows.append(
                {
                    "id": m_app.group(1),
                    "passed": m_app.group(2) == "PASS",
                    "elapsed_ms": int(m_app.group(3)),
                }
            )
            continue
        m_sum = RE_SUMMARY.match(s)
        if m_sum:
            summary_passed = int(m_sum.group(1))
            summary_failed = int(m_sum.group(2))
            continue
        m_done = RE_DONE.match(s)
        if m_done:
            done_rc = int(m_done.group(1))

    works_ids = _load_works_ids(compat_center_path)
    unknown_ids = [r["id"] for r in app_rows if r["id"] not in works_ids]
    if unknown_ids:
        raise ValueError(f"demo apps not verified Works in compat_center.json: {', '.join(unknown_ids)}")

    passed_count = sum(1 for r in app_rows if r["passed"])
    failed_count = sum(1 for r in app_rows if not r["passed"])

    if summary_passed is not None and summary_passed != passed_count:
        raise ValueError(f"summary passed mismatch: {summary_passed} != {passed_count}")
    if summary_failed is not None and summary_failed != failed_count:
        raise ValueError(f"summary failed mismatch: {summary_failed} != {failed_count}")

    wine_boot_ok = (
        wine_boot_rc == 0
        and done_rc == 0
        and guest_uid > 0
        and offline_ok
        and wineboot_ok
    )
    boot_passed = iso_boot_ok and wine_boot_ok

    return {
        "schema": SCHEMA_VERSION,
        "boot_passed": boot_passed,
        "qemu_accel": accel,
        "offline_only": offline_ok,
        "non_root_uid": guest_uid,
        "kernel_version": str(meta.get("kernel_version", "")),
        "guest_uname": guest_uname,
        "wine_version": wine_version,
        "live_iso_sha256": str(meta.get("iso_sha256", "")),
        "live_iso_boot_passed": iso_boot_ok,
        "live_iso_boot_ms": iso_boot_ms,
        "bzimage_sha256": str(meta.get("bzimage_sha256", "")),
        "wine_demo_boot_passed": wine_boot_ok,
        "wine_demo_boot_ms": wine_boot_ms,
        "demo_apps_passed": passed_count,
        "demo_apps_failed": failed_count,
        "demo_apps": app_rows,
        "recorded_artifact": recorded_artifact_label,
        "recorded_artifacts": {
            "live_iso_boot_log": {
                "filename": iso_log_path.name,
                "sha256": hashlib.sha256(iso_bytes).hexdigest(),
                "bytes": len(iso_bytes),
            },
            "wine_demo_kvm_log": {
                "filename": wine_log_path.name,
                "sha256": hashlib.sha256(wine_bytes).hexdigest(),
                "bytes": len(wine_bytes),
            },
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build & verify Phase 6 Exit 2 KVM demo evidence JSON.")
    ap.add_argument("--iso-log", type=pathlib.Path, required=True, help="Recorded Live ISO UEFI+KVM boot log")
    ap.add_argument("--wine-log", type=pathlib.Path, required=True, help="Recorded WCOS Wine demo-apps KVM log")
    ap.add_argument("--meta", type=pathlib.Path, required=True, help="Run metadata JSON (run-meta.json)")
    ap.add_argument("--compat-center", type=pathlib.Path, default=DEFAULT_COMPAT_CENTER)
    ap.add_argument("--accel", default="kvm", choices=("kvm", "bare-metal"))
    ap.add_argument("--artifact-label", default="wine-demo-kvm.log")
    ap.add_argument("--out", type=pathlib.Path, required=True, help="Destination JSON path (written 0600)")
    args = ap.parse_args(argv)

    try:
        evidence = parse_demo_logs(
            iso_log_path=args.iso_log,
            wine_log_path=args.wine_log,
            meta_path=args.meta,
            compat_center_path=args.compat_center,
            qemu_accel=args.accel,
            recorded_artifact_label=args.artifact_label,
        )
        _atomic_write_json(args.out, evidence, mode=0o600)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"PHASE6-DEMO-EVIDENCE: ERROR - {exc}", file=sys.stderr)
        return 2

    ok = (
        evidence["boot_passed"] is True
        and evidence["demo_apps_passed"] >= 1
        and evidence["demo_apps_failed"] == 0
    )
    verdict = "PASS" if ok else "FAIL"
    print(
        f"PHASE6-DEMO-EVIDENCE: {verdict} "
        f"(accel={evidence['qemu_accel']}, iso_ms={evidence['live_iso_boot_ms']}, "
        f"wine_ms={evidence['wine_demo_boot_ms']}, "
        f"apps={evidence['demo_apps_passed']}/{evidence['demo_apps_passed'] + evidence['demo_apps_failed']})"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
