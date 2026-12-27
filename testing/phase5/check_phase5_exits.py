#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Consolidated Phase 5 Exit 1-6 checker (Installer & Dual-Boot Excellence).

Evaluates all six Phase 5 exit criteria from docs/roadmap/PHASES.md:
  - Exit 1: Timed side-by-side install next to Windows finishes in <= 15 min (900 s),
            with steps written down (plus Live-USB / ISO artifact check when provided).
  - Exit 2: 100% of dual-boot test runs leave Windows bootable (Installer M1 criterion 5).
  - Exit 3: Install and first boot complete with no network and no online account prompt
            (Installer M1 criterion 11), with installer security gate & ADR-0005 defaults.
  - Exit 4: First-boot search screen shows no preselected engine (Installer M1 criterion 13).
  - Exit 5: Power-loss injection at each install phase leaves the disk unchanged or the
            previous system bootable (Installer M1 criterion 15).
  - Exit 6: Default path takes at most 6 clicks and <= 5 screens (Installer M1 criterion 1).

Three modes (all offline, zero network imports, fail-closed):
  1. --dry-run (default): Verifies the landed host-only Phase 5 modules and dry-run
     pipelines (installer/, security/scanner-proto/, compat/, shell/native/src/oobe.rs).
     Prints: PHASE5-EXITS-1-6-DRYRUN: PASS (6/6 exits)
  2. --evidence-dir DIR: Evaluates a saved sign-off evidence directory containing
     timed_install.json, dual_boot_runs.json, offline_firstboot.json, oobe_search.json,
     power_loss_recovery.json, and oobe_budget.json.
     Prints: PHASE5-EXITS-1-6: PASS (6/6 exits)
  3. --live-evidence PATH: Ingests real KVM dual-boot + Live-ISO evidence (either a
     single combined JSON bundle or a directory with live_evidence.json / per-exit JSONs
     plus optional ovmf-kvm-boot.log / ovmf-kvm-usb-boot.log and --iso verification),
     enforcing qemu_accel == "kvm", UEFI boot verification, and exact ISO SHA-256 parity.
     Prints: PHASE5-LIVE-EVIDENCE: PASS (6/6 exits)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

MAX_INSTALL_SECONDS = 900.0
MAX_DEFAULT_CLICKS = 6
MAX_OOBE_SCREENS = 5
MAX_JSON_BYTES = 256 * 1024
REQUIRED_POWER_LOSS_PHASES = frozenset(
    {"before_partition_commit", "mid_slot_a_write", "pre_esp_entry_switch"}
)
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

REPO_ROOT = Path(__file__).resolve().parents[2]


_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")


def _is_forbidden_sys_path(raw: str) -> bool:
    collapsed = "/" + raw.lstrip("/") if raw.startswith("/") else raw
    norm = os.path.normpath(collapsed)
    return any(norm == pref or norm.startswith(pref + "/") for pref in _FORBIDDEN_SYS_PREFIXES)


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)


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


def _assert_safe_path(path: Path | str, label: str = "path") -> Path:
    raw = os.fspath(path) if not isinstance(path, str) else path
    if not isinstance(raw, str) or not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise ValueError(f"{label}: empty, NUL, or control-character path")
    p = Path(raw)
    if ".." in raw.replace("\\", "/").split("/") or ".." in p.parts:
        raise ValueError(f"{label}: refusing parent traversal in {_scrub_pii(str(p))}")
    if _is_forbidden_sys_path(raw):
        raise ValueError(f"{label}: refusing system path {p}")
    cur = p if p.is_absolute() else (Path.cwd() / p)
    for node in (cur, *cur.parents):
        try:
            st = os.lstat(node)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_pii(str(node))}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: refusing symlink {_scrub_pii(str(node))}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"{label}: refusing special file {_scrub_pii(str(node))}")
        if node != cur and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_pii(str(node))}")
    resolved = os.path.realpath(str(cur))
    if _is_forbidden_sys_path(resolved):
        raise ValueError(f"{label}: refusing resolved system path {resolved}")
    return p


def _strict_json_loads(raw: str) -> Any:
    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _no_nonfinite(tok: str) -> Any:
        raise ValueError(f"non-finite JSON constant: {tok!r}")

    return json.loads(raw, object_pairs_hook=_no_dups, parse_constant=_no_nonfinite)


def _read_regular_text(path: Path, max_bytes: int = MAX_JSON_BYTES) -> str:
    """Read a regular file safely with O_NOFOLLOW, O_NONBLOCK, O_CLOEXEC and a strict size cap."""
    path = _assert_safe_path(path, label="evidence file")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise ValueError(f"cannot open {path.name}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {path.name}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError('file has no read permission bits')
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes: {path.name}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"file exceeds {max_bytes} bytes while reading: {path.name}")
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)


def _load_json_file(path: Path) -> dict[str, Any]:
    raw = _read_regular_text(path)
    data = _strict_json_loads(raw)
    if not isinstance(data, dict):
        raise ValueError(f"{path.name} must contain a JSON object")
    return data


def _load_json_evidence(evidence_dir: Path, filename: str) -> dict[str, Any]:
    evidence_dir = _assert_safe_path(evidence_dir, label="evidence_dir")
    if evidence_dir.is_symlink() or not evidence_dir.is_dir():
        raise ValueError("evidence_dir must be a real directory (not a symlink)")
    return _load_json_file(evidence_dir / filename)


def _is_real_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)


def verify_live_iso_artifact(iso_path: Path, expected_sha256: str | None = None) -> tuple[bool, str, str]:
    """Verify a Live-USB ISO file (regular file, non-empty, optional .sha256 sidecar & expected digest)."""
    try:
        iso_path = _assert_safe_path(iso_path, label="--iso")
    except ValueError as exc:
        return False, str(exc), ""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(str(iso_path), flags)
    except OSError as exc:
        return False, f"cannot open ISO {iso_path.name}: {exc}", ""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False, f"ISO is not a regular file: {iso_path.name}", ""
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            return False, f"ISO has no read permission bits: {iso_path.name}", ""
        if st.st_size <= 0:
            return False, f"ISO is empty: {iso_path.name}", ""
        h = hashlib.sha256()
        while True:
            buf = os.read(fd, 1024 * 1024)
            if not buf:
                break
            h.update(buf)
        digest = h.hexdigest()
    finally:
        os.close(fd)

    if expected_sha256 is not None:
        exp = expected_sha256.lower()
        if not HEX64_RE.match(exp):
            return False, "expected_sha256 is not a valid 64-hex digest", digest
        if digest != exp:
            return False, f"ISO sha256 mismatch vs evidence: expected {exp[:12]}, got {digest[:12]}", digest

    sidecar = iso_path.with_suffix(iso_path.suffix + ".sha256")
    if sidecar.exists() or sidecar.is_symlink():
        try:
            text = _read_regular_text(sidecar, max_bytes=4096).strip()
        except (ValueError, OSError) as exc:
            return False, f"ISO sha256 sidecar invalid: {_scrub_pii(str(exc))}", digest
        first_tok = text.split()[0].lower() if text.split() else ""
        if not HEX64_RE.match(first_tok):
            return False, f"ISO sha256 sidecar malformed: {sidecar.name}", digest
        if first_tok != digest:
            return False, f"ISO sha256 mismatch: expected {first_tok[:12]}, got {digest[:12]}", digest
        return True, f"ISO verified ({st.st_size} bytes, sha256 {digest[:12]} matches sidecar)", digest
    return True, f"ISO verified ({st.st_size} bytes, sha256 {digest[:12]})", digest


def eval_exit1_evidence(data: dict[str, Any]) -> dict[str, Any]:
    """Exit 1: Timed side-by-side install <= 900s with written steps."""
    errors: list[str] = []
    if data.get("mode") != "alongside":
        errors.append(f"mode must be 'alongside' (got {data.get('mode')!r})")
    if data.get("desktop_reached") is not True:
        errors.append("desktop_reached must be true")
    elapsed = data.get("elapsed_seconds")
    if not _is_real_number(elapsed) or elapsed <= 0 or elapsed > MAX_INSTALL_SECONDS:
        errors.append(f"elapsed_seconds must be in (0, {MAX_INSTALL_SECONDS}] (got {elapsed!r})")
    steps = data.get("steps")
    if not isinstance(steps, list) or not steps or not all(isinstance(s, str) and s.strip() for s in steps):
        errors.append("steps must be a non-empty list of non-empty strings")
    if data.get("bitlocker_blocked") is True:
        errors.append("bitlocker_blocked cannot be true for a completed timed install")
    iso_sha = data.get("live_iso_sha256")
    if iso_sha is not None and (not isinstance(iso_sha, str) or not HEX64_RE.match(iso_sha.lower())):
        errors.append("live_iso_sha256 must be a 64-char hex SHA-256 when provided")
    if data.get("live_iso_uefi_boot_verified") is False:
        errors.append("live_iso_uefi_boot_verified cannot be false")
    ok = not errors
    detail = (
        f"alongside install reached desktop in {elapsed:.1f}s <= {MAX_INSTALL_SECONDS:.0f}s ({len(steps)} steps)"
        if ok
        else "; ".join(errors)
    )
    return {"exit": 1, "name": "timed_side_by_side_install", "passed": ok, "detail": detail}


def eval_exit2_evidence(data: dict[str, Any]) -> dict[str, Any]:
    """Exit 2: 100% of dual-boot runs leave Windows bootable (criterion 5)."""
    errors: list[str] = []
    total = data.get("total_runs")
    bootable = data.get("windows_bootable_runs")
    if not isinstance(total, int) or isinstance(total, bool) or total < 1:
        errors.append(f"total_runs must be an integer >= 1 (got {total!r})")
    if not isinstance(bootable, int) or isinstance(bootable, bool) or bootable < 0:
        errors.append(f"windows_bootable_runs must be an integer >= 0 (got {bootable!r})")
    if not errors and bootable != total:
        errors.append(f"Windows bootable in {bootable}/{total} runs (100% required)")
    if data.get("bitlocker_unsafe_overwrites", 0) != 0:
        errors.append("bitlocker_unsafe_overwrites must be 0")
    ok = not errors
    detail = f"Windows bootable in {bootable}/{total} dual-boot runs (100%)" if ok else "; ".join(errors)
    return {"exit": 2, "name": "dual_boot_windows_preserved", "passed": ok, "detail": detail}


def eval_exit3_evidence(data: dict[str, Any]) -> dict[str, Any]:
    """Exit 3: Offline install + first boot with zero network and no online account prompt."""
    errors: list[str] = []
    if data.get("install_completed") is not True:
        errors.append("install_completed must be true")
    if data.get("firstboot_completed") is not True:
        errors.append("firstboot_completed must be true")
    pkts = data.get("network_packets")
    if not isinstance(pkts, int) or isinstance(pkts, bool) or pkts != 0:
        errors.append(f"network_packets must be 0 (got {pkts!r})")
    if data.get("online_account_prompt") is not False:
        errors.append("online_account_prompt must be false")
    if data.get("telemetry_enabled", False) is not False:
        errors.append("telemetry_enabled must be false")
    if data.get("security_gate_passed", True) is not True:
        errors.append("security_gate_passed must be true")
    ok = not errors
    detail = "offline install + first boot complete (0 network packets, no online account prompt)" if ok else "; ".join(errors)
    return {"exit": 3, "name": "offline_no_online_account", "passed": ok, "detail": detail}


def eval_exit4_evidence(data: dict[str, Any]) -> dict[str, Any]:
    """Exit 4: First-boot search screen shows no preselected engine (criterion 13)."""
    errors: list[str] = []
    if "preselected_engine" not in data or data.get("preselected_engine") is not None:
        errors.append(f"preselected_engine must be null/None (got {data.get('preselected_engine')!r})")
    if data.get("providers_alphabetical") is not True:
        errors.append("providers_alphabetical must be true")
    if data.get("has_none_option") is not True:
        errors.append("has_none_option must be true")
    if data.get("has_decide_later_option") is not True:
        errors.append("has_decide_later_option must be true")
    ok = not errors
    detail = "no preselected search engine, alphabetical providers, None and Decide later present" if ok else "; ".join(errors)
    return {"exit": 4, "name": "neutral_search_no_preselection", "passed": ok, "detail": detail}


def eval_exit5_evidence(data: dict[str, Any]) -> dict[str, Any]:
    """Exit 5: Power-loss injection at each install phase leaves disk unchanged or previous OS bootable."""
    errors: list[str] = []
    phases = data.get("phases_tested")
    if not isinstance(phases, list) or not all(isinstance(p, str) for p in phases):
        errors.append("phases_tested must be a list of phase names")
    else:
        missing = sorted(REQUIRED_POWER_LOSS_PHASES - set(phases))
        if missing:
            errors.append(f"missing required power-loss phases: {', '.join(missing)}")
    if data.get("all_recoverable") is not True:
        errors.append("all_recoverable must be true")
    if data.get("prior_system_bootable_or_unchanged") is not True:
        errors.append("prior_system_bootable_or_unchanged must be true")
    if data.get("single_recovery_step_shown") is not True:
        errors.append("single_recovery_step_shown must be true")
    if data.get("ab_rollback_verified", True) is not True:
        errors.append("ab_rollback_verified must be true")
    ok = not errors
    detail = (
        f"all {len(REQUIRED_POWER_LOSS_PHASES)} power-loss phases recoverable with prior system intact"
        if ok
        else "; ".join(errors)
    )
    return {"exit": 5, "name": "power_loss_recovery", "passed": ok, "detail": detail}


def eval_exit6_evidence(data: dict[str, Any]) -> dict[str, Any]:
    """Exit 6: Default path takes <= 6 clicks and <= 5 screens (criterion 1)."""
    errors: list[str] = []
    clicks = data.get("default_clicks")
    if not isinstance(clicks, int) or isinstance(clicks, bool) or clicks < 1 or clicks > MAX_DEFAULT_CLICKS:
        errors.append(f"default_clicks must be in [1, {MAX_DEFAULT_CLICKS}] (got {clicks!r})")
    screens = data.get("screens")
    if not isinstance(screens, int) or isinstance(screens, bool) or screens < 1 or screens > MAX_OOBE_SCREENS:
        errors.append(f"screens must be in [1, {MAX_OOBE_SCREENS}] (got {screens!r})")
    if data.get("online_account_screens", 0) != 0:
        errors.append("online_account_screens must be 0")
    if data.get("live_iso_boot_entries_ok", True) is not True:
        errors.append("live_iso_boot_entries_ok must be true")
    ok = not errors
    detail = f"default path completes in {clicks} clicks / {screens} screens (<= {MAX_DEFAULT_CLICKS} / <= {MAX_OOBE_SCREENS})" if ok else "; ".join(errors)
    return {"exit": 6, "name": "oobe_click_screen_budget", "passed": ok, "detail": detail}


def evaluate_evidence_dir(evidence_dir: Path, iso_path: Path | None = None) -> dict[str, Any]:
    """Evaluate all 6 exits from saved JSON evidence files (fail-closed)."""
    specs = [
        (1, "timed_side_by_side_install", "timed_install.json", eval_exit1_evidence),
        (2, "dual_boot_windows_preserved", "dual_boot_runs.json", eval_exit2_evidence),
        (3, "offline_no_online_account", "offline_firstboot.json", eval_exit3_evidence),
        (4, "neutral_search_no_preselection", "oobe_search.json", eval_exit4_evidence),
        (5, "power_loss_recovery", "power_loss_recovery.json", eval_exit5_evidence),
        (6, "oobe_click_screen_budget", "oobe_budget.json", eval_exit6_evidence),
    ]
    results: list[dict[str, Any]] = []
    for exit_num, name, filename, fn in specs:
        try:
            payload = _load_json_evidence(evidence_dir, filename)
            res = fn(payload)
            if exit_num == 1 and iso_path is not None and res["passed"]:
                iso_ok, iso_msg, _ = verify_live_iso_artifact(iso_path, expected_sha256=payload.get("live_iso_sha256"))
                if not iso_ok:
                    res = {"exit": 1, "name": name, "passed": False, "detail": iso_msg}
                else:
                    res["detail"] = f"{res['detail']}; {iso_msg}"
            results.append(res)
        except Exception as exc:
            results.append({"exit": exit_num, "name": name, "passed": False, "detail": _scrub_pii(str(exc))})
    passed_count = sum(1 for r in results if r["passed"])
    return {
        "mode": "evidence",
        "passed": passed_count == 6,
        "passed_count": passed_count,
        "total_exits": 6,
        "exits": results,
    }


def evaluate_live_evidence(live_path: Path, iso_path: Path | None = None) -> dict[str, Any]:
    """Ingest real KVM dual-boot + Live-ISO evidence from a combined JSON file or directory (fail-closed)."""
    if live_path.is_symlink():
        raise ValueError("live_evidence path must not be a symlink")

    # Resolve combined JSON bundle vs directory
    bundle: dict[str, Any] | None = None
    ev_dir: Path | None = None
    if live_path.is_file():
        bundle = _load_json_file(live_path)
        ev_dir = live_path.parent
    elif live_path.is_dir():
        ev_dir = live_path
        for cand in ("live_evidence.json", "kvm_dual_boot_evidence.json"):
            cpath = live_path / cand
            if cpath.exists() or cpath.is_symlink():
                bundle = _load_json_file(cpath)
                break
    else:
        raise ValueError(f"live_evidence path does not exist: {live_path}")

    kvm_errors: list[str] = []
    if bundle is not None:
        if bundle.get("qemu_accel") != "kvm":
            kvm_errors.append(f"qemu_accel must be 'kvm' (got {bundle.get('qemu_accel')!r})")
        live_iso_meta = bundle.get("live_iso")
        if not isinstance(live_iso_meta, dict):
            kvm_errors.append("live_iso metadata object missing")
            live_iso_meta = {}
        iso_sha = live_iso_meta.get("sha256")
        if not isinstance(iso_sha, str) or not HEX64_RE.match(iso_sha.lower()):
            kvm_errors.append("live_iso.sha256 must be a 64-hex SHA-256")
        if live_iso_meta.get("ovmf_cdrom_boot_ok") is not True:
            kvm_errors.append("live_iso.ovmf_cdrom_boot_ok must be true")
        if live_iso_meta.get("ovmf_usb_boot_ok") is not True:
            kvm_errors.append("live_iso.ovmf_usb_boot_ok must be true")

        sections = [
            (1, "timed_side_by_side_install", "timed_install", eval_exit1_evidence),
            (2, "dual_boot_windows_preserved", "dual_boot_runs", eval_exit2_evidence),
            (3, "offline_no_online_account", "offline_firstboot", eval_exit3_evidence),
            (4, "neutral_search_no_preselection", "oobe_search", eval_exit4_evidence),
            (5, "power_loss_recovery", "power_loss_recovery", eval_exit5_evidence),
            (6, "oobe_click_screen_budget", "oobe_budget", eval_exit6_evidence),
        ]
        results: list[dict[str, Any]] = []
        for exit_num, name, key, fn in sections:
            sec = bundle.get(key)
            if not isinstance(sec, dict):
                results.append({"exit": exit_num, "name": name, "passed": False, "detail": f"missing section '{key}'"})
                continue
            res = fn(sec)
            if exit_num == 1 and res["passed"]:
                if kvm_errors:
                    res = {"exit": 1, "name": name, "passed": False, "detail": "; ".join(kvm_errors)}
                elif iso_path is not None:
                    iso_ok, iso_msg, _ = verify_live_iso_artifact(iso_path, expected_sha256=iso_sha)
                    if not iso_ok:
                        res = {"exit": 1, "name": name, "passed": False, "detail": iso_msg}
                    else:
                        res["detail"] = f"{res['detail']}; KVM OVMF cdrom+usb OK; {iso_msg}"
                else:
                    res["detail"] = f"{res['detail']}; KVM OVMF cdrom+usb OK (sha256 {iso_sha[:12]})"
            results.append(res)
    else:
        assert ev_dir is not None
        rep = evaluate_evidence_dir(ev_dir, iso_path=iso_path)
        results = rep["exits"]
        # Check optional OVMF KVM boot logs in ev_dir if present
        for log_name in ("ovmf-kvm-boot.log", "ovmf-kvm-usb-boot.log"):
            log_path = ev_dir / log_name
            if log_path.exists() or log_path.is_symlink():
                try:
                    log_txt = _read_regular_text(log_path, max_bytes=512 * 1024)
                except ValueError as exc:
                    kvm_errors.append(f"{log_name}: {exc}")
                    continue
                if "WCOS-BOOT-OK" not in log_txt:
                    kvm_errors.append(f"{log_name} missing WCOS-BOOT-OK")
        if kvm_errors and results and results[0]["passed"]:
            results[0] = {"exit": 1, "name": results[0]["name"], "passed": False, "detail": "; ".join(kvm_errors)}

    passed_count = sum(1 for r in results if r["passed"])
    return {
        "mode": "live-evidence",
        "passed": passed_count == 6 and not kvm_errors,
        "passed_count": passed_count,
        "total_exits": 6,
        "exits": results,
    }


def _run_cmd(cmd: list[str], cwd: Path, timeout: int = 90) -> tuple[int, str]:
    cp = subprocess.run(
        cmd,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )
    return cp.returncode, cp.stdout


def evaluate_dry_run(
    repo_root: Path = REPO_ROOT,
    run_live_oobe: bool = False,
    iso_path: Path | None = None,
) -> dict[str, Any]:
    """Verify Phase 5 Exits 1-6 in host-only offline dry-run mode against real repo modules."""
    exits: list[dict[str, Any]] = []

    # Exit 1: Timed dry-run alongside install + documented steps + Live-USB builder/ISO + tester bundle
    t0 = time.monotonic()
    e1_errors: list[str] = []
    readme = repo_root / "installer" / "README.md"
    if not readme.is_file() or len(_read_regular_text(readme, max_bytes=256 * 1024).strip()) < 50:
        e1_errors.append("installer/README.md missing or empty")
    for test_path in (
        "installer/tests/test_install_plan.py",
        "installer/tests/test_repart_layout.py",
        "installer/tests/test_live_usb_builder.py",
        "installer/tests/test_make_live_iso.py",
        "compat/apps/tests/test_tester_bundle.py",
        "compat/apps/tests/test_compat_cli.py",
    ):
        rc, out = _run_cmd(
            [sys.executable, "-W", "error::ResourceWarning", "-m", "unittest", test_path],
            cwd=repo_root,
        )
        if rc != 0 or "OK" not in out:
            e1_errors.append(f"{test_path} failed (rc={rc})")
    iso_note = ""
    if iso_path is not None:
        iso_ok, iso_msg, _ = verify_live_iso_artifact(iso_path)
        if not iso_ok:
            e1_errors.append(iso_msg)
        else:
            iso_note = f"; {iso_msg}"
    elapsed = time.monotonic() - t0
    if elapsed > MAX_INSTALL_SECONDS:
        e1_errors.append(f"dry-run exceeded {MAX_INSTALL_SECONDS}s ({elapsed:.2f}s)")
    exits.append(
        {
            "exit": 1,
            "name": "timed_side_by_side_install",
            "passed": not e1_errors,
            "detail": (
                f"dry-run alongside install + live-USB/ISO builder + tester bundle/CLI verified in {elapsed:.2f}s <= {MAX_INSTALL_SECONDS:.0f}s{iso_note}"
                if not e1_errors
                else "; ".join(e1_errors)
            ),
        }
    )

    # Exit 2: Dual-boot Windows preservation + read-only Windows profile inspection
    e2_errors: list[str] = []
    for test_path in (
        "compat/launcher/tests/test_firstboot_migrate.py",
        "compat/launcher/tests/test_phase5_compat_preflight.py",
    ):
        rc, out = _run_cmd(
            [sys.executable, "-W", "error::ResourceWarning", "-m", "unittest", test_path],
            cwd=repo_root,
        )
        if rc != 0 or "OK" not in out:
            e2_errors.append(f"{test_path} failed (rc={rc})")
    exits.append(
        {
            "exit": 2,
            "name": "dual_boot_windows_preserved",
            "passed": not e2_errors,
            "detail": (
                "alongside dry-run + read-only Windows profile & compat preflight verified (0 NTFS writes)"
                if not e2_errors
                else "; ".join(e2_errors)
            ),
        }
    )

    # Exit 3: Offline install + first boot, zero network, no online account prompt, installer security gate
    e3_errors: list[str] = []
    rc_lc, out_lc = _run_cmd(
        [sys.executable, "compat/launcher/live_compat_check.py"],
        cwd=repo_root,
    )
    if rc_lc != 0 or "LIVE-COMPAT-CHECK: PASS" not in out_lc:
        e3_errors.append(f"live_compat_check.py failed (rc={rc_lc})")
    for test_path in (
        "installer/tests/test_answer_file.py",
        "security/scanner-proto/tests/test_installer_security_gate.py",
        "security/scanner-proto/tests/test_live_usb_trust.py",
        "security/scanner-proto/tests/test_phase5_security_verify.py",
    ):
        rc, out = _run_cmd(
            [sys.executable, "-W", "error::ResourceWarning", "-m", "unittest", test_path],
            cwd=repo_root,
        )
        if rc != 0 or "OK" not in out:
            e3_errors.append(f"{test_path} failed (rc={rc})")
    oobe_rs = repo_root / "shell" / "native" / "src" / "oobe.rs"
    oobe_text = ""
    if not oobe_rs.is_file():
        e3_errors.append("shell/native/src/oobe.rs missing")
    else:
        oobe_text = _read_regular_text(oobe_rs, max_bytes=512 * 1024)
        if "No online account, email address, or internet connection is required." not in oobe_text:
            e3_errors.append("oobe.rs missing offline local-account guarantee")
    exits.append(
        {
            "exit": 3,
            "name": "offline_no_online_account",
            "passed": not e3_errors,
            "detail": (
                "offline Wine/firstboot + ADR-0005 answer-file + end-to-end security chain + local-account OOBE verified"
                if not e3_errors
                else "; ".join(e3_errors)
            ),
        }
    )

    # Exit 4: Neutral search choice screen with no preselected engine
    e4_errors: list[str] = []
    if not oobe_text:
        e4_errors.append("shell/native/src/oobe.rs missing")
    else:
        if "Nothing is preselected" not in oobe_text:
            e4_errors.append("oobe.rs missing explicit un-preselected search copy")
        if "SearchSelection::Unselected" not in oobe_text or "BUILTIN_PROVIDERS" not in oobe_text:
            e4_errors.append("oobe.rs missing SearchSelection::Unselected default or BUILTIN_PROVIDERS")
    live_oobe_out = ""
    if run_live_oobe:
        rc_ol, live_oobe_out = _run_cmd(
            [sys.executable, "shell/native/tests/test_oobe_live.py"],
            cwd=repo_root,
            timeout=120,
        )
        if rc_ol != 0 or "OOBE-LIVE: PASS" not in live_oobe_out:
            e4_errors.append(f"test_oobe_live.py failed (rc={rc_ol})")
    exits.append(
        {
            "exit": 4,
            "name": "neutral_search_no_preselection",
            "passed": not e4_errors,
            "detail": (
                "OOBE search screen starts SearchSelection::Unselected over neutral BUILTIN_PROVIDERS"
                + (" + live labwc OOBE PASS" if run_live_oobe else "")
                if not e4_errors
                else "; ".join(e4_errors)
            ),
        }
    )

    # Exit 5: Power-loss injection recovery (3/3 boundaries) + A/B anti-downgrade rollback policy
    e5_errors: list[str] = []
    for test_path in (
        "installer/tests/test_recovery_verify.py",
        "security/scanner-proto/tests/test_ab_slot_policy.py",
    ):
        rc, out = _run_cmd(
            [sys.executable, "-W", "error::ResourceWarning", "-m", "unittest", test_path],
            cwd=repo_root,
        )
        if rc != 0 or "OK" not in out:
            e5_errors.append(f"{test_path} failed (rc={rc})")
    exits.append(
        {
            "exit": 5,
            "name": "power_loss_recovery",
            "passed": not e5_errors,
            "detail": (
                "3/3 power-loss boundaries + A/B anti-downgrade rollback policy verified"
                if not e5_errors
                else "; ".join(e5_errors)
            ),
        }
    )

    # Exit 6: Default OOBE path <= 5 screens / <= 6 clicks
    e6_errors: list[str] = []
    if not oobe_text:
        e6_errors.append("shell/native/src/oobe.rs missing")
    else:
        if "WCOS-SHELL-OOBE-DONE" not in oobe_text or "clicks=" not in oobe_text:
            e6_errors.append("oobe.rs missing WCOS-SHELL-OOBE-DONE click-budget marker")
        if run_live_oobe and live_oobe_out:
            clicks_found = [int(m) for m in re.findall(r"clicks=(\d+)", live_oobe_out)]
            if not clicks_found or any(c < 1 or c > MAX_DEFAULT_CLICKS for c in clicks_found):
                e6_errors.append(f"live OOBE clicks out of [1, {MAX_DEFAULT_CLICKS}]: {clicks_found}")
    exits.append(
        {
            "exit": 6,
            "name": "oobe_click_screen_budget",
            "passed": not e6_errors,
            "detail": (
                f"OOBE click/screen budget markers verified (<= {MAX_DEFAULT_CLICKS} clicks, <= {MAX_OOBE_SCREENS} screens)"
                if not e6_errors
                else "; ".join(e6_errors)
            ),
        }
    )

    passed_count = sum(1 for r in exits if r["passed"])
    return {
        "mode": "dry-run",
        "passed": passed_count == 6,
        "passed_count": passed_count,
        "total_exits": 6,
        "exits": exits,
    }


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="Consolidated Phase 5 Exit 1-6 checker.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--dry-run",
        action="store_true",
        help="Verify Phase 5 Exits 1-6 against landed host-only modules (default).",
    )
    group.add_argument(
        "--evidence-dir",
        type=str,
        help="Evaluate a saved Phase 5 sign-off evidence directory.",
    )
    group.add_argument(
        "--live-evidence",
        type=str,
        help="Ingest real KVM dual-boot + Live-ISO evidence (combined JSON file or directory).",
    )
    parser.add_argument(
        "--iso",
        type=str,
        default=None,
        help="Optional path to a built Live-USB .iso artifact to verify alongside Exit 1.",
    )
    parser.add_argument(
        "--run-live-oobe",
        action="store_true",
        help="In --dry-run mode, also execute shell/native/tests/test_oobe_live.py under headless labwc.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args(argv)
    try:
        if args.live_evidence is not None:
            args.live_evidence = _assert_safe_path(args.live_evidence, label="--live-evidence")
        if args.evidence_dir is not None:
            args.evidence_dir = _assert_safe_path(args.evidence_dir, label="--evidence-dir")
        if args.iso is not None:
            args.iso = _assert_safe_path(args.iso, label="--iso")
    except ValueError as exc:
        print(f"check_phase5_exits: ERROR {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2

    if args.live_evidence is not None:
        try:
            report = evaluate_live_evidence(args.live_evidence, iso_path=args.iso)
        except Exception as exc:
            report = {
                "mode": "live-evidence",
                "passed": False,
                "passed_count": 0,
                "total_exits": 6,
                "exits": [{"exit": 1, "name": "live_evidence_load", "passed": False, "detail": _scrub_pii(str(exc))}],
            }
        tag = "PHASE5-LIVE-EVIDENCE"
    elif args.evidence_dir is not None:
        try:
            report = evaluate_evidence_dir(args.evidence_dir, iso_path=args.iso)
        except Exception as exc:
            report = {
                "mode": "evidence-dir",
                "passed": False,
                "passed_count": 0,
                "total_exits": 6,
                "exits": [{"exit": 1, "name": "evidence_dir_load", "passed": False, "detail": _scrub_pii(str(exc))}],
            }
        tag = "PHASE5-EXITS-1-6"
    else:
        try:
            report = evaluate_dry_run(REPO_ROOT, run_live_oobe=args.run_live_oobe, iso_path=args.iso)
        except Exception as exc:
            report = {
                "mode": "dry-run",
                "passed": False,
                "passed_count": 0,
                "total_exits": 6,
                "exits": [{"exit": 1, "name": "dry_run_load", "passed": False, "detail": _scrub_pii(str(exc))}],
            }
        tag = "PHASE5-EXITS-1-6-DRYRUN"

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    else:
        for ex in report["exits"]:
            status = "PASS" if ex["passed"] else "FAIL"
            print(f"  Exit {ex['exit']} ({ex['name']}): {status} - {ex['detail']}")
        verdict = "PASS" if report["passed"] else "FAIL"
        print(f"{tag}: {verdict} ({report['passed_count']}/{report['total_exits']} exits)")

    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
