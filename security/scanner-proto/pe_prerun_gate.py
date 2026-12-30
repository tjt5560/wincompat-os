#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Pre-run PE scan gate for the clean-room loader (schema ``wcos-pe-prerun-gate-v1``).

Before ``wcos-peload --run`` maps an executable, the gate takes a private read-only snapshot
of the file (opened without following symlinks), checks that it is a PE image, and scans that
exact snapshot with the offline scanner (``wcos_scan.py``: SHA-256 block list + YARA). It
prints one small JSON verdict with integers only and exits:

  0  allow   - clean, both engines ran, nothing left uninspected
  1  block   - malicious (any detection)
  3  block   - unscannable (scanner could not fully inspect the file)
  2  block   - anything else: not a PE, too large, unsafe path, degraded scanner, scanner
               error, timeout or an inconsistent scanner result (fail closed)

The verdict carries the snapshot's SHA-256. The loader must hash the bytes it actually maps
and refuse to run on mismatch, so a file swapped after the scan is never executed.
Zero network I/O and zero telemetry; the gate never modifies or quarantines the input.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SCHEMA = "wcos-pe-prerun-gate-v1"
MAX_PE_BYTES = 256 * 1024 * 1024
SCAN_TIMEOUT_S = 120
SCANNER = Path(__file__).resolve().with_name("wcos_scan.py")
REQUIRED_ENGINES = ("sha256", "yara")
EXIT = {"allow": 0, "malicious": 1, "error": 2, "unscannable": 3}


def _scrub(text: object) -> str:
    out = str(text)
    for prefix in ("/home/", "/Users/", "/root/"):
        while prefix in out:
            i = out.index(prefix)
            j = i + len(prefix)
            while j < len(out) and out[j] not in "/ '\"":
                j += 1
            out = out[:i] + "/<user-dir>" + out[j:]
    return out


def _verdict(decision: str, reason: str, *, sha256: str | None = None, size: int | None = None,
             machine: str | None = None, detections: list[str] | None = None,
             engines: list[str] | None = None, detail: str | None = None) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema": SCHEMA,
        "decision": decision,          # "allow" | "block"
        "reason": reason,              # clean | malicious | unscannable | error code
        "sha256": sha256,
        "size": size,
        "machine": machine,
        "detections": sorted(set(detections or [])),
        "engines": engines or [],
        "network_io": False,
        "telemetry_enabled": False,
    }
    if detail:
        doc["detail"] = _scrub(detail)[:200]
    return doc


def _is_pe(data: bytes) -> bool:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    off = int.from_bytes(data[0x3C:0x40], "little")
    return 0x40 <= off <= len(data) - 24 and data[off:off + 4] == b"PE\0\0"


def _read_snapshot(path: str) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not_regular_file")
        if st.st_size > MAX_PE_BYTES:
            raise ValueError("too_large")
        chunks, total = [], 0
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            total += len(b)
            if total > MAX_PE_BYTES:
                raise ValueError("too_large")
            chunks.append(b)
        return b"".join(chunks)
    finally:
        os.close(fd)


def check_pe(path: str | os.PathLike[str], *, rules: list[str] | None = None,
             hashes: str | None = None, definitions: str | None = None,
             keys: str | None = None) -> dict[str, Any]:
    """Return the gate verdict for ``path``. Never raises for file or scanner problems."""
    p = os.fspath(path)
    if not p or "\0" in p:
        return _verdict("block", "unsafe_path")
    try:
        data = _read_snapshot(p)
    except ValueError as exc:
        return _verdict("block", str(exc))
    except OSError as exc:
        return _verdict("block", "symlink" if exc.errno == errno.ELOOP else "unreadable", detail=str(exc))
    digest = hashlib.sha256(data).hexdigest()
    base = {"sha256": digest, "size": len(data)}
    if not _is_pe(data):
        return _verdict("block", "not_pe", **base)
    if not SCANNER.is_file():
        return _verdict("block", "scanner_missing", **base)

    work = tempfile.mkdtemp(prefix="wcos-pe-gate-")
    try:
        os.chmod(work, 0o700)
        snap = os.path.join(work, "image.exe")
        fd = os.open(snap, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o400)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        cmd = [sys.executable, "-B", "-E", str(SCANNER), "scan", "--json",
               "--store=" + os.path.join(work, ".scanner-store")]
        for r in rules or []:
            cmd.append("--rules=" + r)
        if hashes is not None:
            cmd.append("--hashes=" + hashes)
        if definitions is not None:
            cmd.append("--definitions=" + definitions)
            if keys is not None:
                cmd.append("--keys=" + keys)
        cmd.extend(["--", snap])
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=SCAN_TIMEOUT_S,
                                  check=False, cwd=work)
        except subprocess.TimeoutExpired:
            return _verdict("block", "scanner_timeout", **base)
        return _interpret(proc, snap, base)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _interpret(proc: subprocess.CompletedProcess, snap: str, base: dict[str, Any]) -> dict[str, Any]:
    try:
        doc = json.loads(proc.stdout)
    except ValueError:
        return _verdict("block", "scanner_error", detail=proc.stderr.strip(), **base)
    if not isinstance(doc, dict) or doc.get("schema_version") != 1:
        return _verdict("block", "scanner_error", detail="bad schema", **base)
    summary, results = doc.get("summary"), doc.get("results")
    if not isinstance(summary, dict) or not isinstance(results, list) or len(results) != 1 \
            or not isinstance(results[0], dict):
        return _verdict("block", "scanner_error", detail="bad result shape", **base)
    res = results[0]
    engines = summary.get("engines") if isinstance(summary.get("engines"), list) else []
    machine = res.get("pe", {}).get("machine") if isinstance(res.get("pe"), dict) else None
    extra = {"engines": [e for e in engines if isinstance(e, str)], "machine": machine}
    if res.get("path") != snap or res.get("sha256") != base["sha256"]:
        return _verdict("block", "scanner_mismatch", **base, **extra)
    dets = res.get("detections")
    if not isinstance(dets, list):
        return _verdict("block", "scanner_error", detail="bad detections", **base, **extra)
    names = [d.get("name") for d in dets if isinstance(d, dict) and isinstance(d.get("name"), str)]
    verdict = res.get("verdict")
    if verdict == "malicious" and proc.returncode == 1 and names:
        return _verdict("block", "malicious", detections=names, **base, **extra)
    if verdict == "unscannable" and proc.returncode == 3:
        return _verdict("block", "unscannable", detail=res.get("reason_code"), **base, **extra)
    if verdict == "clean" and proc.returncode == 0 and not dets:
        if summary.get("yara_available") is not True or any(e not in engines for e in REQUIRED_ENGINES):
            return _verdict("block", "scanner_degraded", **base, **extra)
        if res.get("not_inspected") or (isinstance(res.get("archive"), dict) and res["archive"].get("problems")):
            return _verdict("block", "unscannable", detail="not fully inspected", **base, **extra)
        if machine is None:
            return _verdict("block", "not_pe", **base, **extra)
        return _verdict("allow", "clean", **base, **extra)
    return _verdict("block", "scanner_error", detail=f"verdict={verdict} rc={proc.returncode}", **base, **extra)


def exit_code(doc: dict[str, Any]) -> int:
    if doc.get("decision") == "allow" and doc.get("reason") == "clean":
        return EXIT["allow"]
    return EXIT.get(doc.get("reason", ""), EXIT["error"]) or EXIT["error"]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Offline pre-run PE scan gate (fail closed, JSON verdict)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="scan one PE before it may run")
    c.add_argument("exe")
    c.add_argument("--rules", action="append", help="YARA rule file or directory (repeatable)")
    c.add_argument("--hashes", help="SHA-256 block list (JSON)")
    c.add_argument("--definitions", metavar="STORE", help="active signed definition set")
    c.add_argument("--keys", help="trusted definition-signing keys (with --definitions)")
    os.umask(0o077)
    args = ap.parse_args(argv)
    doc = check_pe(args.exe, rules=args.rules, hashes=args.hashes,
                   definitions=args.definitions, keys=args.keys)
    print(json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False))
    return exit_code(doc)


if __name__ == "__main__":
    sys.exit(main())
