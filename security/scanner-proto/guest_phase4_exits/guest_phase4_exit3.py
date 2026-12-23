#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Guest-side smoke verifier for Phase 4 Exit 3.

Injected via run-uefi-qemu.sh --extra-units (never part of the shipped image).
Verifies live via the running D-Bus broker (org.wcos.Security1 as wcos-app):
  1. Runtime-generated EICAR plain, zip (stored/deflate), 7z (lzma/lzma2), cab (none/mszip) -> malicious
  2. 100% of synthetic detection samples (plain, zip, 7z, cab) -> malicious
  3. Bounded zero-false-positive scan over WCOS-shipped files in the image -> 0 malicious, 0 errors

Supports --host-selftest to run the exact same sample & zero-FP verification
against the local sandboxed Broker + Engine without booting QEMU.
"""
from __future__ import annotations

import argparse
import glob
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import zipfile
from typing import Any

STAGED_FIXTURES = pathlib.Path("/usr/local/share/wcos-phase4-exit3/archive_fixtures.py")
DEFAULT_SHIPPED_ROOTS = (
    "/usr/bin/wcos*",
    "/usr/libexec/wcos",
    "/usr/lib/wcos",
    "/etc/wcos",
    "/usr/share/wcos",
    "/usr/local/bin/wcos*",
)
MAX_SHIPPED_FILES = 500
MAX_SHIPPED_FILE_BYTES = 32 * 1024 * 1024

REQUIRED_CHECKS = (
    "exit3_eicar_plain_and_archives",
    "exit3_synthetic_samples_100pct",
    "exit3_zero_fp_shipped_files",
)


def load_archive_fixtures(fixtures_path: pathlib.Path | None = None):
    candidates = []
    if fixtures_path is not None:
        candidates.append(fixtures_path)
    candidates.append(STAGED_FIXTURES)
    candidates.append(pathlib.Path(__file__).resolve().parents[1] / "tests/archive_fixtures.py")
    for path in candidates:
        if path.is_file():
            spec = importlib.util.spec_from_file_location("archive_fixtures", str(path))
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise FileNotFoundError(f"archive_fixtures.py not found in {[str(c) for c in candidates]}")


def build_eicar_samples(dest: pathlib.Path, af) -> list[tuple[str, pathlib.Path]]:
    """Generate EICAR plain and inside zip/7z/cab at runtime (never committed raw)."""
    eicar = af.eicar()
    items = [
        ("eicar_plain.com", eicar),
        ("eicar_stored.zip", af.make_zip([("eicar.com", eicar)], method=zipfile.ZIP_STORED)),
        ("eicar_deflate.zip", af.make_zip([("eicar.com", eicar)], method=zipfile.ZIP_DEFLATED)),
        ("eicar_lzma.7z", af.make_7z([("eicar.com", eicar)], method="lzma")),
        ("eicar_lzma2.7z", af.make_7z([("eicar.com", eicar)], method="lzma2")),
        ("eicar_none.cab", af.make_cab([("eicar.com", eicar)], method="none")),
        ("eicar_mszip.cab", af.make_cab([("eicar.com", eicar)], method="mszip")),
    ]
    out: list[tuple[str, pathlib.Path]] = []
    for name, payload in items:
        p = dest / name
        p.write_bytes(payload)
        os.chmod(p, 0o644)
        out.append((name, p))
    return out


def build_synthetic_samples(dest: pathlib.Path, af) -> list[tuple[str, pathlib.Path]]:
    """Generate harmless WCOS synthetic marker samples plain and inside zip/7z/cab."""
    marker = af.marker()
    items = [
        ("synth_plain.bin", marker),
        ("synth_deflate.zip", af.make_zip([("sample.bin", marker)], method=zipfile.ZIP_DEFLATED)),
        ("synth_lzma2.7z", af.make_7z([("sample.bin", marker)], method="lzma2")),
        ("synth_mszip.cab", af.make_cab([("sample.bin", marker)], method="mszip")),
    ]
    out: list[tuple[str, pathlib.Path]] = []
    for name, payload in items:
        p = dest / name
        p.write_bytes(payload)
        os.chmod(p, 0o644)
        out.append((name, p))
    return out


def collect_shipped_files(
    roots: tuple[str, ...] = DEFAULT_SHIPPED_ROOTS,
    *,
    max_files: int = MAX_SHIPPED_FILES,
    max_bytes: int = MAX_SHIPPED_FILE_BYTES,
    require_world_readable: bool = True,
) -> tuple[list[pathlib.Path], int]:
    """Collect regular non-symlink WCOS-shipped files under roots, bounded cleanly."""
    seen: set[str] = set()
    files: list[pathlib.Path] = []
    skipped = 0

    def _consider(p: pathlib.Path) -> None:
        nonlocal skipped
        if len(files) >= max_files:
            return
        try:
            st = os.lstat(p)
        except OSError:
            skipped += 1
            return
        if not os.path.isfile(p) or os.path.islink(p):
            return
        if st.st_size <= 0 or st.st_size > max_bytes:
            skipped += 1
            return
        if require_world_readable and (st.st_mode & 0o004) == 0:
            skipped += 1
            return
        key = str(p)
        if key not in seen:
            seen.add(key)
            files.append(p)

    for pattern in roots:
        matches = sorted(glob.glob(pattern)) if any(ch in pattern for ch in "*?[") else [pattern]
        for entry in matches:
            p = pathlib.Path(entry)
            if not p.exists():
                continue
            if p.is_symlink():
                continue
            if p.is_file():
                _consider(p)
            elif p.is_dir():
                for dirpath, dirnames, filenames in os.walk(p, followlinks=False):
                    dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
                    for fn in sorted(filenames):
                        if fn.endswith(".pyc"):
                            continue
                        _consider(pathlib.Path(dirpath) / fn)
                        if len(files) >= max_files:
                            return files, skipped
    return files, skipped


_BATCH_DBUS_SCAN_SNIPPET = r"""
import asyncio, json, os, sys
from dbus_next import BusType, Message, MessageType, Variant
from dbus_next.aio import MessageBus

async def main():
    manifest = pathlib_path = sys.argv[1]
    with open(manifest, encoding="utf-8") as fh:
        paths = json.load(fh)
    bus = MessageBus(bus_type=BusType.SYSTEM, negotiate_unix_fd=True)
    await bus.connect()
    out = []
    try:
        for p in paths:
            try:
                fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
            except OSError as exc:
                out.append({"path": p, "verdict": "error", "error": str(exc), "detections": []})
                continue
            try:
                ctx = {
                    k: Variant("s", v)
                    for k, v in {"app_id": "phase4-exit3", "exe_path": p, "purpose": "wine-preexec"}.items()
                }
                rep = await bus.call(Message(
                    destination="org.wcos.Security1",
                    path="/org/wcos/Security1",
                    interface="org.wcos.Security1",
                    member="Scan",
                    signature="ha{sv}",
                    body=[0, ctx],
                    unix_fds=[fd],
                ))
            finally:
                os.close(fd)
            if rep.message_type == MessageType.ERROR:
                out.append({"path": p, "verdict": "error", "error": rep.error_name, "detections": []})
            else:
                res = {k: v.value for k, v in rep.body[0].items()}
                out.append({
                    "path": p,
                    "verdict": res.get("verdict"),
                    "detections": res.get("detections", []),
                })
    finally:
        bus.disconnect()
    print(json.dumps(out))
    return 0

sys.exit(asyncio.run(main()))
"""


def _scan_batch_dbus_as_app(paths: list[pathlib.Path], work: pathlib.Path, timeout: int = 240) -> list[dict[str, Any]]:
    manifest = work / "batch_manifest.json"
    manifest.write_text(json.dumps([str(p) for p in paths]), encoding="utf-8")
    os.chmod(manifest, 0o644)
    cmd = [
        "setpriv",
        "--reuid=wcos-app",
        "--regid=wcos-app",
        "--init-groups",
        "/usr/bin/python3",
        "-B",
        "-c",
        _BATCH_DBUS_SCAN_SNIPPET,
        str(manifest),
    ]
    cp = subprocess.run(cmd, text=True, capture_output=True, check=False, timeout=timeout)
    if cp.returncode != 0:
        raise RuntimeError(f"dbus batch scan failed rc={cp.returncode}: {cp.stderr.strip()}")
    return json.loads(cp.stdout)


def _scan_batch_local_broker(paths: list[pathlib.Path], sp_dir: pathlib.Path) -> list[dict[str, Any]]:
    if str(sp_dir) not in sys.path:
        sys.path.insert(0, str(sp_dir))
    import wcos_broker  # type: ignore[import-not-found]

    rules_dir = sp_dir / "rules"
    eng = wcos_broker.Engine(rules=[str(rules_dir)], hashes=str(rules_dir / "hashes.json"))
    eng.start()
    broker = wcos_broker.Broker(eng)
    try:
        out: list[dict[str, Any]] = []
        for p in paths:
            res = broker.scan_path(str(p))
            out.append({
                "path": str(p),
                "verdict": res.get("verdict"),
                "detections": res.get("detections", []),
                "reason": res.get("reason"),
            })
        return out
    finally:
        eng.close()


def _emit(name: str, passed: bool, detail: str, results: dict[str, bool]) -> None:
    results[name] = passed
    status = "PASS" if passed else "FAIL"
    print(f"PHASE4-EXIT3: CHECK {name} {status} - {detail}", flush=True)


def run_suite(*, host_selftest: bool = False, fixtures_path: pathlib.Path | None = None) -> int:
    results: dict[str, bool] = {}
    af = load_archive_fixtures(fixtures_path)
    work = pathlib.Path(tempfile.mkdtemp(prefix="wcos-phase4-exit3-"))
    os.chmod(work, 0o755)
    sp_dir = pathlib.Path(__file__).resolve().parents[1]

    try:
        eicar_samples = build_eicar_samples(work, af)
        synth_samples = build_synthetic_samples(work, af)
        if host_selftest:
            repo_root = sp_dir.parents[1]
            roots = (
                str(sp_dir),
                str(repo_root / "compat/launcher"),
                str(repo_root / "shell/session"),
            )
            shipped_files, skipped = collect_shipped_files(roots, require_world_readable=False)
        else:
            shipped_files, skipped = collect_shipped_files(DEFAULT_SHIPPED_ROOTS, require_world_readable=True)

        def _scan(batch: list[pathlib.Path]) -> list[dict[str, Any]]:
            if host_selftest:
                return _scan_batch_local_broker(batch, sp_dir)
            return _scan_batch_dbus_as_app(batch, work)

        # 1. EICAR plain + zip/7z/cab
        eicar_res = _scan([p for _, p in eicar_samples])
        eicar_missed = [
            name
            for (name, _), r in zip(eicar_samples, eicar_res)
            if r.get("verdict") != "malicious" or not r.get("detections")
        ]
        _emit(
            "exit3_eicar_plain_and_archives",
            not eicar_missed and len(eicar_res) == len(eicar_samples),
            f"detected={len(eicar_samples) - len(eicar_missed)}/{len(eicar_samples)} missed={eicar_missed}",
            results,
        )

        # 2. Synthetic samples 100%
        synth_res = _scan([p for _, p in synth_samples])
        synth_missed = [
            name
            for (name, _), r in zip(synth_samples, synth_res)
            if r.get("verdict") != "malicious" or not r.get("detections")
        ]
        _emit(
            "exit3_synthetic_samples_100pct",
            not synth_missed and len(synth_res) == len(synth_samples),
            f"detected={len(synth_samples) - len(synth_missed)}/{len(synth_samples)} missed={synth_missed}",
            results,
        )

        # 3. Zero false positives on WCOS-shipped files
        shipped_res = _scan(shipped_files) if shipped_files else []
        fps = [r["path"] for r in shipped_res if r.get("verdict") == "malicious"]
        errs = [r["path"] for r in shipped_res if r.get("verdict") not in ("clean", "skipped")]
        ok_fp = len(shipped_files) > 0 and not fps and not errs
        _emit(
            "exit3_zero_fp_shipped_files",
            ok_fp,
            f"scanned={len(shipped_files)} skipped={skipped} false_positives={len(fps)} errors={len(errs)} sample_fp={fps[:3]} sample_err={errs[:3]}",
            results,
        )
    finally:
        shutil.rmtree(work, ignore_errors=True)

    passed_n = sum(1 for v in results.values() if v)
    failed_n = sum(1 for v in results.values() if not v)
    summary = {
        "phase4_exit3": failed_n == 0 and len(results) == len(REQUIRED_CHECKS),
        "guest_mode": not host_selftest,
        "passed": passed_n,
        "failed": failed_n,
        "total": len(results),
    }
    print(f"PHASE4-EXIT3: SUMMARY {json.dumps(summary, sort_keys=True)}", flush=True)
    return 0 if summary["phase4_exit3"] else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host-selftest", action="store_true", help="Run against local Broker+Engine on repo files")
    ap.add_argument("--fixtures", type=pathlib.Path, help="Override path to archive_fixtures.py")
    args = ap.parse_args(argv)
    return run_suite(host_selftest=args.host_selftest, fixtures_path=args.fixtures)


if __name__ == "__main__":
    sys.exit(main())
