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
import re
import pathlib
import shutil
import stat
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


_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")


def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_constant(tok: str) -> Any:
    raise ValueError(f"non-finite JSON constant not allowed: {tok!r}")


def _loads_strict(raw: str) -> Any:
    return json.loads(raw, object_pairs_hook=_no_dups, parse_constant=_reject_constant)


_USER_PATH_RE = re.compile(r"(/(?:home|Users|run/media|media|mnt)/)([^/\s'\"\):,\]]+)", re.IGNORECASE)
_ROOT_PATH_RE = re.compile(r"/root(?:[/\\][^/\\\s'\"`:;,\)\]]+)?(?![A-Za-z0-9_-])", re.IGNORECASE)
_WIN_USER_PATH_RE = re.compile(r"([A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/))([^\\/\s'\"\):,\]]+)", re.IGNORECASE)


def _scrub_user_path(text: str) -> str:
    """Scrub POSIX and Windows user-home/removable-media path PII from diagnostics."""
    def _core(text: object) -> str:
        out = _USER_PATH_RE.sub(r"\1<user>", str(text))
        out = _ROOT_PATH_RE.sub("/<user>", out)
        return _WIN_USER_PATH_RE.sub(r"\1<user>", out)
    out = str(text)
    if "%" in out or "\\" in out or "&" in out:
        def _pct_tok(m: re.Match[str]) -> str:
            tok = m.group(0)
            if "%" not in tok and "\\" not in tok and "&" not in tok:
                return tok
            dec = tok
            for _ in range(3):
                nxt = re.sub(r"%(?:[uU]00)?([0-9A-Fa-f]{2})", lambda hm: chr(int(hm.group(1), 16)) if 0x21 <= int(hm.group(1), 16) <= 0x7E else hm.group(0), dec)
                if "&" in nxt:
                    nxt = re.sub(r"(?i)&#(?:92|x5c);|&bsol;", "\\\\", nxt)
                    nxt = re.sub(r"(?i)&#(?:47|x2f);|&sol;", "/", nxt)
                if nxt == dec:
                    break
                dec = nxt
            sub = _core(dec)
            if sub != dec:
                return sub
            if "\\" in dec:
                norm = dec.replace("\\", "/")
                sub_norm = _core(norm)
                if sub_norm != norm:
                    return sub_norm
            return tok
        out = re.sub(r"\S+", _pct_tok, out)
    return _core(out)


def _assert_writable_dir(path: pathlib.Path | str, label: str = "directory") -> pathlib.Path:
    """Fail-closed bare-metal Live USB precheck on deepest existing ancestor before writes."""
    safe = _check_safe_path(path, label)
    cur = safe
    while True:
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            parent = cur.parent
            if parent == cur:
                raise PermissionError(f"no existing ancestor for {label}: {_scrub_user_path(str(safe))}") from None
            cur = parent
            continue
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink ancestor in {label}: {_scrub_user_path(str(cur))}")
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(str(cur))}")
        if (st.st_mode & 0o222) == 0:
            raise PermissionError(f"read-only {label} (0o555/no write bits): {_scrub_user_path(str(cur))}")
        if hasattr(os, "statvfs"):
            try:
                stv = os.statvfs(cur)
            except OSError:
                stv = None
            if stv is not None and isinstance(getattr(stv, "f_flag", None), int) and (stv.f_flag & getattr(os, "ST_RDONLY", 1)):
                raise PermissionError(f"read-only filesystem for {label}: {_scrub_user_path(str(cur))}")
        if not os.access(str(cur), os.W_OK | os.X_OK):
            raise PermissionError(f"{label} is not writable: {_scrub_user_path(str(cur))}")
        return safe


def _check_safe_path(path: pathlib.Path | str, label: str = "path") -> pathlib.Path:
    raw = os.fspath(path)
    if (
        not isinstance(raw, str)
        or not raw.strip()
        or "\x00" in raw
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw)
    ):
        raise ValueError(f"invalid {label}: empty, NUL, or control character")
    if ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"refusing '..' traversal in {label}: {_scrub_user_path(raw)}")
    absp = os.path.abspath(raw)
    for cand in (os.path.normpath(absp), os.path.realpath(absp)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise ValueError(f"refusing system path in {label}: {_scrub_user_path(cand)}")
    parts = [p for p in absp.split(os.sep) if p]
    cur = os.sep if absp.startswith(os.sep) else ""
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part) if cur else part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink component in {label}: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"refusing special file component in {label}: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}")
    return pathlib.Path(absp)


def load_archive_fixtures(fixtures_path: pathlib.Path | None = None):
    candidates = []
    if fixtures_path is not None:
        safe = _check_safe_path(fixtures_path, "fixtures")
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOCTTY", 0)
        )
        try:
            fd = os.open(str(safe), flags)
        except PermissionError as exc:
            raise PermissionError(_scrub_user_path(f"cannot open fixtures {safe}: {exc}")) from None
        except OSError as exc:
            raise ValueError(_scrub_user_path(f"cannot open fixtures {safe}: {exc}")) from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"fixtures path is not a regular file: {_scrub_user_path(str(safe))}")
            if (st.st_mode & 0o444) == 0:
                raise PermissionError(f"fixtures file is unreadable (mode 000): {_scrub_user_path(str(safe))}")
        finally:
            os.close(fd)
        candidates.append(safe)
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
    dest = _assert_writable_dir(dest, "eicar_samples_dir")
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
    if isinstance(max_files, bool) or not isinstance(max_files, int) or max_files < 1:
        raise ValueError("max_files must be an int >= 1")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise ValueError("max_bytes must be an int >= 1")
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
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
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
        if not isinstance(pattern, str) or not pattern or "\x00" in pattern or ".." in pattern.replace("\\", "/").split("/"):
            raise ValueError(f"unsafe root pattern: {pattern!r}")
        for root in _FORBIDDEN_ROOTS:
            if pattern == root or pattern.startswith(root + "/"):
                raise ValueError(f"refusing system root pattern: {pattern!r}")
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
    return _loads_strict(cp.stdout)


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
    print(f"PHASE4-EXIT3: SUMMARY {json.dumps(summary, sort_keys=True, allow_nan=False)}", flush=True)
    return 0 if summary["phase4_exit3"] else 1


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host-selftest", action="store_true", help="Run against local Broker+Engine on repo files")
    ap.add_argument("--fixtures", type=str, help="Override path to archive_fixtures.py")
    args = ap.parse_args(argv)
    try:
        fixtures_path = None
        if args.fixtures is not None:
            if not args.fixtures.strip():
                raise ValueError("fixtures must not be empty")
            _check_safe_path(args.fixtures, "fixtures")
            fixtures_path = pathlib.Path(args.fixtures)
        return run_suite(host_selftest=args.host_selftest, fixtures_path=fixtures_path)
    except ValueError as exc:
        print(f"PHASE4-EXIT3: ERROR {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
