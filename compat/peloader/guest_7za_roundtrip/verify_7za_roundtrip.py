#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Round-trip the pinned 7-Zip console build under wcos-peload, on the host or in a guest.

Stage an injection directory with --stage DIR, then pass --extra-units DIR to
run-uefi-qemu.sh on a disposable desktop image. The guest unit runs this script
with --guest. Without --stage or --guest it runs the same checks on the host,
building wcos-peload from compat/peloader/src first.

For each of .zip and .7z it creates an archive from generated files, lists it,
tests it, extracts it, and compares every extracted file with cmp. Each step
prints one "7ZA-ROUNDTRIP: PASS <step>" line; the last line is
"7ZA-ROUNDTRIP: RESULT GUEST PASS" / "RESULT HOST PASS" or "RESULT FAIL: ...".
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
STAGED = (HERE / "manifest.json").exists()
REPO = HERE.parents[2] if not STAGED else None
GUEST_DIR = Path("usr/local/lib/wcos-7za-roundtrip-test")
UNIT = "wcos-7za-roundtrip-test.service"
SCRIPT = "verify_7za_roundtrip.py"
LOADER = "wcos-peload"
APP = "7za.exe"
FILES = (SCRIPT, LOADER, APP)
MANIFEST_SCHEMA = "wcos.guest_7za_roundtrip.manifest.v1"
# Pinned official 7-Zip console build (7za.exe 26.06 x64); never committed.
APP_SHA256 = "dd3757f31c97e33776f2590317d4fb12f2da075db3dbb1e3f94d0f2a01d84ffa"
PAYLOAD_BYTES = 300_000
STEP_TIMEOUT = 900
FORMATS = (("zip", "zip"), ("7z", "7z"))
LOADER_SOURCES = ("pe.c", "loader.c", "win32.c", "main.c")


class CheckFailed(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailed(message)


def say(message: str) -> None:
    print("7ZA-ROUNDTRIP: " + message, flush=True)


def passed(name: str) -> None:
    say("PASS " + name)


def is_regular(path: Path) -> bool:
    return path.is_file() and not path.is_symlink()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def source_app() -> Path:
    assert REPO is not None
    return REPO / "kernel" / "boot" / "work" / "apps" / APP


def build_loader(out: Path) -> None:
    assert REPO is not None
    src = REPO / "compat" / "peloader" / "src"
    cc = shutil.which("gcc") or shutil.which("cc")
    require(cc is not None, "no C compiler found to build wcos-peload")
    args = [cc, "-O2", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Werror",
            f"-I{src}", "-o", str(out), *(str(src / s) for s in LOADER_SOURCES)]
    r = subprocess.run(args, capture_output=True, text=True, timeout=600)
    require(r.returncode == 0, f"wcos-peload build failed: {r.stderr[-400:]}")


def stage_bundle(dest: Path, loader: Path | None) -> None:
    require(not STAGED, "--stage must run from the source tree")
    if dest.exists() or dest.is_symlink():
        raise CheckFailed(f"stage destination already exists: {dest}")
    app = source_app()
    require(is_regular(app), "pinned 7za.exe is not staged on this host")
    require(sha256_file(app) == APP_SHA256, "7za.exe does not match the pinned SHA-256")
    unit_src = HERE / UNIT
    require(is_regular(unit_src), f"missing unit file: {UNIT}")
    lib_dir = dest / GUEST_DIR
    sys_dir = dest / "etc" / "systemd" / "system"
    wants_dir = sys_dir / "multi-user.target.wants"
    lib_dir.mkdir(parents=True, mode=0o755)
    wants_dir.mkdir(parents=True, mode=0o755)
    # main() runs under umask 077; staged directories must still be 0755.
    for d in [dest, *(p for p in dest.rglob("*") if p.is_dir())]:
        os.chmod(d, 0o755)
    if loader is None:
        build_loader(lib_dir / LOADER)
    else:
        require(is_regular(loader), f"--peload is not a regular file: {loader.name}")
        shutil.copyfile(loader, lib_dir / LOADER)
    shutil.copyfile(HERE / SCRIPT, lib_dir / SCRIPT)
    shutil.copyfile(app, lib_dir / APP)
    os.chmod(lib_dir / LOADER, 0o755)
    os.chmod(lib_dir / SCRIPT, 0o755)
    os.chmod(lib_dir / APP, 0o644)
    manifest = {name: sha256_file(lib_dir / name) for name in FILES}
    (lib_dir / "manifest.json").write_text(
        json.dumps({"schema": MANIFEST_SCHEMA, "files": manifest}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.chmod(lib_dir / "manifest.json", 0o644)
    shutil.copyfile(unit_src, sys_dir / UNIT)
    os.chmod(sys_dir / UNIT, 0o644)
    os.symlink(f"/etc/systemd/system/{UNIT}", wants_dir / UNIT)
    say(f"STAGED {dest} ({len(manifest)} files)")


def check_bundle_integrity() -> tuple[Path, Path]:
    """Return (loader, app) after checking the staged manifest or the source tree."""
    if STAGED:
        manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
        require(manifest.get("schema") == MANIFEST_SCHEMA, "unexpected manifest schema")
        files = manifest.get("files")
        require(isinstance(files, dict) and set(files) == set(FILES), "manifest file list mismatch")
        for name, expected in files.items():
            target = HERE / name
            require(is_regular(target), f"staged file missing or symlink: {name}")
            require(sha256_file(target) == expected, f"sha256 mismatch for {name}")
        require(os.access(HERE / LOADER, os.X_OK), "staged wcos-peload is not executable")
        loader, app = HERE / LOADER, HERE / APP
    else:
        app = source_app()
        require(is_regular(app), "pinned 7za.exe is not staged on this host")
        loader = Path()
    passed("bundle-integrity")
    require(sha256_file(app) == APP_SHA256, "7za.exe does not match the pinned SHA-256")
    passed("app-pin")
    return loader, app


def make_payload(work: Path) -> list[str]:
    src = work / "src"
    (src / "sub").mkdir(parents=True)
    out = bytearray()
    counter = 0
    while len(out) < PAYLOAD_BYTES:
        out += hashlib.sha256(b"wcos-7za-roundtrip:%d" % counter).digest()
        counter += 1
    (src / "random.bin").write_bytes(bytes(out[:PAYLOAD_BYTES]))
    (src / "hello.txt").write_bytes(b"hello from wcos-peload\n")
    (src / "sub" / "notes.txt").write_bytes(b"line\n" * 2000)
    return ["random.bin", "hello.txt", "sub/notes.txt"]


def run_app(loader: Path, app: Path, cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(cwd), "LANG": "C", "LC_ALL": "C"}
    return subprocess.run([str(loader), "--run", str(app), *args], cwd=cwd, env=env,
                          capture_output=True, text=True, errors="replace", timeout=STEP_TIMEOUT)


def expect_ok(r: subprocess.CompletedProcess[str], step: str) -> None:
    require(r.returncode == 0,
            f"{step} exited {r.returncode}; stdout tail={r.stdout[-300:]!r} stderr tail={r.stderr[-300:]!r}")


def roundtrip(loader: Path, app: Path, work: Path, names: list[str]) -> None:
    cmp_bin = shutil.which("cmp")
    require(cmp_bin is not None, "cmp is not installed")
    src = work / "src"
    for label, fmt in FORMATS:
        archive = work / f"roundtrip.{label}"
        expect_ok(run_app(loader, app, src, "a", f"-t{fmt}", str(archive), *names), f"{label} create")
        require(is_regular(archive) and archive.stat().st_size > 0, f"{label} archive missing")
        passed(f"{label}-create ({archive.stat().st_size} bytes)")
        r = run_app(loader, app, work, "l", str(archive))
        expect_ok(r, f"{label} list")
        for name in names:
            require(name.replace("/", os.sep) in r.stdout or name.replace("/", "\\") in r.stdout,
                    f"{label} list is missing {name}")
        passed(f"{label}-list")
        r = run_app(loader, app, work, "t", str(archive))
        expect_ok(r, f"{label} test")
        require("Everything is Ok" in r.stdout, f"{label} test did not report Everything is Ok")
        passed(f"{label}-test")
        out = work / f"out-{label}"
        expect_ok(run_app(loader, app, work, "x", f"-o{out}", "-y", str(archive)), f"{label} extract")
        passed(f"{label}-extract")
        for name in names:
            c = subprocess.run([cmp_bin, str(src / name), str(out / name)], capture_output=True, text=True)
            require(c.returncode == 0, f"{label} cmp mismatch for {name}: {c.stdout.strip()} {c.stderr.strip()}")
        passed(f"{label}-cmp ({len(names)} files)")


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    p = argparse.ArgumentParser(description="Round-trip pinned 7za.exe under wcos-peload.")
    p.add_argument("--stage", metavar="DIR", help="Stage an --extra-units injection directory at DIR")
    p.add_argument("--peload", metavar="PATH", help="With --stage, copy this wcos-peload instead of building one")
    p.add_argument("--guest", action="store_true", help="Run inside the guest unit")
    args = p.parse_args(argv)
    try:
        if args.stage:
            stage_bundle(Path(args.stage), Path(args.peload) if args.peload else None)
            return 0
        require(not args.guest or STAGED, "--guest needs a staged bundle")
        say(f"kernel {platform.release()} machine {platform.machine()}")
        loader, app = check_bundle_integrity()
        with tempfile.TemporaryDirectory(prefix="wcos-7za-roundtrip-") as td:
            work = Path(td)
            if not STAGED:
                loader = work / LOADER
                build_loader(loader)
            names = make_payload(work)
            roundtrip(loader, app, work, names)
        say("RESULT GUEST PASS" if args.guest else "RESULT HOST PASS")
        return 0
    except CheckFailed as exc:
        say(f"RESULT FAIL: {exc}")
        return 1
    except Exception as exc:  # report, never hang the unit
        say(f"RESULT ERROR: {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
