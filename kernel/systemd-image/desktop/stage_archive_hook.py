# SPDX-License-Identifier: MPL-2.0
"""Stage Security's archive scan hook and its scanner into a desktop rootfs.

Usage: python3 -B kernel/systemd-image/desktop/stage_archive_hook.py [--root-owner] ROOTFS

Files are copied unchanged from security/scanner-proto/. The launcher's separate
/usr/libexec/wcos/wcos_scan.py client is never written. No root privileges are
needed for a temporary root; the desktop image build passes --root-owner.
"""

from __future__ import annotations

import argparse
import os
import stat
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / "security" / "scanner-proto"
HOOK = Path("usr/libexec/wcos/archive_scan_hook.py")
SECURITY = Path("usr/lib/wcos/security")

# wcos_scan and its imports, including the signed-definitions path and the
# worker referenced by wcos_broker.
MODULES = (
    "wcos_scan",
    "archive_scan",
    "quarantine",
    "definitions",
    "wcos_broker",
    "ipc",
    "sandbox",
    "engine_worker",
)


def _regular(path: Path) -> None:
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"refusing non-regular file: {path}")


def _plan(source: Path) -> list[tuple[Path, Path, int]]:
    if source.is_symlink() or not source.is_dir():
        raise ValueError(f"missing or unsafe source directory: {source}")
    plan = [(source / f"{name}.py", SECURITY / f"{name}.py", 0o644) for name in MODULES]
    rules = source / "rules"
    if rules.is_symlink() or not rules.is_dir():
        raise ValueError(f"missing or unsafe rules directory: {rules}")
    for required in ("wcos-test.yar", "hashes.json"):
        _regular(rules / required)
    for base, dirs, files in os.walk(rules, followlinks=False):
        base_path = Path(base)
        for name in dirs:
            if (base_path / name).is_symlink():
                raise ValueError(f"refusing symlink: {base_path / name}")
        for name in sorted(files):
            path = base_path / name
            plan.append((path, SECURITY / path.relative_to(source), 0o644))
    # Install the entry point last, after its dependencies.
    plan.append((source / "archive_scan_hook.py", HOOK, 0o644))
    for src, _, _ in plan:
        _regular(src)
    return plan


def _check_destination(root: Path, dest: Path, final_file: bool) -> None:
    current = root
    parts = dest.relative_to(root).parts
    for index, part in enumerate(parts):
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            return
        if final_file and index == len(parts) - 1:
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"refusing unsafe destination file: {current}")
        elif not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing unsafe destination directory: {current}")


def stage(rootfs: str | Path, source: Path = SOURCE, root_owner: bool = False) -> list[Path]:
    raw = str(rootfs)
    if not raw or ".." in Path(raw).parts:
        raise ValueError("invalid rootfs path")
    root = Path(os.path.abspath(raw))
    if root == Path("/"):
        raise ValueError("refusing to stage into /")
    for path in (root, *root.parents):
        if path.is_symlink():
            raise ValueError(f"refusing symlink in rootfs path: {path}")
    if not root.is_dir():
        raise ValueError(f"rootfs is not a directory: {root}")
    for virtual in ("/dev", "/proc", "/sys"):
        if str(root) == virtual or str(root).startswith(virtual + "/"):
            raise ValueError(f"refusing system path: {root}")
    if not os.stat(root).st_mode & 0o222 or os.statvfs(root).f_flag & os.ST_RDONLY:
        raise ValueError(f"refusing read-only rootfs: {root}")

    plan = _plan(Path(source))
    contents = []
    for src, rel, mode in plan:
        dest = root / rel
        _check_destination(root, dest, True)
        fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as handle:
            contents.append((dest, handle.read(), mode))

    installed = []
    for dest, data, mode in contents:
        current = root
        for part in dest.parent.relative_to(root).parts:
            current = current / part
            if not current.exists():
                current.mkdir(mode=0o755)
                os.chmod(current, 0o755)
                if root_owner:
                    os.chown(current, 0, 0)
        fd, temporary = tempfile.mkstemp(prefix=".wcos-stage-", dir=dest.parent)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                os.fchmod(handle.fileno(), mode)
                if root_owner:
                    os.fchown(handle.fileno(), 0, 0)
            os.replace(temporary, dest)
        finally:
            if os.path.lexists(temporary):
                os.unlink(temporary)
        installed.append(dest)
    return installed


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("rootfs", help="existing rootfs directory")
    parser.add_argument("--root-owner", action="store_true", help="make installed files owned by root:root")
    args = parser.parse_args(argv)
    try:
        installed = stage(args.rootfs, root_owner=args.root_owner)
    except (OSError, ValueError) as exc:
        print(f"stage-archive-hook: {exc}", file=sys.stderr)
        return 2
    print(f"stage-archive-hook: installed {len(installed)} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
