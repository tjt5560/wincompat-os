# SPDX-License-Identifier: MPL-2.0
"""Stage Security Center status publishing into a desktop rootfs."""

from __future__ import annotations

import argparse
import importlib.util
import os
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = ROOT / "security/scanner-proto"
MODULES = (
    "amsi_stub", "app_permissions", "app_receipts", "archive_scan",
    "behavioural_cli", "behavioural_rules", "crash_rollback", "definitions",
    "ipc", "precompiled_rules", "quarantine", "sandbox",
    "security_center_status", "wcos_broker", "wcos_dbus", "wcos_defs",
    "wcos_scan",
)


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ValueError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def stage(rootfs: str | Path, source: Path = SOURCE, root_owner: bool = False) -> list[Path]:
    helpers = load("wcos_status_staging_helpers", HERE / "stage_archive_hook.py")
    publisher = load("wcos_status_publisher_staging", HERE / "wcos_security_status_publisher.py")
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

    publisher.check_path(root, root / "etc")
    for name in ("etc/group", "etc/passwd"):
        helpers._regular(root / name)
    publisher.check_accounts(root)

    plan = [
        (Path(source) / f"{name}.py", Path("usr/lib/wcos/security") / f"{name}.py")
        for name in MODULES
    ]
    plan += [
        (HERE / "wcos_security_status_publisher.py", Path("usr/libexec/wcos/wcos_security_status_publisher.py")),
        (HERE / "wcos-security-status.tmpfiles.conf", Path("usr/lib/tmpfiles.d/wcos-security-status.conf")),
        (HERE / "wcos-security-status.service", Path("etc/systemd/system/wcos-security-status.service")),
        (HERE / "wcos-desktop.service", Path("etc/systemd/system/wcos-desktop.service")),
        # Optional firewall collector: install without enabling any of its units.
        (Path(source) / "firewall_live_collector.py", Path("usr/libexec/wcos/firewall_live_collector.py")),
        (HERE / "wcos-firewall-collector.service", Path("etc/systemd/system/wcos-firewall-collector.service")),
        (HERE / "wcos-firewall-collector.timer", Path("etc/systemd/system/wcos-firewall-collector.timer")),
        (HERE / "wcos-security-status-firewall.conf", Path("usr/lib/wcos/optional/wcos-security-status-firewall.conf")),
    ]
    contents = []
    for src, rel in plan:
        helpers._regular(src)
        dest = root / rel
        helpers._check_destination(root, dest, True)
        fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as handle:
            contents.append((dest, handle.read()))

    link = root / "etc/systemd/system/multi-user.target.wants/wcos-security-status.service"
    target = "/etc/systemd/system/wcos-security-status.service"
    helpers._check_destination(root, link.parent, False)
    if os.path.lexists(link):
        if not link.is_symlink() or os.readlink(link) != target:
            raise ValueError(f"refusing unexpected service enablement path: {link}")

    def ensure(directory: Path) -> None:
        current = root
        for part in directory.relative_to(root).parts:
            current = current / part
            if not current.exists():
                current.mkdir(mode=0o755)
                os.chmod(current, 0o755)
                if root_owner:
                    os.chown(current, 0, 0)

    for dest, data in contents:
        ensure(dest.parent)
        fd, temporary = tempfile.mkstemp(prefix=".wcos-stage-", dir=dest.parent)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                os.fchmod(handle.fileno(), 0o644)
                if root_owner:
                    os.fchown(handle.fileno(), 0, 0)
            os.replace(temporary, dest)
        finally:
            if os.path.lexists(temporary):
                os.unlink(temporary)

    ensure(link.parent)
    if not link.is_symlink():
        link.symlink_to(target)
        if root_owner:
            os.lchown(link, 0, 0)
    return [dest for dest, _ in contents]


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rootfs", help="existing rootfs directory")
    parser.add_argument("--root-owner", action="store_true", help="make installed files owned by root:root")
    args = parser.parse_args(argv)
    try:
        installed = stage(args.rootfs, root_owner=args.root_owner)
    except (OSError, ValueError) as exc:
        print(f"stage-security-status: {exc}", file=sys.stderr)
        return 2
    print(f"stage-security-status: installed {len(installed)} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
