#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Build an ABI-locked systemd-sysext image for optional WCOS NVIDIA GPU drivers.

Design reference: docs/kernel/GPU_DRIVER_PACKAGING.md (Section 4 & 5).
Clean-room scaffold: never bundles or downloads proprietary binaries by itself;
operators / CI supply prebuilt, signed kernel modules and matching userspace files
fetched from official upstream releases and pinned by SHA-256.

Zero-sudo:
  - --format ext4     builds a read-only ext4 .raw image via mke2fs -d (default)
  - --format squashfs builds a squashfs .raw image via mksquashfs (if installed)
  - --format dir      stages the extension directory tree without packing .raw
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SUPPORTED_BRANCHES: dict[str, dict[str, str]] = {
    "nvidia-open": {
        "package": "nvidia-open-wcos",
        "architectures": "Turing and newer (GTX 16-series, RTX 20/30/40/50+)",
        "license_note": "MIT/GPLv2 Open GPU Kernel Modules + matching NVIDIA userspace",
    },
    "nvidia-580": {
        "package": "nvidia-580-wcos",
        "architectures": "Maxwell, Pascal, Volta (GTX 900/10-series, Titan V)",
        "license_note": "NVIDIA 580.xx legacy proprietary branch (opt-in)",
    },
}

REQUIRED_MODULES = (
    "nvidia",
    "nvidia-modeset",
    "nvidia-drm",
    "nvidia-uvm",
)

NVIDIA_KERNEL_CMDLINE = (
    "modprobe.blacklist=nouveau nvidia_drm.modeset=1 nvidia_drm.fbdev=1"
)

SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._+-]+$")


FORBIDDEN_PREFIXES = ("/dev", "/proc", "/sys")
MAX_HASH_BYTES = 1024 * 1024 * 1024


USER_PATH_PII_RE = re.compile(
    r"""([/\\](?:home|Users|run[/\\]media|media|mnt)[/\\]|[A-Za-z]:[/\\]+Users[/\\]+)[^/\\\s'"\,;]+|(?:(?<=file://localhost)|(?<![A-Za-z0-9_]))[/\\]root(?:[/\\][^/\\\s'"\,;]*|(?![A-Za-z0-9_-]))""",
    re.IGNORECASE,
)


def _decode_pct_ascii(text: str) -> str:
    cur = text
    for _ in range(4):
        nxt = re.sub(
            r"(?i)%(?:u00)?([0-9A-Fa-f]{2})|&#(?:x([0-9A-Fa-f]{1,4})|([0-9]{1,4}));|&(bsol|sol);",
            lambda m: (
                chr(int(m.group(1), 16)) if (m.group(1) and 0x20 <= int(m.group(1), 16) <= 0x7E)
                else chr(int(m.group(2), 16)) if (m.group(2) and 0x20 <= int(m.group(2), 16) <= 0x7E)
                else chr(int(m.group(3), 10)) if (m.group(3) and 0x20 <= int(m.group(3), 10) <= 0x7E)
                else ("\\" if (m.group(4) or "").lower() == "bsol" else "/" if m.group(4) else m.group(0))
            ),
            cur,
        )
        if nxt == cur:
            break
        cur = nxt
    return cur


def _redact_user_path(text: str) -> str:
    _repl = lambda m: f"{m.group(1)}[REDACTED]" if m.group(1) else "/<user-dir>"
    raw = str(text)
    if "%" in raw or "&" in raw:
        dec = _decode_pct_ascii(raw)
        if dec != raw:
            dec_out = USER_PATH_PII_RE.sub(_repl, dec)
            if dec_out != dec:
                return dec_out
    out = USER_PATH_PII_RE.sub(_repl, raw)
    return out


def _is_readonly_fs(path: Path) -> bool:
    probe = path
    while not os.path.lexists(str(probe)) and probe != probe.parent:
        probe = probe.parent
    try:
        lst = os.lstat(str(probe))
    except OSError:
        return False
    if stat.S_ISLNK(lst.st_mode):
        return False
    if stat.S_ISDIR(lst.st_mode) and (stat.S_IMODE(lst.st_mode) & 0o222) == 0:
        return True
    try:
        st = os.statvfs(probe)
    except OSError:
        return False
    flag = getattr(st, "f_flag", None)
    return isinstance(flag, int) and bool(flag & getattr(os, "ST_RDONLY", 1))


def _assert_writable_dir(path: Path, label: str = "output-dir") -> None:
    probe = path
    while not os.path.lexists(str(probe)) and probe != probe.parent:
        probe = probe.parent
    if os.path.lexists(str(probe)):
        lst = os.lstat(str(probe))
        if stat.S_ISLNK(lst.st_mode):
            raise ValueError(f"{label}: symlinked ancestor refused: {_redact_user_path(probe)}")
        if (stat.S_IMODE(lst.st_mode) & 0o222) == 0:
            raise PermissionError(f"{label}: read-only directory refused: {_redact_user_path(probe)}")
    if _is_readonly_fs(path):
        raise PermissionError(f"{label}: read-only filesystem refused: {_redact_user_path(path)}")


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, errno.ENOSYS):
            raise


def _assert_safe_path(path: Path, label: str = "path") -> None:
    raw = str(path)
    if not raw.strip() or "\x00" in raw or any(ord(c) < 32 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"{label}: empty, NUL, or control-char path refused")
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: path traversal refused: {_redact_user_path(raw)}")
    if path.is_symlink():
        raise ValueError(f"{label}: symlink refused: {_redact_user_path(raw)}")
    try:
        lst = os.lstat(raw)
    except OSError:
        lst = None
    if lst is not None and (stat.S_ISFIFO(lst.st_mode) or stat.S_ISSOCK(lst.st_mode) or stat.S_ISCHR(lst.st_mode) or stat.S_ISBLK(lst.st_mode)):
        raise ValueError(f"{label}: special file refused: {_redact_user_path(raw)}")
    for ancestor in path.parents:
        if ancestor == Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise ValueError(f"{label}: symlinked ancestor refused: {ancestor}")
        if ancestor.exists() and not ancestor.is_dir():
            raise ValueError(f"{label}: non-directory ancestor refused: {ancestor}")
    for candidate in (raw, raw.replace("\\", "/"), os.path.normpath(raw), str(path.resolve(strict=False))):
        norm = "/" + candidate.lstrip("/") if candidate.startswith("/") else candidate
        for forbidden in FORBIDDEN_PREFIXES:
            if norm == forbidden or norm.startswith(forbidden + "/"):
                raise ValueError(f"{label}: system path refused: {_redact_user_path(raw)}")


def _atomic_write_text(dest: Path, text: str, mode: int = 0o600) -> None:
    _assert_safe_path(dest, "output")
    if dest.exists() and dest.is_dir():
        raise ValueError(f"refusing to overwrite directory: {dest}")
    _assert_writable_dir(dest.parent, "output")
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp_name = str(dest.parent / f".wcos-sysext-{os.getpid()}-{secrets.token_hex(6)}.tmp")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(tmp_name, flags, mode)
    try:
        _best_effort_fchmod(fd, mode)
        raw = text.encode("utf-8")
        view = memoryview(raw)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(f"short write to {tmp_name}")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, str(dest))
    except Exception:
        if fd >= 0:
            os.close(fd)
        if os.path.lexists(tmp_name):
            os.unlink(tmp_name)
        raise


def sha256_file(path: Path, max_bytes: int = MAX_HASH_BYTES) -> str:
    _assert_safe_path(path, "sha256_file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {path}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"unreadable file refused: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} byte cap: {path}")
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"file exceeded {max_bytes} byte cap while reading: {path}")
            h.update(chunk)
        return h.hexdigest()
    finally:
        os.close(fd)


def find_tool(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for sbin in ("/usr/sbin", "/sbin"):
        cand = Path(sbin) / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def validate_token(label: str, value: str) -> str:
    if not value or not SAFE_TOKEN_RE.match(value) or ".." in value:
        raise ValueError(f"invalid {label}: {value!r}")
    return value


def module_stem(filename: str) -> str | None:
    for suffix in (".ko.zst", ".ko.xz", ".ko.gz", ".ko"):
        if filename.endswith(suffix):
            return filename[: -len(suffix)]
    return None


def discover_modules(modules_dir: Path) -> dict[str, Path]:
    if not modules_dir.is_dir():
        raise ValueError(f"modules directory does not exist: {modules_dir}")
    found: dict[str, Path] = {}
    for entry in sorted(modules_dir.iterdir()):
        if not entry.is_file() or entry.is_symlink():
            continue
        stem = module_stem(entry.name)
        if stem is None:
            continue
        if stem in found:
            raise ValueError(
                f"duplicate module {stem!r}: {found[stem].name} and {entry.name}"
            )
        found[stem] = entry
    missing = [m for m in REQUIRED_MODULES if m not in found]
    if missing:
        raise ValueError(
            f"missing required kernel module(s) in {modules_dir}: {', '.join(missing)}"
        )
    return found


def extension_name(branch: str, driver_version: str, kernel_release: str) -> str:
    return f"wcos-{branch}-{driver_version}-{kernel_release}"


def render_boot_snippet(
    ext_name: str,
    branch: str,
    driver_version: str,
    kernel_release: str,
) -> str:
    return (
        f"# systemd-boot options for {ext_name}\n"
        f"# Active NVIDIA slot appends:\n"
        f"#   {NVIDIA_KERNEL_CMDLINE}\n"
        f"# Base slot keeps `nouveau` intact so removing /var/lib/extensions/{ext_name}.raw\n"
        f"# or selecting the fallback entry restores `WCOS Safe Graphics (nouveau)` immediately.\n"
        f"title   WCOS ({kernel_release}, {branch} {driver_version})\n"
        f"options {NVIDIA_KERNEL_CMDLINE}\n"
        f"\n"
        f"# Fallback entry (always preserved in base A/B slot):\n"
        f"title   WCOS Safe Graphics (nouveau)\n"
        f"options systemd.sysext=0\n"
    )


def copy_userspace_tree(src_root: Path, dst_usr: Path) -> list[str]:
    copied: list[str] = []
    if not src_root.is_dir():
        raise ValueError(f"userspace directory does not exist: {src_root}")
    for root, dirs, files in os.walk(src_root):
        dirs.sort()
        files.sort()
        rel_dir = Path(root).relative_to(src_root)
        # Allow callers to pass either a tree rooted at usr/ or directly at share/lib/bin
        if rel_dir.parts and rel_dir.parts[0] == "usr":
            target_rel_dir = Path(*rel_dir.parts[1:]) if len(rel_dir.parts) > 1 else Path(".")
        else:
            target_rel_dir = rel_dir
        for fname in files:
            src_file = Path(root) / fname
            if src_file.is_symlink():
                raise ValueError(f"refusing symlink in userspace tree: {src_file}")
            if not stat.S_ISREG(src_file.lstat().st_mode):
                raise ValueError(f"refusing non-regular file in userspace tree: {src_file}")
            dst_file = dst_usr / target_rel_dir / fname
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src_file, dst_file)
            copied.append(str(Path("usr") / target_rel_dir / fname))
    return copied


def stage_sysext_tree(
    stage_dir: Path,
    *,
    branch: str,
    driver_version: str,
    kernel_release: str,
    modules: dict[str, Path],
    userspace_dir: Path | None,
    abi_file: Path | None,
    os_id: str,
    os_version: str,
    arch: str,
) -> tuple[str, dict[str, Any]]:
    ext_name = extension_name(branch, driver_version, kernel_release)
    branch_meta = SUPPORTED_BRANCHES[branch]

    abi_sha256 = sha256_file(abi_file) if abi_file is not None else ""

    usr_dir = stage_dir / "usr"
    ext_rel_dir = usr_dir / "lib" / "extension-release.d"
    mod_dst_dir = usr_dir / "lib" / "modules" / kernel_release / "updates" / "wcos-gpu"
    modprobe_dir = usr_dir / "lib" / "modprobe.d"
    meta_dir = usr_dir / "share" / "wcos-gpu"

    for d in (ext_rel_dir, mod_dst_dir, modprobe_dir, meta_dir):
        d.mkdir(parents=True, exist_ok=True)

    # 1. extension-release.<name> (systemd-sysext contract + WCOS ABI lock)
    ext_rel_lines = [
        f"ID={os_id}",
        f"VERSION_ID={os_version}",
        f"ARCHITECTURE={arch}",
        "EXTENSION_RELOAD_MANAGER=0",
        f"WCOS_GPU_BRANCH={branch}",
        f"WCOS_GPU_PACKAGE={branch_meta['package']}",
        f"WCOS_DRIVER_VERSION={driver_version}",
        f"WCOS_KERNEL_RELEASE={kernel_release}",
    ]
    if abi_sha256:
        ext_rel_lines.append(f"WCOS_KERNEL_ABI_SHA256={abi_sha256}")
    ext_rel_path = ext_rel_dir / f"extension-release.{ext_name}"
    ext_rel_path.write_text("\n".join(ext_rel_lines) + "\n", encoding="utf-8")

    # 2. Kernel modules under usr/lib/modules/<kver>/updates/wcos-gpu/
    packaged_modules: list[str] = []
    for stem in sorted(modules.keys()):
        src = modules[stem]
        dst = mod_dst_dir / src.name
        shutil.copyfile(src, dst)
        packaged_modules.append(
            f"usr/lib/modules/{kernel_release}/updates/wcos-gpu/{src.name}"
        )

    # 3. modprobe.d drop-in (blacklists nouveau while extension is active)
    modprobe_path = modprobe_dir / "60-wcos-nvidia.conf"
    modprobe_path.write_text(
        "# Managed by WCOS GPU systemd-sysext; base slot keeps nouveau intact.\n"
        "blacklist nouveau\n"
        "options nvidia_drm modeset=1 fbdev=1\n",
        encoding="utf-8",
    )

    # 4. Optional userspace files (Vulkan ICD, EGL vendor JSON, libraries)
    userspace_files: list[str] = []
    if userspace_dir is not None:
        userspace_files = copy_userspace_tree(userspace_dir, usr_dir)

    # 5. Boot snippet reference
    boot_snippet_path = meta_dir / f"{ext_name}.boot-snippet.conf"
    boot_snippet_path.write_text(
        render_boot_snippet(ext_name, branch, driver_version, kernel_release),
        encoding="utf-8",
    )

    # 6. Deterministic file hash inventory (everything except the manifest itself)
    files_sha256: dict[str, str] = {}
    for root, dirs, files in os.walk(stage_dir):
        dirs.sort()
        files.sort()
        for fname in files:
            fpath = Path(root) / fname
            rel = fpath.relative_to(stage_dir).as_posix()
            files_sha256[rel] = sha256_file(fpath)

    manifest: dict[str, Any] = {
        "schema_version": 1,
        "extension_name": ext_name,
        "branch": branch,
        "package": branch_meta["package"],
        "architectures": branch_meta["architectures"],
        "driver_version": driver_version,
        "kernel_release": kernel_release,
        "kernel_abi_sha256": abi_sha256 or None,
        "os_id": os_id,
        "os_version": os_version,
        "arch": arch,
        "kernel_cmdline": NVIDIA_KERNEL_CMDLINE,
        "safe_graphics_fallback": "WCOS Safe Graphics (nouveau)",
        "required_modules": list(REQUIRED_MODULES),
        "packaged_modules": packaged_modules,
        "userspace_files": sorted(userspace_files),
        "files_sha256": files_sha256,
    }
    manifest_path = meta_dir / f"{ext_name}.manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8"
    )
    return ext_name, manifest


def build_ext4_raw(stage_dir: Path, raw_path: Path) -> None:
    mke2fs = find_tool("mke2fs")
    if not mke2fs:
        raise RuntimeError("mke2fs not found on PATH or /usr/sbin")

    total_bytes = sum(
        p.stat().st_size for p in stage_dir.rglob("*") if p.is_file()
    )
    # Minimum 8 MiB ext4 image with headroom for inodes/metadata
    size_mib = max(8, (total_bytes // (1024 * 1024)) + 8)
    tmp_raw = raw_path.parent / f".wcos-sysext-{os.getpid()}-{secrets.token_hex(6)}.raw.tmp"
    try:
        with tmp_raw.open("wb") as f:
            f.truncate(size_mib * 1024 * 1024)

        cmd = [
            mke2fs,
            "-q",
            "-t",
            "ext4",
            "-d",
            str(stage_dir),
            "-L",
            "wcos-sysext",
            "-O",
            "^has_journal",
            str(tmp_raw),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"mke2fs failed ({res.returncode}): {res.stderr.strip()}")
        os.replace(tmp_raw, raw_path)
    except Exception:
        try:
            tmp_raw.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def build_squashfs_raw(stage_dir: Path, raw_path: Path) -> None:
    mksquashfs = find_tool("mksquashfs")
    if not mksquashfs:
        raise RuntimeError("mksquashfs not found; use --format ext4 or --format dir")
    tmp_raw = raw_path.parent / f".wcos-sysext-{os.getpid()}-{secrets.token_hex(6)}.raw.tmp"
    try:
        cmd = [
            mksquashfs,
            str(stage_dir),
            str(tmp_raw),
            "-noappend",
            "-comp",
            "zstd",
            "-all-root",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"mksquashfs failed ({res.returncode}): {res.stderr.strip()}")
        os.replace(tmp_raw, raw_path)
    except Exception:
        try:
            tmp_raw.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Build an ABI-locked WCOS GPU systemd-sysext package."
    )
    p.add_argument(
        "--branch",
        required=True,
        help="NVIDIA branch: nvidia-open (Turing+) or nvidia-580 (Maxwell/Pascal/Volta)",
    )
    p.add_argument("--driver-version", required=True, help="Upstream driver version, e.g. 580.95.05")
    p.add_argument("--kernel-release", required=True, help="Exact target kernel release, e.g. 7.3.9-wcos")
    def _cli_path(raw: str) -> Path:
        if not raw.strip() or "\x00" in raw or any(ord(c) < 32 or ord(c) == 0x7F for c in raw):
            raise argparse.ArgumentTypeError("empty, whitespace, or control-char path refused")
        return Path(raw)
    p.add_argument("--modules-dir", required=True, type=_cli_path, help="Directory with prebuilt .ko/.ko.zst modules")
    p.add_argument("--userspace-dir", type=_cli_path, default=None, help="Optional userspace files directory")
    p.add_argument(
        "--abi-file",
        type=_cli_path,
        default=None,
        help="Optional kernel Module.symvers (or .config) to pin WCOS_KERNEL_ABI_SHA256",
    )
    p.add_argument("--output-dir", required=True, type=_cli_path, help="Output directory for .raw, .sha256, and manifest")
    p.add_argument(
        "--format",
        choices=("ext4", "squashfs", "dir"),
        default="ext4",
        help="Output sysext format (default: ext4 zero-sudo .raw)",
    )
    p.add_argument("--os-id", default="wcos", help="ID= value in extension-release (default: wcos)")
    p.add_argument("--os-version", default="_any", help="VERSION_ID= value (default: _any)")
    p.add_argument("--arch", default="x86-64", help="ARCHITECTURE= value (default: x86-64)")
    p.add_argument("--json", action="store_true", help="Emit JSON build summary")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = parse_args(argv)
    if args.branch not in SUPPORTED_BRANCHES:
        print(
            f"error: unsupported GPU branch {args.branch!r}; "
            f"supported: {', '.join(sorted(SUPPORTED_BRANCHES))} "
            f"(340.xx/legacy Tesla stays on nouveau Desktop-only)",
            file=sys.stderr,
        )
        return 2

    try:
        drv_ver = validate_token("driver-version", args.driver_version)
        kver = validate_token("kernel-release", args.kernel_release)
        os_id = validate_token("os-id", args.os_id)
        os_ver = validate_token("os-version", args.os_version)
        arch = validate_token("arch", args.arch)
        _assert_safe_path(args.modules_dir, "modules-dir")
        _assert_safe_path(args.output_dir, "output-dir")
        if args.output_dir.resolve(strict=False) == Path("/"):
            raise ValueError("output-dir: refusing root directory")
        if args.output_dir.exists() and not args.output_dir.is_dir():
            raise ValueError(f"output-dir: exists and is not a directory: {_redact_user_path(args.output_dir)}")
        if args.userspace_dir is not None:
            _assert_safe_path(args.userspace_dir, "userspace-dir")
            if not args.userspace_dir.is_dir():
                raise ValueError(f"userspace-dir: must be an existing directory: {_redact_user_path(args.userspace_dir)}")
        if args.abi_file is not None:
            _assert_safe_path(args.abi_file, "abi-file")
            if not args.abi_file.is_file() or not stat.S_ISREG(args.abi_file.lstat().st_mode):
                raise ValueError(f"abi-file must be a regular file: {args.abi_file}")
        modules = discover_modules(args.modules_dir)
    except (ValueError, OSError) as exc:
        print(f"error: {_redact_user_path(str(exc))}", file=sys.stderr)
        return 2

    try:
        _assert_writable_dir(args.output_dir, "output-dir")
        args.output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        ext_name = extension_name(args.branch, drv_ver, kver)

        if args.format == "dir":
            stage_dir = args.output_dir / ext_name
            if stage_dir.is_symlink():
                raise ValueError(f"output-dir: refusing symlink target: {_redact_user_path(stage_dir)}")
            tmp_stage = args.output_dir / f".wcos-sysext-stage-{os.getpid()}-{secrets.token_hex(6)}"
            tmp_stage.mkdir(mode=0o700, parents=False, exist_ok=False)
            try:
                _, manifest = stage_sysext_tree(
                    tmp_stage,
                    branch=args.branch,
                    driver_version=drv_ver,
                    kernel_release=kver,
                    modules=modules,
                    userspace_dir=args.userspace_dir,
                    abi_file=args.abi_file,
                    os_id=os_id,
                    os_version=os_ver,
                    arch=arch,
                )
                manifest_sidecar = args.output_dir / f"{ext_name}.manifest.json"
                _atomic_write_text(
                    manifest_sidecar,
                    json.dumps(manifest, indent=2, sort_keys=True, allow_nan=False) + "\n",
                    mode=0o600,
                )
                if stage_dir.exists():
                    shutil.rmtree(stage_dir)
                os.replace(tmp_stage, stage_dir)
            except Exception:
                shutil.rmtree(tmp_stage, ignore_errors=True)
                raise
            result = {
                "status": "ok",
                "format": "dir",
                "extension_name": ext_name,
                "artifact_path": str(stage_dir),
                "manifest_path": str(manifest_sidecar),
                "kernel_release": kver,
                "kernel_abi_sha256": manifest["kernel_abi_sha256"],
            }
        else:
            with tempfile.TemporaryDirectory(prefix="wcos-sysext-") as tmp:
                stage_dir = Path(tmp) / ext_name
                stage_dir.mkdir()
                _, manifest = stage_sysext_tree(
                    stage_dir,
                    branch=args.branch,
                    driver_version=drv_ver,
                    kernel_release=kver,
                    modules=modules,
                    userspace_dir=args.userspace_dir,
                    abi_file=args.abi_file,
                    os_id=os_id,
                    os_version=os_ver,
                    arch=arch,
                )
                raw_path = args.output_dir / f"{ext_name}.raw"
                if args.format == "ext4":
                    build_ext4_raw(stage_dir, raw_path)
                else:
                    build_squashfs_raw(stage_dir, raw_path)

            raw_sha = sha256_file(raw_path)
            sha_path = args.output_dir / f"{ext_name}.raw.sha256"
            _atomic_write_text(sha_path, f"{raw_sha}  {raw_path.name}\n", mode=0o600)

            manifest_sidecar = args.output_dir / f"{ext_name}.manifest.json"
            _atomic_write_text(
                manifest_sidecar,
                json.dumps(manifest, indent=2, sort_keys=True, allow_nan=False) + "\n",
                mode=0o600,
            )
            result = {
                "status": "ok",
                "format": args.format,
                "extension_name": ext_name,
                "artifact_path": str(raw_path),
                "sha256": raw_sha,
                "sha256_path": str(sha_path),
                "manifest_path": str(manifest_sidecar),
                "kernel_release": kver,
                "kernel_abi_sha256": manifest["kernel_abi_sha256"],
            }
    except RuntimeError as exc:
        print(f"error: {_redact_user_path(str(exc))}", file=sys.stderr)
        return 1
    except (ValueError, OSError) as exc:
        print(f"error: {_redact_user_path(str(exc))}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
    else:
        print(f"BUILT: {_redact_user_path(result['artifact_path'])} (format={result['format']}, kver={kver})")
        if "sha256" in result:
            print(f"SHA256: {result['sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
