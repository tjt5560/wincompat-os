#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Generate and verify reproducible build manifests for WCOS desktop images.

Records SHA-256 hashes and sizes for staged desktop components (wcos-shell,
wcos-explorer, wcos-open-gate, open-gate.json, wcos-open, wcos-hung.exe),
alongside the image and kernel digests, without wall-clock timestamps or
host-specific paths.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import stat
import sys
import tempfile
from typing import Any

SCHEMA_VERSION = 1

COMPONENT_SPECS: tuple[tuple[str, str, bool], ...] = (
    ("wcos-explorer", "/usr/bin/wcos-explorer", False),
    ("wcos-hung", "/usr/lib/wcos/wcos-hung.exe", True),
    ("wcos-open", "/usr/bin/wcos-open", True),
    ("wcos-open-gate", "/usr/lib/wcos/security/wcos_open_gate.py", True),
    ("wcos-open-gate-config", "/etc/wcos/security/open-gate.json", True),
    ("wcos-shell", "/usr/libexec/wcos/wcos-shell", True),
)


class ManifestError(RuntimeError):
    """Raised when a manifest input is missing, unsafe, or fails verification."""


def _validate_source_name(name: str, label: str) -> str:
    if not name:
        return ""
    if "/" in name or "\\" in name or name in (".", ".."):
        raise ManifestError(f"unsafe {label} source name: {name!r}")
    return name


def _open_regular_nofollow(path: pathlib.Path) -> tuple[int, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ManifestError(f"cannot open {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ManifestError(f"not a regular file: {path}")
    except Exception:
        os.close(fd)
        raise
    return fd, st


def _hash_regular_file(path: pathlib.Path) -> tuple[str, int, bytes | None]:
    fd, st = _open_regular_nofollow(path)
    h = hashlib.sha256()
    total = 0
    try:
        with os.fdopen(fd, "rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
                total += len(chunk)
    except OSError as exc:
        raise ManifestError(f"failed reading {path}: {exc}") from exc
    if total != st.st_size:
        raise ManifestError(f"size changed while hashing {path}: {total} != {st.st_size}")
    return h.hexdigest(), total, None


def _resolve_in_rootfs(rootfs: pathlib.Path, guest_path: str) -> pathlib.Path:
    if not guest_path.startswith("/"):
        raise ManifestError(f"guest path must be absolute: {guest_path!r}")
    parts = [p for p in guest_path.split("/") if p]
    if any(p in (".", "..") for p in parts):
        raise ManifestError(f"unsafe guest path: {guest_path!r}")
    cur = rootfs
    for part in parts[:-1]:
        cur = cur / part
        if cur.is_symlink():
            raise ManifestError(f"symlinked directory in rootfs path: {guest_path}")
    target = cur / parts[-1]
    if target.is_symlink():
        raise ManifestError(f"symlinked component file is not allowed: {guest_path}")
    return target


def _parse_open_gate_enabled(path: pathlib.Path) -> bool:
    fd, _ = _open_regular_nofollow(path)
    try:
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read(65536)
    except OSError as exc:
        raise ManifestError(f"failed reading open-gate config {path}: {exc}") from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"invalid JSON in open-gate config: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("enabled"), bool):
        raise ManifestError("open-gate.json must contain a boolean 'enabled' field")
    return data["enabled"]


def _parse_flag(value: str, name: str) -> bool:
    if value in ("0", "false", "False"):
        return False
    if value in ("1", "true", "True"):
        return True
    raise ManifestError(f"invalid boolean flag for {name}: {value!r}")


def build_manifest(
    rootfs: pathlib.Path,
    *,
    image: pathlib.Path | None = None,
    kernel: pathlib.Path | None = None,
    git_rev: str = "unknown",
    wcos_wine: bool = True,
    wcos_desktop: bool = True,
    wcos_data: bool = False,
    root_label: str = "WCOS-TEST-ONLY",
    shell_source: str = "",
    explorer_source: str = "",
) -> dict[str, Any]:
    if not rootfs.is_dir() or rootfs.is_symlink():
        raise ManifestError(f"rootfs must be a real directory: {rootfs}")

    shell_source = _validate_source_name(shell_source, "wcos-shell")
    explorer_source = _validate_source_name(explorer_source, "wcos-explorer")

    components: dict[str, dict[str, Any]] = {}
    for name, guest_path, base_required in COMPONENT_SPECS:
        required = base_required
        if name == "wcos-hung" and not wcos_desktop:
            required = False
        if name == "wcos-explorer" and explorer_source:
            required = True

        target = _resolve_in_rootfs(rootfs, guest_path)
        if not target.exists():
            if required:
                raise ManifestError(f"missing required component {name} ({guest_path})")
            entry: dict[str, Any] = {
                "guest_path": guest_path,
                "present": False,
                "sha256": None,
                "size_bytes": None,
            }
            components[name] = entry
            continue

        digest, size_bytes, _ = _hash_regular_file(target)
        entry = {
            "guest_path": guest_path,
            "present": True,
            "sha256": digest,
            "size_bytes": size_bytes,
        }
        if name == "wcos-shell" and shell_source:
            entry["source_name"] = shell_source
        elif name == "wcos-explorer" and explorer_source:
            entry["source_name"] = explorer_source
        elif name == "wcos-open-gate-config":
            entry["enabled"] = _parse_open_gate_enabled(target)
        components[name] = entry

    manifest: dict[str, Any] = {
        "components": components,
        "schema_version": SCHEMA_VERSION,
        "variant": {
            "git_rev": git_rev or "unknown",
            "root_label": root_label,
            "wcos_data": wcos_data,
            "wcos_desktop": wcos_desktop,
            "wcos_wine": wcos_wine,
        },
    }

    if image is not None:
        if image.is_symlink():
            raise ManifestError(f"image path must not be a symlink: {image}")
        img_sha, img_size, _ = _hash_regular_file(image)
        manifest["image"] = {
            "name": image.name,
            "sha256": img_sha,
            "size_bytes": img_size,
        }

    if kernel is not None:
        if kernel.is_symlink():
            raise ManifestError(f"kernel path must not be a symlink: {kernel}")
        k_sha, k_size, _ = _hash_regular_file(kernel)
        manifest["kernel"] = {
            "name": kernel.name,
            "sha256": k_sha,
            "size_bytes": k_size,
        }

    return manifest


def serialize_manifest(manifest: dict[str, Any]) -> str:
    return json.dumps(manifest, sort_keys=True, indent=2) + "\n"


def write_manifest_atomic(output: pathlib.Path, manifest: dict[str, Any]) -> None:
    parent = output.parent
    if not parent.is_dir() or parent.is_symlink():
        raise ManifestError(f"output parent must be a real directory: {parent}")
    if output.is_symlink():
        raise ManifestError(f"refusing to overwrite symlinked output: {output}")

    payload = serialize_manifest(manifest).encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=".manifest.", suffix=".tmp", dir=str(parent))
    tmp_path = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, output)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def verify_manifest(
    manifest_path: pathlib.Path,
    rootfs: pathlib.Path,
    *,
    image: pathlib.Path | None = None,
    kernel: pathlib.Path | None = None,
) -> list[str]:
    if manifest_path.is_symlink():
        raise ManifestError(f"manifest path must not be a symlink: {manifest_path}")
    fd, _ = _open_regular_nofollow(manifest_path)
    try:
        with os.fdopen(fd, "rb") as fh:
            recorded = json.loads(fh.read().decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"cannot parse manifest {manifest_path}: {exc}") from exc

    errors: list[str] = []
    if not isinstance(recorded, dict) or recorded.get("schema_version") != SCHEMA_VERSION:
        return [f"unsupported schema_version: {recorded.get('schema_version') if isinstance(recorded, dict) else type(recorded).__name__}"]

    variant = recorded.get("variant")
    if not isinstance(variant, dict):
        return ["missing or invalid 'variant' object"]

    comps = recorded.get("components")
    if not isinstance(comps, dict):
        return ["missing or invalid 'components' object"]

    for name, guest_path, base_required in COMPONENT_SPECS:
        rec = comps.get(name)
        if not isinstance(rec, dict):
            errors.append(f"missing component record: {name}")
            continue
        if rec.get("guest_path") != guest_path:
            errors.append(f"{name}: unexpected guest_path {rec.get('guest_path')!r} != {guest_path!r}")
            continue
        try:
            target = _resolve_in_rootfs(rootfs, guest_path)
        except ManifestError as exc:
            errors.append(f"{name}: {exc}")
            continue

        expected_present = bool(rec.get("present"))
        if not target.exists():
            if expected_present or (base_required and not (name == "wcos-hung" and not variant.get("wcos_desktop", True))):
                errors.append(f"{name}: missing in rootfs ({guest_path})")
            continue

        if not expected_present:
            errors.append(f"{name}: present in rootfs ({guest_path}) but manifest says absent")
            continue

        try:
            actual_sha, actual_size, _ = _hash_regular_file(target)
        except ManifestError as exc:
            errors.append(f"{name}: {exc}")
            continue

        if actual_sha != rec.get("sha256"):
            errors.append(f"{name}: sha256 mismatch ({actual_sha} != {rec.get('sha256')})")
        if actual_size != rec.get("size_bytes"):
            errors.append(f"{name}: size mismatch ({actual_size} != {rec.get('size_bytes')})")
        if name == "wcos-open-gate-config":
            try:
                actual_enabled = _parse_open_gate_enabled(target)
                if actual_enabled is not rec.get("enabled"):
                    errors.append(f"{name}: enabled mismatch ({actual_enabled!r} != {rec.get('enabled')!r})")
            except ManifestError as exc:
                errors.append(f"{name}: {exc}")

    if image is not None:
        rec_img = recorded.get("image")
        if not isinstance(rec_img, dict):
            errors.append("manifest has no 'image' section")
        else:
            try:
                actual_sha, actual_size, _ = _hash_regular_file(image)
                if actual_sha != rec_img.get("sha256"):
                    errors.append(f"image: sha256 mismatch ({actual_sha} != {rec_img.get('sha256')})")
                if actual_size != rec_img.get("size_bytes"):
                    errors.append(f"image: size mismatch ({actual_size} != {rec_img.get('size_bytes')})")
            except ManifestError as exc:
                errors.append(f"image: {exc}")

    if kernel is not None:
        rec_k = recorded.get("kernel")
        if not isinstance(rec_k, dict):
            errors.append("manifest has no 'kernel' section")
        else:
            try:
                actual_sha, actual_size, _ = _hash_regular_file(kernel)
                if actual_sha != rec_k.get("sha256"):
                    errors.append(f"kernel: sha256 mismatch ({actual_sha} != {rec_k.get('sha256')})")
                if actual_size != rec_k.get("size_bytes"):
                    errors.append(f"kernel: size mismatch ({actual_size} != {rec_k.get('size_bytes')})")
            except ManifestError as exc:
                errors.append(f"kernel: {exc}")

    return errors


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Generate or verify a reproducible WCOS desktop build manifest.")
    p.add_argument("--rootfs", required=True, type=pathlib.Path, help="Path to staged guest rootfs directory")
    p.add_argument("--output", type=pathlib.Path, help="Write manifest JSON atomically to this path")
    p.add_argument("--verify", type=pathlib.Path, help="Verify an existing manifest JSON against rootfs/image/kernel")
    p.add_argument("--image", type=pathlib.Path, help="Built disk image path to hash/verify")
    p.add_argument("--kernel", type=pathlib.Path, help="Kernel bzImage path to hash/verify")
    p.add_argument("--git-rev", default="unknown", help="Short git commit revision")
    p.add_argument("--wcos-wine", default="1", help="WCOS_WINE flag (0 or 1)")
    p.add_argument("--wcos-desktop", default="1", help="WCOS_DESKTOP flag (0 or 1)")
    p.add_argument("--wcos-data", default="0", help="WCOS_DATA flag (0 or 1)")
    p.add_argument("--root-label", default="WCOS-TEST-ONLY", help="Root filesystem label")
    p.add_argument("--shell-source", default="", help="Basename of staged wcos-shell source binary")
    p.add_argument("--explorer-source", default="", help="Basename of staged wcos-explorer source binary")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if bool(args.output) == bool(args.verify):
        print("build-manifest: specify exactly one of --output or --verify", file=sys.stderr)
        return 2

    try:
        if args.verify:
            errors = verify_manifest(
                args.verify,
                args.rootfs,
                image=args.image,
                kernel=args.kernel,
            )
            if errors:
                for err in errors:
                    print(f"build-manifest: FAIL: {err}", file=sys.stderr)
                return 1
            print(f"build-manifest: OK ({args.verify.name})")
            return 0

        manifest = build_manifest(
            args.rootfs,
            image=args.image,
            kernel=args.kernel,
            git_rev=args.git_rev,
            wcos_wine=_parse_flag(args.wcos_wine, "--wcos-wine"),
            wcos_desktop=_parse_flag(args.wcos_desktop, "--wcos-desktop"),
            wcos_data=_parse_flag(args.wcos_data, "--wcos-data"),
            root_label=args.root_label,
            shell_source=args.shell_source,
            explorer_source=args.explorer_source,
        )
        write_manifest_atomic(args.output, manifest)
        print(f"build-manifest: wrote {args.output}")
        return 0
    except ManifestError as exc:
        print(f"build-manifest: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
