#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Verify an ABI-locked WCOS GPU systemd-sysext artifact (ext4 .raw or directory).

Zero-sudo: inspects ext4 .raw images via debugfs without mounting.
Enforces the A/B lockstep kernel ABI rule in docs/kernel/GPU_DRIVER_PACKAGING.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

SUPPORTED_BRANCHES = {"nvidia-open": "nvidia-open-wcos", "nvidia-580": "nvidia-580-wcos"}
REQUIRED_MODULES = ("nvidia", "nvidia-modeset", "nvidia-drm", "nvidia-uvm")


def find_tool(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for sbin in ("/usr/sbin", "/sbin"):
        cand = Path(sbin) / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class SysextReader:
    """Read files from either a staged directory or an ext4 .raw image (zero-sudo)."""

    def __init__(self, artifact: Path) -> None:
        self.artifact = artifact
        self.is_dir = artifact.is_dir()
        self.debugfs = None if self.is_dir else find_tool("debugfs")
        if not self.is_dir and not self.debugfs:
            raise RuntimeError("debugfs not found on PATH or /usr/sbin")

    def read_bytes(self, rel_path: str) -> bytes | None:
        clean = rel_path.lstrip("/")
        if self.is_dir:
            target = self.artifact / clean
            if not target.is_file():
                return None
            return target.read_bytes()
        assert self.debugfs is not None
        res = subprocess.run(
            [self.debugfs, "-R", f"cat /{clean}", str(self.artifact)],
            capture_output=True,
        )
        # debugfs exits 0 even on "File not found by ext2_lookup" on stderr
        if res.returncode != 0 or b"File not found" in res.stderr:
            return None
        return res.stdout

    def list_dir(self, rel_dir: str) -> list[str]:
        clean = rel_dir.lstrip("/")
        if self.is_dir:
            target = self.artifact / clean
            if not target.is_dir():
                return []
            return sorted(p.name for p in target.iterdir())
        assert self.debugfs is not None
        res = subprocess.run(
            [self.debugfs, "-R", f"ls -p /{clean}", str(self.artifact)],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0 or "File not found" in res.stderr:
            return []
        names: list[str] = []
        for line in res.stdout.splitlines():
            parts = line.strip().split("/")
            if len(parts) >= 6:
                name = parts[5]
                if name and name not in (".", ".."):
                    names.append(name)
        return sorted(names)


def parse_env_file(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def module_stem(filename: str) -> str | None:
    for suffix in (".ko.zst", ".ko.xz", ".ko.gz", ".ko"):
        if filename.endswith(suffix):
            return filename[: -len(suffix)]
    return None


def verify_artifact(
    artifact: Path,
    *,
    expected_kernel_release: str | None = None,
    expected_abi_sha256: str | None = None,
    expected_branch: str | None = None,
    sha256_path: Path | None = None,
    expected_os_id: str = "wcos",
    expected_arch: str = "x86-64",
) -> dict[str, Any]:
    errors: list[str] = []
    checks: list[dict[str, Any]] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail})
        if not ok:
            errors.append(f"{name}: {detail}")

    if not artifact.exists():
        record("artifact_exists", False, f"not found: {artifact}")
        return {"status": "fail", "artifact": str(artifact), "checks": checks, "errors": errors}
    record("artifact_exists", True, "dir" if artifact.is_dir() else "raw")

    # Optional .raw.sha256 verification
    if sha256_path is not None:
        if artifact.is_dir():
            record("raw_sha256", False, "sha256-file only applies to .raw artifacts")
        elif not sha256_path.is_file():
            record("raw_sha256", False, f"sha256 file missing: {sha256_path}")
        else:
            line = sha256_path.read_text(encoding="utf-8").strip().split()
            expected_hex = line[0] if line else ""
            actual_hex = sha256_file(artifact)
            record(
                "raw_sha256",
                actual_hex == expected_hex,
                f"expected={expected_hex[:12]}.. actual={actual_hex[:12]}..",
            )

    ext_name = artifact.name[:-4] if artifact.name.endswith(".raw") else artifact.name
    reader = SysextReader(artifact)

    # 1. extension-release.<ext_name>
    ext_rel_path = f"usr/lib/extension-release.d/extension-release.{ext_name}"
    ext_rel_bytes = reader.read_bytes(ext_rel_path)
    ext_rel: dict[str, str] = {}
    if ext_rel_bytes is None:
        record("extension_release", False, f"missing {ext_rel_path}")
    else:
        ext_rel = parse_env_file(ext_rel_bytes.decode("utf-8", errors="replace"))
        ok_id = ext_rel.get("ID") == expected_os_id
        ok_arch = ext_rel.get("ARCHITECTURE") == expected_arch
        branch = ext_rel.get("WCOS_GPU_BRANCH", "")
        pkg = ext_rel.get("WCOS_GPU_PACKAGE", "")
        ok_branch = branch in SUPPORTED_BRANCHES and pkg == SUPPORTED_BRANCHES[branch]
        record(
            "extension_release",
            ok_id and ok_arch and ok_branch,
            f"ID={ext_rel.get('ID')} ARCH={ext_rel.get('ARCHITECTURE')} BRANCH={branch} PKG={pkg}",
        )

    kver = ext_rel.get("WCOS_KERNEL_RELEASE", "")
    branch = ext_rel.get("WCOS_GPU_BRANCH", "")
    abi_sha = ext_rel.get("WCOS_KERNEL_ABI_SHA256", "")

    # 2. Kernel release & ABI lock check (A/B lockstep rule)
    if expected_kernel_release is not None:
        record(
            "kernel_release_lock",
            kver == expected_kernel_release,
            f"sysext={kver!r} expected={expected_kernel_release!r}",
        )
    else:
        record("kernel_release_lock", bool(kver), f"sysext={kver!r}")

    if expected_branch is not None:
        record(
            "branch_match",
            branch == expected_branch,
            f"sysext={branch!r} expected={expected_branch!r}",
        )

    if expected_abi_sha256 is not None:
        record(
            "kernel_abi_sha256",
            abi_sha == expected_abi_sha256,
            f"sysext={abi_sha[:12] or 'none'}.. expected={expected_abi_sha256[:12]}..",
        )

    # 3. modprobe.d nouveau blacklist
    modprobe_bytes = reader.read_bytes("usr/lib/modprobe.d/60-wcos-nvidia.conf")
    if modprobe_bytes is None:
        record("modprobe_dropin", False, "missing usr/lib/modprobe.d/60-wcos-nvidia.conf")
    else:
        mp_text = modprobe_bytes.decode("utf-8", errors="replace")
        has_bl = "blacklist nouveau" in mp_text
        has_ms = "nvidia_drm" in mp_text and "modeset=1" in mp_text
        record("modprobe_dropin", has_bl and has_ms, f"blacklist_nouveau={has_bl} modeset={has_ms}")

    # 4. Required kernel modules under usr/lib/modules/<kver>/updates/wcos-gpu/
    if kver:
        mod_dir = f"usr/lib/modules/{kver}/updates/wcos-gpu"
        entries = reader.list_dir(mod_dir)
        stems = {s for name in entries if (s := module_stem(name)) is not None}
        missing_mods = [m for m in REQUIRED_MODULES if m not in stems]
        record(
            "required_modules",
            not missing_mods,
            f"dir={mod_dir} found={sorted(stems)} missing={missing_mods}",
        )
    else:
        record("required_modules", False, "cannot locate module dir without WCOS_KERNEL_RELEASE")

    # 5. Manifest & per-file SHA-256 verification
    manifest_rel = f"usr/share/wcos-gpu/{ext_name}.manifest.json"
    manifest_bytes = reader.read_bytes(manifest_rel)
    manifest: dict[str, Any] = {}
    if manifest_bytes is None:
        record("manifest_present", False, f"missing {manifest_rel}")
    else:
        try:
            manifest = json.loads(manifest_bytes.decode("utf-8"))
            ok_meta = (
                manifest.get("extension_name") == ext_name
                and manifest.get("kernel_release") == kver
                and manifest.get("branch") == branch
            )
            record("manifest_present", ok_meta, f"ext={manifest.get('extension_name')} kver={manifest.get('kernel_release')}")
        except json.JSONDecodeError as exc:
            record("manifest_present", False, f"invalid json: {exc}")

    files_sha = manifest.get("files_sha256")
    if isinstance(files_sha, dict) and files_sha:
        mismatches: list[str] = []
        for rel, expected_hash in sorted(files_sha.items()):
            data = reader.read_bytes(rel)
            if data is None:
                mismatches.append(f"missing:{rel}")
            elif sha256_bytes(data) != expected_hash:
                mismatches.append(f"hash:{rel}")
        record(
            "manifest_files_sha256",
            not mismatches,
            f"checked={len(files_sha)} mismatches={mismatches}",
        )
    else:
        record("manifest_files_sha256", False, "manifest missing files_sha256 map")

    return {
        "status": "pass" if not errors else "fail",
        "artifact": str(artifact),
        "extension_name": ext_name,
        "branch": branch,
        "driver_version": ext_rel.get("WCOS_DRIVER_VERSION"),
        "kernel_release": kver,
        "kernel_abi_sha256": abi_sha or None,
        "checks": checks,
        "errors": errors,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Verify an ABI-locked WCOS GPU systemd-sysext.")
    p.add_argument("artifact", type=Path, help="Path to .raw sysext image or staged directory")
    p.add_argument("--expected-kernel-release", default=None, help="Require exact WCOS_KERNEL_RELEASE match")
    p.add_argument("--expected-branch", default=None, help="Require exact WCOS_GPU_BRANCH match")
    p.add_argument("--expected-abi-sha256", default=None, help="Require exact WCOS_KERNEL_ABI_SHA256 hex match")
    p.add_argument("--abi-file", type=Path, default=None, help="Compute expected ABI SHA-256 from this file")
    p.add_argument("--sha256-file", type=Path, default=None, help="Verify .raw against this .sha256 file")
    p.add_argument("--os-id", default="wcos", help="Expected ID= (default: wcos)")
    p.add_argument("--arch", default="x86-64", help="Expected ARCHITECTURE= (default: x86-64)")
    p.add_argument("--json", action="store_true", help="Emit JSON verification report")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    abi_sha = args.expected_abi_sha256
    if args.abi_file is not None:
        if not args.abi_file.is_file():
            print(f"error: abi-file not found: {args.abi_file}", file=sys.stderr)
            return 2
        abi_sha = sha256_file(args.abi_file)

    report = verify_artifact(
        args.artifact,
        expected_kernel_release=args.expected_kernel_release,
        expected_abi_sha256=abi_sha,
        expected_branch=args.expected_branch,
        sha256_path=args.sha256_file,
        expected_os_id=args.os_id,
        expected_arch=args.arch,
    )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            f"VERIFY-GPU-SYSEXT: status={report['status'].upper()} "
            f"ext={report.get('extension_name')} kver={report.get('kernel_release')}"
        )
        for c in report["checks"]:
            tag = "ok  " if c["ok"] else "FAIL"
            print(f"  {tag} {c['name']}: {c['detail']}")
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
