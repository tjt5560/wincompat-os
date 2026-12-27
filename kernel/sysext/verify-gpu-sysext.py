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
import re
import shutil
import stat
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


FORBIDDEN_PREFIXES = ("/dev", "/proc", "/sys")
MAX_METADATA_BYTES = 16 * 1024 * 1024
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


def _strict_json_loads(raw: str, label: str = "manifest") -> Any:
    def _no_dup(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"{label}: duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"{label}: non-standard JSON constant {tok!r}")

    return json.loads(raw, object_pairs_hook=_no_dup, parse_constant=_reject_const)


def _read_bounded_bytes(path: Path, label: str = "file", max_bytes: int = MAX_METADATA_BYTES) -> bytes:
    _assert_safe_path(path, label)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: not a regular file: {path}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"{label}: unreadable file refused: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: exceeds {max_bytes} byte cap: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ValueError(f"{label}: exceeded {max_bytes} byte cap while reading: {path}")
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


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


class SysextReader:
    """Read files from either a staged directory or an ext4 .raw image (zero-sudo)."""

    def __init__(self, artifact: Path) -> None:
        self.artifact = artifact
        self.is_dir = artifact.is_dir()
        self.debugfs = None if self.is_dir else find_tool("debugfs")
        if not self.is_dir and not self.debugfs:
            raise RuntimeError("debugfs not found on PATH or /usr/sbin")

    def read_bytes(self, rel_path: str) -> bytes | None:
        if not rel_path or "\x00" in rel_path:
            return None
        clean = rel_path.lstrip("/")
        rel_p = Path(clean)
        if ".." in rel_p.parts or rel_p.is_absolute():
            return None
        if self.is_dir:
            target = self.artifact / rel_p
            try:
                return _read_bounded_bytes(target, clean)
            except (OSError, ValueError):
                return None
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
        if not rel_dir or "\x00" in rel_dir:
            return []
        clean = rel_dir.lstrip("/")
        if ".." in Path(clean).parts or Path(clean).is_absolute():
            return []
        if self.is_dir:
            target = self.artifact / clean
            try:
                if target.is_symlink() or not target.is_dir():
                    return []
                return sorted(p.name for p in target.iterdir())
            except OSError:
                return []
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

    try:
        _assert_safe_path(artifact, "artifact")
    except ValueError as exc:
        record("artifact_safe_path", False, str(exc))
        return {"status": "fail", "artifact": str(artifact), "checks": checks, "errors": errors}
    if not artifact.exists():
        record("artifact_exists", False, f"not found: {artifact}")
        return {"status": "fail", "artifact": str(artifact), "checks": checks, "errors": errors}
    if not (artifact.is_dir() or stat.S_ISREG(artifact.lstat().st_mode)):
        record("artifact_exists", False, f"not a regular file or directory: {artifact}")
        return {"status": "fail", "artifact": str(artifact), "checks": checks, "errors": errors}
    record("artifact_exists", True, "dir" if artifact.is_dir() else "raw")

    # Optional .raw.sha256 verification
    if sha256_path is not None:
        if artifact.is_dir():
            record("raw_sha256", False, "sha256-file only applies to .raw artifacts")
        elif not sha256_path.is_file():
            record("raw_sha256", False, f"sha256 file missing: {sha256_path}")
        else:
            try:
                sha_raw = _read_bounded_bytes(sha256_path, "sha256_file", max_bytes=65536).decode("utf-8")
                line = sha_raw.strip().split()
                expected_hex = line[0] if line else ""
                actual_hex = sha256_file(artifact)
                record(
                    "raw_sha256",
                    actual_hex == expected_hex,
                    f"expected={expected_hex[:12]}.. actual={actual_hex[:12]}..",
                )
            except (OSError, UnicodeDecodeError, ValueError) as exc:
                record("raw_sha256", False, f"unsafe or unreadable sha256 file: {exc}")

    ext_name = artifact.name[:-4] if artifact.name.endswith(".raw") else artifact.name
    try:
        reader = SysextReader(artifact)
    except (RuntimeError, OSError) as exc:
        record("artifact_reader", False, _redact_user_path(str(exc)))
        return {
            "status": "fail",
            "artifact": _redact_user_path(str(artifact)),
            "extension_name": ext_name,
            "checks": checks,
            "errors": errors,
        }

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
            parsed = _strict_json_loads(manifest_bytes.decode("utf-8"), "manifest")
            if not isinstance(parsed, dict):
                raise ValueError("manifest root must be a JSON object")
            manifest = parsed
            ok_meta = (
                manifest.get("extension_name") == ext_name
                and manifest.get("kernel_release") == kver
                and manifest.get("branch") == branch
            )
            record("manifest_present", ok_meta, f"ext={manifest.get('extension_name')} kver={manifest.get('kernel_release')}")
        except (UnicodeDecodeError, ValueError) as exc:
            record("manifest_present", False, f"invalid json: {exc}")

    files_sha = manifest.get("files_sha256")
    if isinstance(files_sha, dict) and files_sha:
        mismatches: list[str] = []
        for rel, expected_hash in sorted(files_sha.items(), key=lambda kv: str(kv[0])):
            if not isinstance(rel, str) or not isinstance(expected_hash, str):
                mismatches.append(f"type:{rel!r}")
                continue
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
    def _cli_path(raw: str) -> Path:
        if not raw.strip() or "\x00" in raw or any(ord(c) < 32 or ord(c) == 0x7F for c in raw):
            raise argparse.ArgumentTypeError("empty, whitespace, or control-char path refused")
        return Path(raw)
    p.add_argument("artifact", type=_cli_path, help="Path to .raw sysext image or staged directory")
    p.add_argument("--expected-kernel-release", default=None, help="Require exact WCOS_KERNEL_RELEASE match")
    p.add_argument("--expected-branch", default=None, help="Require exact WCOS_GPU_BRANCH match")
    p.add_argument("--expected-abi-sha256", default=None, help="Require exact WCOS_KERNEL_ABI_SHA256 hex match")
    p.add_argument("--abi-file", type=_cli_path, default=None, help="Compute expected ABI SHA-256 from this file")
    p.add_argument("--sha256-file", type=_cli_path, default=None, help="Verify .raw against this .sha256 file")
    p.add_argument("--os-id", default="wcos", help="Expected ID= (default: wcos)")
    p.add_argument("--arch", default="x86-64", help="Expected ARCHITECTURE= (default: x86-64)")
    p.add_argument("--json", action="store_true", help="Emit JSON verification report")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = parse_args(argv)
    try:
        _assert_safe_path(args.artifact, "artifact")
        if args.sha256_file is not None:
            _assert_safe_path(args.sha256_file, "sha256-file")
        for _lbl, _val in (
            ("expected-kernel-release", args.expected_kernel_release),
            ("expected-branch", args.expected_branch),
            ("os-id", args.os_id),
            ("arch", args.arch),
        ):
            if _val is not None and (not _val.strip() or any(ord(c) < 32 or ord(c) == 0x7F for c in _val)):
                raise ValueError(f"{_lbl}: empty or control-char value refused")
        if args.expected_abi_sha256 is not None and args.abi_file is not None:
            raise ValueError("pass only one of --expected-abi-sha256 or --abi-file")
        if args.expected_abi_sha256 is not None:
            _h = args.expected_abi_sha256.strip()
            if len(_h) != 64 or any(ch not in "0123456789abcdefABCDEF" for ch in _h):
                raise ValueError("expected-abi-sha256: must be 64 hex chars")
    except (ValueError, OSError) as exc:
        print(f"error: {_redact_user_path(str(exc))}", file=sys.stderr)
        return 2
    abi_sha = args.expected_abi_sha256.strip().lower() if args.expected_abi_sha256 is not None else None
    if args.abi_file is not None:
        try:
            abi_sha = sha256_file(args.abi_file)
        except (OSError, ValueError) as exc:
            print(f"error: unsafe or unreadable abi-file: {_redact_user_path(str(exc))}", file=sys.stderr)
            return 2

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
        print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    else:
        print(
            f"VERIFY-GPU-SYSEXT: status={report['status'].upper()} "
            f"ext={report.get('extension_name')} kver={report.get('kernel_release')}"
        )
        for c in report["checks"]:
            tag = "ok  " if c["ok"] else "FAIL"
            print(f"  {tag} {c['name']}: {_redact_user_path(c['detail'])}")
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
