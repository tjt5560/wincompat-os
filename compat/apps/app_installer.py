#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 7 (P7-20): Windows app install wizard & clean zero-residue uninstall engine.

Provides clean-room, offline-first installation and zero-residue removal of
Windows PE applications on WCOS:
- Isolated per-app Wine prefix under <state-root>/prefixes/<app_id> (mode 0700)
  with an offline-first `.wcos-offline` marker.
- Fail-closed validation: rejects `.msi` (`msi-unsupported`), symlinks, system
  paths (`/dev`, `/proc`, `/sys`), oversized binaries, non-PE files (verifies
  `MZ` + `PE\0\0` signature), and scanner-blocked files.
- Clean XDG `.desktop` shortcut registration (`Exec=/usr/bin/wcos-open start ...`,
  `X-WCOS-App`, `X-WCOS-Prefix`) and default `wcos-compat-profile-v1` creation.
- Atomic metadata recording (`0600`) + rollback on partial failure.
- Verified zero-residue uninstall removing prefix, shortcut, profile, and metadata
  while confirming every removed path is strictly contained under the managed roots.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import errno
import os
import re
import shlex
import shutil
import stat
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

try:
    from compat.apps import compat_profile
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import compat_profile  # type: ignore[no-redef]

INSTALL_SCHEMA_VERSION = "wcos-app-install-v1"
DEFAULT_STATE_ROOT = Path("/var/lib/wcos-app/installed")
DEFAULT_DESKTOP_DIR = Path("/var/lib/wcos-app/applications")
MAX_EXE_BYTES = 512 * 1024 * 1024  # 512 MiB cap

FORBIDDEN_PATH_PREFIXES = ("/dev/", "/proc/", "/sys/")


class InstallError(ValueError):
    """Raised when an app install or uninstall fails validation."""

    def __init__(self, message: str, code: str = "install-error") -> None:
        super().__init__(message)
        self.code = code


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"disallowed JSON constant: {token}")


def _strict_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


_USER_PATH_RE = re.compile(
    r"(?:/(?:home|Users|run/media|media|mnt)/[^/\s:\x27\x22\)\]]+|/root(?:[\\/][^\\/\s:\x27\x22\)\]]*)?(?![A-Za-z0-9_-])|[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s:\x27\x22\)\]]+)",
    re.IGNORECASE,
)



def _scrub_pct_tokens(text: str, scrub_fn) -> str:
    if "%" not in text and "\\" not in text and "&" not in text:
        return text

    def _dec(m):
        tok = m.group(0)
        if "%" not in tok and "\\" not in tok and "&" not in tok:
            return tok
        decoded = tok
        if "%" in tok or "&" in tok:
            for _ in range(3):
                next_dec = decoded
                if "%" in next_dec:
                    next_dec = re.sub(
                        r"%[uU]00([0-9A-Fa-f]{2})",
                        lambda h: chr(int(h.group(1), 16)) if 0x20 <= int(h.group(1), 16) <= 0x7E else h.group(0),
                        next_dec,
                    )
                    next_dec = re.sub(
                        r"%([0-9A-Fa-f]{2})",
                        lambda h: chr(int(h.group(1), 16)) if 0x20 <= int(h.group(1), 16) <= 0x7E else h.group(0),
                        next_dec,
                    )
                if "&" in next_dec:
                    next_dec = re.sub(
                        r"&#(?:(\d{1,7})|[xX]([0-9A-Fa-f]{1,6}));",
                        lambda h: (
                            chr(int(h.group(1), 10) if h.group(1) else int(h.group(2), 16))
                            if 0x20 <= (int(h.group(1), 10) if h.group(1) else int(h.group(2), 16)) <= 0x7E
                            else h.group(0)
                        ),
                        next_dec,
                    )
                    next_dec = re.sub(r"&bsol;", lambda _h: "\\", next_dec, flags=re.IGNORECASE)
                    next_dec = re.sub(r"&sol;", "/", next_dec, flags=re.IGNORECASE)
                if next_dec == decoded:
                    break
                decoded = next_dec
        if decoded != tok:
            scrubbed = scrub_fn(decoded)
            if scrubbed != decoded:
                return scrubbed
        if "\\" in decoded and not (len(decoded) >= 2 and decoded[0].isalpha() and decoded[1] == ":"):
            norm = decoded.replace("\\", "/")
            scrubbed_norm = scrub_fn(norm)
            if scrubbed_norm != norm:
                return scrubbed_norm
        return tok

    return re.sub(r"(?:&#?[A-Za-z0-9]+;|[^\s\"'()\[\]{}<>,;=])+", _dec, text)

def _scrub_user_path_raw(text: object) -> str:
    return _USER_PATH_RE.sub("/<user-dir>", str(text))


def _scrub_user_path(text: object) -> str:
    return _scrub_user_path_raw(_scrub_pct_tokens(str(text), _scrub_user_path_raw))

def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)


def _raw_cli_path(raw: str) -> Path:
    if not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise argparse.ArgumentTypeError("empty, whitespace-only, or control-character path refused")
    return Path(raw)


def _assert_safe_path(path: Path, *, allow_missing: bool = False) -> Path:
    raw = str(path)
    if not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise InstallError(f"empty, whitespace-only, or control-character path refused: {path!r}", code="forbidden-path")
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise InstallError(f"refusing parent traversal in path: {_scrub_user_path(path)}", code="forbidden-path")
    for candidate in (str(path), re.sub(r"/+", "/", raw), os.path.abspath(str(path)), str(path.resolve(strict=False))):
        for prefix in FORBIDDEN_PATH_PREFIXES:
            if candidate == prefix.rstrip("/") or candidate.startswith(prefix):
                raise InstallError(f"forbidden system path: {_scrub_user_path(path)}", code="forbidden-path")
    cur = Path(os.path.abspath(str(path)))
    for anc in cur.parents:
        if anc == Path(anc.anchor):
            break
        try:
            st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise InstallError(f"refusing non-directory ancestor: {_scrub_user_path(anc)}", code="forbidden-path") from exc
        if stat.S_ISLNK(st.st_mode):
            raise InstallError(f"refusing symlinked ancestor: {_scrub_user_path(anc)}", code="symlink-refused")
        if not stat.S_ISDIR(st.st_mode):
            raise InstallError(f"refusing non-directory ancestor: {_scrub_user_path(anc)}", code="forbidden-path")
    try:
        target_st = os.lstat(str(path))
    except FileNotFoundError:
        target_st = None
    except NotADirectoryError as exc:
        raise InstallError(f"refusing non-directory ancestor in path: {_scrub_user_path(path)}", code="forbidden-path") from exc
    if target_st is not None:
        if stat.S_ISLNK(target_st.st_mode):
            raise InstallError(f"refusing symlink path: {_scrub_user_path(path)}", code="symlink-refused")
        if stat.S_ISFIFO(target_st.st_mode) or stat.S_ISSOCK(target_st.st_mode) or stat.S_ISBLK(target_st.st_mode) or stat.S_ISCHR(target_st.st_mode):
            raise InstallError(f"refusing special file path: {_scrub_user_path(path)}", code="forbidden-path")
    if not allow_missing and not path.exists():
        raise InstallError(f"path does not exist: {_scrub_user_path(path)}", code="not-found")
    return path


def _is_within(child: Path, root: Path) -> bool:
    try:
        child.resolve(strict=False).relative_to(root.resolve(strict=False))
        return True
    except ValueError:
        return False


def _validate_pe_binary(src: Path) -> tuple[str, int, str]:
    """Verify `src` is a regular PE executable (not .msi, not symlink) and return (sha256, size, arch)."""
    _assert_safe_path(src, allow_missing=False)
    if src.suffix.lower() == ".msi":
        raise InstallError(
            f"MSI packages are not yet supported by the direct installer: {src.name}",
            code="msi-unsupported",
        )
    pre_st = os.lstat(str(src))
    if stat.S_ISLNK(pre_st.st_mode) or not stat.S_ISREG(pre_st.st_mode):
        raise InstallError(f"installer source is not a regular file: {_scrub_user_path(src)}", code="not-regular-file")
    if (pre_st.st_mode & 0o444) == 0:
        raise InstallError(f"installer source is unreadable: {_scrub_user_path(src)}", code="unreadable-file")
    fd = os.open(
        str(src),
        os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise InstallError(f"installer source is not a regular file: {_scrub_user_path(src)}", code="not-regular-file")
        if (st.st_mode & 0o444) == 0:
            raise InstallError(f"installer source is unreadable: {_scrub_user_path(src)}", code="unreadable-file")
        if st.st_size < 64:
            raise InstallError(f"file too small to be a PE executable: {_scrub_user_path(src)}", code="not-pe")
        if st.st_size > MAX_EXE_BYTES:
            raise InstallError(f"file exceeds {MAX_EXE_BYTES} byte limit: {_scrub_user_path(src)}", code="too-large")

        header = os.pread(fd, 4096, 0)
        if len(header) < 64 or header[:2] != b"MZ":
            raise InstallError(f"missing MZ header: {_scrub_user_path(src)}", code="not-pe")
        pe_offset = struct.unpack_from("<I", header, 0x3C)[0]
        if pe_offset + 24 > st.st_size:
            raise InstallError(f"invalid PE header offset {pe_offset}: {_scrub_user_path(src)}", code="not-pe")
        pe_hdr = os.pread(fd, 24, pe_offset)
        if len(pe_hdr) < 24 or pe_hdr[:4] != b"PE\x00\x00":
            raise InstallError(f"missing PE\\0\\0 signature: {_scrub_user_path(src)}", code="not-pe")
        machine = struct.unpack_from("<H", pe_hdr, 4)[0]
        if machine == 0x8664:
            arch = "x86_64"
        elif machine == 0x014C:
            arch = "x86"
        else:
            raise InstallError(f"unsupported PE COFF machine 0x{machine:04x}: {_scrub_user_path(src)}", code="unsupported-arch")

        h = hashlib.sha256()
        os.lseek(fd, 0, os.SEEK_SET)
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            h.update(chunk)
        return h.hexdigest(), st.st_size, arch
    finally:
        os.close(fd)


def _safe_chmod(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, errno.ENOSYS):
            raise


def _reject_readonly_dir(target_dir: Path, label: str = "output directory") -> None:
    probe = target_dir
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    if probe.exists():
        st_par = os.lstat(str(probe))
        if stat.S_ISLNK(st_par.st_mode):
            raise InstallError(f"{label}: refusing symlinked ancestor {_scrub_user_path(probe)}", code="symlink-refused")
        fl = None
        try:
            fl = os.statvfs(str(probe)).f_flag
        except OSError:
            fl = None
        if isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1)):
            raise PermissionError(errno.EROFS, f"{label} is read-only", _scrub_user_path(probe))
        if (st_par.st_mode & 0o222) == 0 or not os.access(str(probe), os.W_OK | os.X_OK):
            raise PermissionError(errno.EACCES, f"{label} is not writable", _scrub_user_path(probe))


def _atomic_write_text(target: Path, content: str, mode: int) -> None:
    _assert_safe_path(target, allow_missing=True)
    try:
        st_dst = os.lstat(str(target))
        if not stat.S_ISREG(st_dst.st_mode):
            raise InstallError(f"refusing non-regular target: {_scrub_user_path(target)}", code="forbidden-path")
    except FileNotFoundError:
        pass
    _reject_readonly_dir(target.parent, "output directory")
    if not target.parent.exists():
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    try:
        try:
            os.fchmod(fd, mode)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, errno.ENOSYS):
                raise
        view = memoryview(content.encode("utf-8"))
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, str(target))
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _sanitize_desktop_value(val: str) -> str:
    cleaned = "".join(ch for ch in val if ord(ch) >= 0x20 and ord(ch) != 0x7F).strip()
    if not cleaned:
        raise InstallError("display_name cannot be empty", code="invalid-display-name")
    return cleaned


def _render_desktop_entry(
    *,
    app_id: str,
    display_name: str,
    installed_exe: Path,
    prefix_dir: Path,
    terminal: bool,
    categories: str,
) -> str:
    safe_name = _sanitize_desktop_value(display_name)
    safe_cats = _sanitize_desktop_value(categories)
    exec_line = f"/usr/bin/wcos-open start {shlex.quote(str(installed_exe))} %f"
    lines = [
        "[Desktop Entry]",
        "Type=Application",
        "Version=1.5",
        f"Name={safe_name}",
        f"Exec={exec_line}",
        f"Terminal={'true' if terminal else 'false'}",
        f"Categories={safe_cats}",
        f"X-WCOS-App={app_id}",
        f"X-WCOS-Prefix={prefix_dir}",
        "X-WCOS-Managed=true",
        "",
    ]
    return "\n".join(lines)


def _roots(state_root: Path, desktop_dir: Path) -> tuple[Path, Path, Path, Path]:
    _assert_safe_path(state_root, allow_missing=True)
    _assert_safe_path(desktop_dir, allow_missing=True)
    prefixes_dir = state_root / "prefixes"
    metadata_dir = state_root / "metadata"
    profiles_dir = state_root / "profiles"
    return prefixes_dir, metadata_dir, profiles_dir, desktop_dir


def install_app(
    *,
    app_id: str,
    display_name: str,
    source_exe: Path,
    state_root: Path = DEFAULT_STATE_ROOT,
    desktop_dir: Path = DEFAULT_DESKTOP_DIR,
    terminal: bool = False,
    categories: str = "Utility;",
    scan_hook: Callable[[Path], tuple[bool, str]] | None = None,
) -> dict[str, Any]:
    """Install a Windows PE executable into an isolated per-app prefix with clean metadata & shortcut."""
    try:
        app_id = compat_profile.validate_app_id(app_id)
    except compat_profile.ProfileError as exc:
        raise InstallError(str(exc), code="invalid-app-id") from exc

    safe_display = _sanitize_desktop_value(display_name)
    sha256, size_bytes, arch = _validate_pe_binary(source_exe)

    if scan_hook is not None:
        allowed, reason = scan_hook(source_exe)
        if not allowed:
            raise InstallError(f"blocked by security scan: {reason}", code="scan-blocked")

    prefixes_dir, metadata_dir, profiles_dir, ddir = _roots(state_root, desktop_dir)
    prefix_dir = prefixes_dir / app_id
    meta_file = metadata_dir / f"{app_id}.json"
    desktop_file = ddir / f"wcos-app-{app_id}.desktop"

    if meta_file.exists() or prefix_dir.exists():
        raise InstallError(f"app {app_id!r} is already installed", code="already-installed")

    created_prefix = False
    created_desktop = False
    created_profile = False
    try:
        _reject_readonly_dir(prefixes_dir, "prefixes directory")
        _reject_readonly_dir(metadata_dir, "metadata directory")
        _reject_readonly_dir(ddir, "desktop directory")
        prefixes_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        metadata_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        ddir.mkdir(mode=0o700, parents=True, exist_ok=True)
        _safe_chmod(prefixes_dir, 0o700)
        _safe_chmod(metadata_dir, 0o700)

        # Create isolated 0700 per-app prefix with offline marker and drive_c/app directory.
        _reject_readonly_dir(prefix_dir, "prefix directory")
        prefix_dir.mkdir(mode=0o700, exist_ok=False)
        _safe_chmod(prefix_dir, 0o700)
        created_prefix = True

        app_dir = prefix_dir / "drive_c" / "WCOS-Apps" / app_id
        _reject_readonly_dir(app_dir, "app directory")
        app_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        _atomic_write_text(prefix_dir / ".wcos-offline", "offline=1\n", 0o600)

        installed_exe = app_dir / source_exe.name
        shutil.copyfile(source_exe, installed_exe)
        _safe_chmod(installed_exe, 0o755)

        # Register clean XDG .desktop shortcut.
        desktop_text = _render_desktop_entry(
            app_id=app_id,
            display_name=safe_display,
            installed_exe=installed_exe,
            prefix_dir=prefix_dir,
            terminal=terminal,
            categories=categories,
        )
        _atomic_write_text(desktop_file, desktop_text, 0o644)
        created_desktop = True

        # Create default per-app compatibility profile.
        prof = compat_profile.default_profile(app_id)
        prof_file = compat_profile.save_profile(profiles_dir, prof)
        created_profile = True

        record: dict[str, Any] = {
            "schema": INSTALL_SCHEMA_VERSION,
            "app_id": app_id,
            "display_name": safe_display,
            "arch": arch,
            "source_filename": source_exe.name,
            "source_sha256": sha256,
            "source_bytes": size_bytes,
            "terminal": bool(terminal),
            "categories": categories,
            "prefix_dir": str(prefix_dir),
            "installed_exe": str(installed_exe),
            "desktop_file": str(desktop_file),
            "profile_file": str(prof_file),
        }
        _atomic_write_text(meta_file, json.dumps(record, indent=2, sort_keys=True, allow_nan=False) + "\n", 0o600)
        return record
    except Exception:
        # Roll back atomically so a failed install never leaves stray residue.
        if created_profile:
            try:
                compat_profile.delete_profile(profiles_dir, app_id)
            except Exception:
                pass
        if created_desktop and desktop_file.exists():
            try:
                desktop_file.unlink()
            except OSError:
                pass
        if created_prefix and prefix_dir.exists():
            shutil.rmtree(prefix_dir, ignore_errors=True)
        if os.path.lexists(str(meta_file)):
            try:
                meta_file.unlink()
            except OSError:
                pass
        raise


def inspect_app(app_id: str, state_root: Path = DEFAULT_STATE_ROOT) -> dict[str, Any]:
    try:
        app_id = compat_profile.validate_app_id(app_id)
    except compat_profile.ProfileError as exc:
        raise InstallError(str(exc), code="invalid-app-id") from exc

    meta_file = state_root / "metadata" / f"{app_id}.json"
    _assert_safe_path(meta_file, allow_missing=False)
    fd = os.open(
        str(meta_file),
        os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise InstallError(f"metadata is not a regular file: {meta_file}", code="corrupt-metadata")
        raw_bytes = os.read(fd, 128 * 1024 + 1)
    finally:
        os.close(fd)
    if len(raw_bytes) > 128 * 1024:
        raise InstallError(f"metadata exceeds size limit: {meta_file}", code="corrupt-metadata")
    try:
        data = json.loads(
            raw_bytes.decode("utf-8"),
            parse_constant=_reject_json_constant,
            object_pairs_hook=_strict_json_pairs,
        )
    except (UnicodeDecodeError, ValueError) as exc:
        raise InstallError(f"corrupt metadata JSON for {app_id!r}: {exc}", code="corrupt-metadata") from exc
    if not isinstance(data, dict) or data.get("schema") != INSTALL_SCHEMA_VERSION or data.get("app_id") != app_id:
        raise InstallError(f"corrupt metadata for {app_id!r}", code="corrupt-metadata")
    return data


def verify_app(
    app_id: str,
    state_root: Path = DEFAULT_STATE_ROOT,
    desktop_dir: Path = DEFAULT_DESKTOP_DIR,
) -> dict[str, Any]:
    rec = inspect_app(app_id, state_root=state_root)
    prefix_dir = Path(rec["prefix_dir"])
    installed_exe = Path(rec["installed_exe"])
    desktop_file = Path(rec["desktop_file"])
    profile_file = Path(rec["profile_file"])

    checks = {
        "prefix_exists": prefix_dir.is_dir() and not prefix_dir.is_symlink(),
        "offline_marker_exists": (prefix_dir / ".wcos-offline").is_file(),
        "exe_exists": installed_exe.is_file() and not installed_exe.is_symlink(),
        "desktop_exists": desktop_file.is_file() and not desktop_file.is_symlink(),
        "profile_exists": profile_file.is_file() and not profile_file.is_symlink(),
        "prefix_contained": _is_within(prefix_dir, state_root / "prefixes"),
        "desktop_contained": _is_within(desktop_file, desktop_dir),
    }
    if checks["exe_exists"]:
        h = hashlib.sha256()
        total = 0
        sha_ok = False
        try:
            fd = os.open(
                str(installed_exe),
                os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
            )
            try:
                fst = os.fstat(fd)
                if stat.S_ISREG(fst.st_mode) and (fst.st_mode & 0o444) != 0 and fst.st_size <= MAX_EXE_BYTES:
                    while True:
                        chunk = os.read(fd, 65536)
                        if not chunk:
                            sha_ok = True
                            break
                        total += len(chunk)
                        if total > MAX_EXE_BYTES:
                            break
                        h.update(chunk)
            finally:
                os.close(fd)
        except OSError:
            sha_ok = False
        checks["sha256_match"] = sha_ok and (h.hexdigest() == rec["source_sha256"])
    else:
        checks["sha256_match"] = False

    return {
        "app_id": app_id,
        "ok": all(checks.values()),
        "checks": checks,
    }


def uninstall_app(
    *,
    app_id: str,
    state_root: Path = DEFAULT_STATE_ROOT,
    desktop_dir: Path = DEFAULT_DESKTOP_DIR,
) -> dict[str, Any]:
    """Remove an installed app cleanly and verify zero residue remains."""
    rec = inspect_app(app_id, state_root=state_root)
    prefixes_dir, metadata_dir, profiles_dir, ddir = _roots(state_root, desktop_dir)

    prefix_dir = Path(rec["prefix_dir"])
    desktop_file = Path(rec["desktop_file"])
    profile_file = Path(rec["profile_file"])
    meta_file = metadata_dir / f"{app_id}.json"

    # Fail-closed containment check before deleting anything.
    if not _is_within(prefix_dir, prefixes_dir):
        raise InstallError(f"prefix outside managed root: {prefix_dir}", code="containment-violation")
    if not _is_within(desktop_file, ddir):
        raise InstallError(f"desktop file outside managed root: {desktop_file}", code="containment-violation")
    if not _is_within(profile_file, profiles_dir):
        raise InstallError(f"profile outside managed root: {profile_file}", code="containment-violation")

    removed: list[str] = []
    if os.path.lexists(str(prefix_dir)):
        _assert_safe_path(prefix_dir)
        shutil.rmtree(prefix_dir)
        removed.append(str(prefix_dir))
    if os.path.lexists(str(desktop_file)):
        _assert_safe_path(desktop_file)
        desktop_file.unlink()
        removed.append(str(desktop_file))
    if os.path.lexists(str(profile_file)):
        _assert_safe_path(profile_file)
        profile_file.unlink()
        removed.append(str(profile_file))
    if meta_file.exists():
        _assert_safe_path(meta_file)
        meta_file.unlink()
        removed.append(str(meta_file))

    remaining = [
        str(p)
        for p in (prefix_dir, desktop_file, profile_file, meta_file)
        if p.exists() or p.is_symlink()
    ]
    return {
        "app_id": app_id,
        "removed": removed,
        "remaining_paths": remaining,
        "zero_residue": len(remaining) == 0,
    }


def list_apps(state_root: Path = DEFAULT_STATE_ROOT) -> list[dict[str, Any]]:
    _assert_safe_path(state_root, allow_missing=True)
    meta_dir = state_root / "metadata"
    _assert_safe_path(meta_dir, allow_missing=True)
    if not os.path.lexists(str(meta_dir)):
        return []
    st_m = os.lstat(str(meta_dir))
    if not stat.S_ISDIR(st_m.st_mode):
        raise InstallError(f"metadata dir is not a directory: {_scrub_user_path(meta_dir)}", code="forbidden-path")
    if (st_m.st_mode & 0o444) == 0 or not os.access(str(meta_dir), os.R_OK | os.X_OK):
        raise InstallError(f"metadata dir is unreadable: {_scrub_user_path(meta_dir)}", code="unreadable-file")
    out: list[dict[str, Any]] = []
    for entry in sorted(meta_dir.glob("*.json")):
        if entry.is_symlink():
            raise InstallError(f"refusing symlink in metadata dir: {_scrub_user_path(entry)}", code="symlink-refused")
        out.append(inspect_app(entry.stem, state_root=state_root))
    return out


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="WCOS Windows app install wizard & clean uninstall engine")
    ap.add_argument("--state-root", type=_raw_cli_path, default=DEFAULT_STATE_ROOT)
    ap.add_argument("--desktop-dir", type=_raw_cli_path, default=DEFAULT_DESKTOP_DIR)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_inst = sub.add_parser("install", help="Install a Windows PE executable into an isolated prefix")
    p_inst.add_argument("--app-id", required=True)
    p_inst.add_argument("--display-name", required=True)
    p_inst.add_argument("--source", type=_raw_cli_path, required=True)
    p_inst.add_argument("--terminal", action="store_true")
    p_inst.add_argument("--categories", default="Utility;")

    p_uninst = sub.add_parser("uninstall", help="Uninstall an app cleanly with zero residue")
    p_uninst.add_argument("app_id")

    p_insp = sub.add_parser("inspect", help="Show installed app metadata")
    p_insp.add_argument("app_id")

    p_ver = sub.add_parser("verify", help="Verify installed app integrity and containment")
    p_ver.add_argument("app_id")

    sub.add_parser("list", help="List installed Windows apps")
    return ap


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = _build_parser()
    args = ap.parse_args(argv)
    try:
        if args.cmd == "install":
            rec = install_app(
                app_id=args.app_id,
                display_name=args.display_name,
                source_exe=args.source,
                state_root=args.state_root,
                desktop_dir=args.desktop_dir,
                terminal=args.terminal,
                categories=args.categories,
            )
            print(json.dumps(rec, indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "uninstall":
            res = uninstall_app(
                app_id=args.app_id,
                state_root=args.state_root,
                desktop_dir=args.desktop_dir,
            )
            print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
            return 0 if res["zero_residue"] else 1
        if args.cmd == "inspect":
            print(json.dumps(inspect_app(args.app_id, state_root=args.state_root), indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "verify":
            res = verify_app(args.app_id, state_root=args.state_root, desktop_dir=args.desktop_dir)
            print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
            return 0 if res["ok"] else 1
        if args.cmd == "list":
            print(json.dumps(list_apps(state_root=args.state_root), indent=2, sort_keys=True, allow_nan=False))
            return 0
    except InstallError as exc:
        print(f"wcos-app-installer: {exc.code}: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"wcos-app-installer: io-error: {_scrub_user_path(exc.strerror or exc)}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
