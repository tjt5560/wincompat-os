#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 7 (P7-38): Installed Windows app manifest export & restore helper.

Exports and restores local-only Windows app metadata and per-app compatibility
profiles (`wcos-compat-profile-v1`) so a user can move their WCOS setup to
another PC without cloud accounts, telemetry, or copying proprietary binaries:
- Export captures app IDs, display names, architectures, basename-only
  `source_filename`, `source_sha256`, `source_bytes`, categories, and
  normalized per-app compatibility profiles (`contains_binaries: false`).
- Export NEVER copies `.exe`/`.dll` binaries, Wine prefixes, or user documents.
- Integrity hash (`integrity_sha256`) over canonical payload JSON is verified
  fail-closed on load/validate/restore.
- Restore writes profiles atomically (`0600`, `O_NOFOLLOW`, default
  `overwrite=False` so existing local tweaks are preserved unless requested),
  supports `--dry-run`, and reports missing apps as `reinstall-required`
  without synthesizing executables or shortcuts.

Schema: wcos-compat-setup-manifest-v1.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

try:
    from compat.apps import app_installer, compat_profile
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import app_installer  # type: ignore[no-redef]
    import compat_profile  # type: ignore[no-redef]

SCHEMA_VERSION = "wcos-compat-setup-manifest-v1"
MAX_MANIFEST_BYTES = 2 * 1024 * 1024  # 2 MiB fail-closed cap
MAX_MANIFEST_APPS = 512
MAX_STANDALONE_PROFILES = 512
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
VALID_ARCHES = ("x86_64", "x86")
FORBIDDEN_PATH_PREFIXES = ("/dev/", "/proc/", "/sys/")
FORBIDDEN_BINARY_KEYS = frozenset(
    {
        "binary",
        "binaries",
        "exe_bytes",
        "exe_data",
        "exe_b64",
        "payload_b64",
        "prefix_archive",
        "prefix_tar",
        "raw_pe",
    }
)


class ManifestError(ValueError):
    """Raised when a setup manifest export, load, or restore fails validation."""

    def __init__(self, message: str, code: str = "manifest-error") -> None:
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

def _raw_cli_path(raw: str) -> Path:
    if not raw or not raw.strip() or "\x00" in raw or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise argparse.ArgumentTypeError("empty, whitespace-only, or control-character path refused")
    return Path(raw)


def _assert_safe_path(path: Path, *, allow_missing: bool = False) -> Path:
    raw = str(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ManifestError("refusing empty, whitespace-only, or control-character path", code="forbidden-path")
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ManifestError(f"refusing parent traversal in path: {_scrub_user_path(path)}", code="forbidden-path")
    for candidate in (str(path), re.sub(r"/+", "/", raw), os.path.abspath(str(path)), str(path.resolve(strict=False))):
        for prefix in FORBIDDEN_PATH_PREFIXES:
            if candidate == prefix.rstrip("/") or candidate.startswith(prefix):
                raise ManifestError(f"forbidden system path: {_scrub_user_path(path)}", code="forbidden-path")
    cur = Path(os.path.abspath(str(path)))
    for anc in cur.parents:
        if anc == Path(anc.anchor):
            break
        try:
            st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ManifestError(f"refusing non-directory ancestor: {anc}", code="forbidden-path") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ManifestError(f"refusing symlinked ancestor: {anc}", code="symlink-refused")
        if not stat.S_ISDIR(st.st_mode):
            raise ManifestError(f"refusing non-directory ancestor: {anc}", code="forbidden-path")
    try:
        t_st = os.lstat(str(path))
    except FileNotFoundError:
        t_st = None
    except NotADirectoryError as exc:
        raise ManifestError(f"refusing non-directory ancestor in path: {path}", code="forbidden-path") from exc
    if t_st is not None:
        if stat.S_ISLNK(t_st.st_mode):
            raise ManifestError(f"refusing symlink path: {path}", code="symlink-refused")
        if stat.S_ISFIFO(t_st.st_mode) or stat.S_ISSOCK(t_st.st_mode) or stat.S_ISBLK(t_st.st_mode) or stat.S_ISCHR(t_st.st_mode):
            raise ManifestError(f"refusing special file path: {path}", code="forbidden-path")
    if not allow_missing and not path.exists():
        raise ManifestError(f"path does not exist: {path}", code="not-found")
    return path


def _sanitize_basename(name: str, field_name: str) -> str:
    if not isinstance(name, str) or not name.strip():
        raise ManifestError(f"missing or empty {field_name}", code="invalid-field")
    cleaned = name.strip()
    if "/" in cleaned or "\\" in cleaned or ".." in cleaned or "\x00" in cleaned:
        raise ManifestError(
            f"{field_name} must be a plain filename without path separators: {name!r}",
            code="path-traversal",
        )
    if len(cleaned) > 128:
        raise ManifestError(f"{field_name} exceeds 128 characters", code="invalid-field")
    return cleaned


def _compute_integrity_sha256(apps: list[dict[str, Any]], standalone_profiles: list[dict[str, Any]]) -> str:
    payload = json.dumps(
        {"apps": apps, "standalone_profiles": standalone_profiles},
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _atomic_write_json(path: Path, data: dict[str, Any], mode: int = 0o600) -> Path:
    _assert_safe_path(path, allow_missing=True)
    try:
        st_dst = os.lstat(str(path))
        if not stat.S_ISREG(st_dst.st_mode):
            raise ManifestError(f"refusing non-regular target: {path}", code="non-regular-refused")
    except FileNotFoundError:
        pass
    parent = path.parent
    _assert_safe_path(parent, allow_missing=True)
    existing_anc = None
    for cand in (parent, *parent.parents):
        if cand.exists():
            existing_anc = cand
            break
    if existing_anc is not None:
        try:
            sv = os.statvfs(str(existing_anc))
        except OSError:
            sv = None
        if sv is not None and isinstance(sv.f_flag, int) and (sv.f_flag & getattr(os, "ST_RDONLY", 1)):
            raise ManifestError(f"output directory is read-only: {_scrub_user_path(existing_anc)}", code="readonly-dir")
        st_par = os.lstat(str(existing_anc))
        if stat.S_ISLNK(st_par.st_mode):
            raise ManifestError(f"refusing symlink parent directory: {_scrub_user_path(existing_anc)}", code="symlink-refused")
        if (st_par.st_mode & 0o222) == 0 or not os.access(str(existing_anc), os.W_OK | os.X_OK):
            raise ManifestError(f"output directory is not writable: {_scrub_user_path(existing_anc)}", code="readonly-dir")
    if not parent.exists():
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if parent.is_symlink():
        raise ManifestError(f"refusing symlink parent directory: {_scrub_user_path(parent)}", code="symlink-refused")

    payload = (json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    tmp_name = str(parent / f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}")
    fd = os.open(
        tmp_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
        mode,
    )
    try:
        try:
            os.fchmod(fd, mode)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, getattr(errno, "ENOSYS", errno.EOPNOTSUPP)):
                raise
        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while writing setup manifest")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, str(path))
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
    return path


def _resolve_profiles_dir(state_root: Path, profiles_dir: Path | None) -> Path:
    return profiles_dir if profiles_dir is not None else (state_root / "profiles")


def _validate_app_entry(entry: Any) -> dict[str, Any]:
    if not isinstance(entry, dict):
        raise ManifestError("app entry must be a JSON object", code="invalid-entry")
    for bad_key in FORBIDDEN_BINARY_KEYS:
        if bad_key in entry:
            raise ManifestError(
                f"binary payload field {bad_key!r} is forbidden in setup manifest",
                code="binary-forbidden",
            )
    try:
        app_id = compat_profile.validate_app_id(entry.get("app_id", ""))
    except compat_profile.ProfileError as exc:
        raise ManifestError(str(exc), code="invalid-app-id") from exc

    display_name = entry.get("display_name")
    if not isinstance(display_name, str) or not display_name.strip() or len(display_name) > 128:
        raise ManifestError(f"invalid display_name for {app_id!r}", code="invalid-field")
    if any(ord(c) < 32 for c in display_name):
        raise ManifestError(f"control characters forbidden in display_name for {app_id!r}", code="invalid-field")

    arch = entry.get("arch")
    if arch not in VALID_ARCHES:
        raise ManifestError(f"invalid arch {arch!r} for {app_id!r}", code="invalid-field")

    source_filename = _sanitize_basename(entry.get("source_filename", ""), "source_filename")

    source_sha256 = entry.get("source_sha256")
    if not isinstance(source_sha256, str) or not SHA256_RE.match(source_sha256):
        raise ManifestError(f"invalid source_sha256 for {app_id!r}", code="invalid-field")

    source_bytes = entry.get("source_bytes")
    if isinstance(source_bytes, bool) or not isinstance(source_bytes, int) or source_bytes <= 0:
        raise ManifestError(f"invalid source_bytes for {app_id!r}", code="invalid-field")
    if source_bytes > app_installer.MAX_EXE_BYTES:
        raise ManifestError(f"source_bytes exceeds installer cap for {app_id!r}", code="invalid-field")

    terminal = entry.get("terminal", False)
    if not isinstance(terminal, bool):
        raise ManifestError(f"terminal must be boolean for {app_id!r}", code="invalid-field")

    categories = entry.get("categories", "Application;")
    if not isinstance(categories, str) or len(categories) > 128 or any(ord(c) < 32 for c in categories):
        raise ManifestError(f"invalid categories for {app_id!r}", code="invalid-field")

    raw_profile = entry.get("profile")
    try:
        profile = compat_profile.validate_profile(raw_profile)
    except compat_profile.ProfileError as exc:
        raise ManifestError(f"invalid embedded profile for {app_id!r}: {exc}", code="invalid-profile") from exc
    if profile["app_id"] != app_id:
        raise ManifestError(
            f"embedded profile app_id {profile['app_id']!r} != entry app_id {app_id!r}",
            code="app-id-mismatch",
        )

    return {
        "app_id": app_id,
        "display_name": display_name.strip(),
        "arch": arch,
        "source_filename": source_filename,
        "source_sha256": source_sha256,
        "source_bytes": source_bytes,
        "terminal": terminal,
        "categories": categories,
        "profile": profile,
    }


def export_manifest(
    *,
    state_root: Path = app_installer.DEFAULT_STATE_ROOT,
    profiles_dir: Path | None = None,
) -> dict[str, Any]:
    """Build a clean-room, metadata-only manifest of installed Windows apps & profiles."""
    _assert_safe_path(state_root, allow_missing=True)
    pdir = _resolve_profiles_dir(state_root, profiles_dir)
    _assert_safe_path(pdir, allow_missing=True)

    installed = app_installer.list_apps(state_root=state_root)
    all_profiles = compat_profile.list_profiles(pdir)
    profile_map = {p["app_id"]: p for p in all_profiles}

    apps_out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for rec in sorted(installed, key=lambda r: r["app_id"]):
        app_id = rec["app_id"]
        seen_ids.add(app_id)
        prof = profile_map.get(app_id) or compat_profile.default_profile(app_id)
        entry = _validate_app_entry(
            {
                "app_id": app_id,
                "display_name": rec["display_name"],
                "arch": rec["arch"],
                "source_filename": Path(rec["source_filename"]).name,
                "source_sha256": rec["source_sha256"],
                "source_bytes": int(rec["source_bytes"]),
                "terminal": bool(rec.get("terminal", False)),
                "categories": rec.get("categories", "Application;"),
                "profile": prof,
            }
        )
        apps_out.append(entry)

    standalone_out: list[dict[str, Any]] = [
        compat_profile.validate_profile(profile_map[aid])
        for aid in sorted(profile_map.keys())
        if aid not in seen_ids
    ]

    integrity = _compute_integrity_sha256(apps_out, standalone_out)
    return {
        "schema": SCHEMA_VERSION,
        "offline_only": True,
        "telemetry_enabled": False,
        "contains_binaries": False,
        "counts": {
            "apps": len(apps_out),
            "standalone_profiles": len(standalone_out),
        },
        "integrity_sha256": integrity,
        "apps": apps_out,
        "standalone_profiles": standalone_out,
    }


def write_manifest(manifest: dict[str, Any], output_path: Path) -> Path:
    """Validate and atomically write a setup manifest with mode 0600."""
    validated = validate_manifest(manifest)
    return _atomic_write_json(output_path, validated, mode=0o600)


def validate_manifest(data: Any) -> dict[str, Any]:
    """Validate a setup manifest fail-closed (schema, no binaries, integrity hash)."""
    if not isinstance(data, dict):
        raise ManifestError("manifest must be a JSON object", code="invalid-manifest")
    for bad_key in FORBIDDEN_BINARY_KEYS:
        if bad_key in data:
            raise ManifestError(
                f"binary payload field {bad_key!r} is forbidden in setup manifest",
                code="binary-forbidden",
            )
    if data.get("schema") != SCHEMA_VERSION:
        raise ManifestError(
            f"unsupported manifest schema {data.get('schema')!r}; expected {SCHEMA_VERSION!r}",
            code="unsupported-schema",
        )
    if data.get("offline_only") is not True:
        raise ManifestError("manifest must declare offline_only: true", code="policy-violation")
    if data.get("telemetry_enabled") is not False:
        raise ManifestError("manifest must declare telemetry_enabled: false", code="policy-violation")
    if data.get("contains_binaries") is not False:
        raise ManifestError("manifest must declare contains_binaries: false", code="binary-forbidden")

    raw_apps = data.get("apps")
    if not isinstance(raw_apps, list) or len(raw_apps) > MAX_MANIFEST_APPS:
        raise ManifestError(f"apps must be a list of <= {MAX_MANIFEST_APPS} entries", code="invalid-field")

    apps: list[dict[str, Any]] = []
    seen_app_ids: set[str] = set()
    for item in raw_apps:
        entry = _validate_app_entry(item)
        if entry["app_id"] in seen_app_ids:
            raise ManifestError(f"duplicate app_id in manifest: {entry['app_id']!r}", code="duplicate-app")
        seen_app_ids.add(entry["app_id"])
        apps.append(entry)

    raw_standalone = data.get("standalone_profiles", [])
    if not isinstance(raw_standalone, list) or len(raw_standalone) > MAX_STANDALONE_PROFILES:
        raise ManifestError(
            f"standalone_profiles must be a list of <= {MAX_STANDALONE_PROFILES} entries",
            code="invalid-field",
        )

    standalone: list[dict[str, Any]] = []
    seen_standalone: set[str] = set()
    for raw_prof in raw_standalone:
        try:
            prof = compat_profile.validate_profile(raw_prof)
        except compat_profile.ProfileError as exc:
            raise ManifestError(f"invalid standalone profile: {exc}", code="invalid-profile") from exc
        aid = prof["app_id"]
        if aid in seen_app_ids or aid in seen_standalone:
            raise ManifestError(f"duplicate profile app_id {aid!r}", code="duplicate-app")
        seen_standalone.add(aid)
        standalone.append(prof)

    expected_integrity = _compute_integrity_sha256(apps, standalone)
    actual_integrity = data.get("integrity_sha256")
    if not isinstance(actual_integrity, str) or actual_integrity != expected_integrity:
        raise ManifestError(
            "manifest integrity_sha256 mismatch (file may be tampered or corrupted)",
            code="integrity-mismatch",
        )

    return {
        "schema": SCHEMA_VERSION,
        "offline_only": True,
        "telemetry_enabled": False,
        "contains_binaries": False,
        "counts": {
            "apps": len(apps),
            "standalone_profiles": len(standalone),
        },
        "integrity_sha256": expected_integrity,
        "apps": apps,
        "standalone_profiles": standalone,
    }


def load_manifest(path: Path) -> dict[str, Any]:
    """Safely read (O_NOFOLLOW, bounded <= 2 MiB) and validate a setup manifest file."""
    _assert_safe_path(path, allow_missing=False)
    st0 = os.lstat(str(path))
    if stat.S_ISLNK(st0.st_mode):
        raise ManifestError(f"refusing symlink manifest: {_scrub_user_path(path)}", code="symlink-refused")
    if not stat.S_ISREG(st0.st_mode):
        raise ManifestError(f"refusing non-regular manifest: {_scrub_user_path(path)}", code="non-regular-refused")
    if (st0.st_mode & 0o444) == 0:
        raise ManifestError(f"manifest file is unreadable: {_scrub_user_path(path)}", code="io-error")
    fd = os.open(
        str(path),
        os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ManifestError(f"manifest is not a regular file: {path}", code="not-regular-file")
        if (st.st_mode & 0o444) == 0:
            raise ManifestError(f"manifest is unreadable (mode 0000): {_scrub_user_path(path)}", code="unreadable-file")
        if st.st_size > MAX_MANIFEST_BYTES:
            raise ManifestError(
                f"manifest exceeds {MAX_MANIFEST_BYTES} byte limit: {_scrub_user_path(path)}",
                code="too-large",
            )
        raw = os.read(fd, MAX_MANIFEST_BYTES + 1).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ManifestError(f"manifest is not valid UTF-8: {exc}", code="invalid-utf8") from exc
    finally:
        os.close(fd)

    try:
        data = json.loads(raw, object_pairs_hook=_strict_json_pairs, parse_constant=_reject_json_constant)
    except ValueError as exc:
        raise ManifestError(f"manifest is not valid JSON: {exc}", code="invalid-json") from exc
    return validate_manifest(data)


def restore_manifest(
    manifest_path: Path,
    *,
    state_root: Path = app_installer.DEFAULT_STATE_ROOT,
    profiles_dir: Path | None = None,
    overwrite: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Restore per-app compatibility profiles from a validated setup manifest.

    Never copies or synthesizes Windows executables; missing apps are reported
    under `pending_reinstall` with their expected `source_filename` and
    `source_sha256` so the user can reinstall from their own media.
    """
    _assert_safe_path(state_root, allow_missing=True)
    pdir = _resolve_profiles_dir(state_root, profiles_dir)
    _assert_safe_path(pdir, allow_missing=True)

    manifest = load_manifest(manifest_path)

    installed_map = {
        rec["app_id"]: rec for rec in app_installer.list_apps(state_root=state_root)
    }

    profiles_to_restore: list[dict[str, Any]] = [
        *[entry["profile"] for entry in manifest["apps"]],
        *manifest["standalone_profiles"],
    ]

    restored_profiles: list[str] = []
    skipped_existing_profiles: list[str] = []
    for prof in profiles_to_restore:
        aid = prof["app_id"]
        target = pdir / f"{aid}.json"
        if target.is_symlink():
            raise ManifestError(f"refusing symlink target profile: {target}", code="symlink-refused")
        if target.exists() and not overwrite:
            skipped_existing_profiles.append(aid)
            continue
        if not dry_run:
            compat_profile.save_profile(pdir, prof)
        restored_profiles.append(aid)

    already_installed: list[dict[str, Any]] = []
    pending_reinstall: list[dict[str, Any]] = []
    for entry in manifest["apps"]:
        aid = entry["app_id"]
        if aid in installed_map:
            local_sha = installed_map[aid].get("source_sha256")
            already_installed.append(
                {
                    "app_id": aid,
                    "display_name": entry["display_name"],
                    "sha256_match": local_sha == entry["source_sha256"],
                    "status": "installed" if local_sha == entry["source_sha256"] else "sha256-mismatch",
                }
            )
        else:
            pending_reinstall.append(
                {
                    "app_id": aid,
                    "display_name": entry["display_name"],
                    "arch": entry["arch"],
                    "source_filename": entry["source_filename"],
                    "source_sha256": entry["source_sha256"],
                    "status": "reinstall-required",
                }
            )

    return {
        "schema": SCHEMA_VERSION,
        "offline_only": True,
        "telemetry_enabled": False,
        "dry_run": bool(dry_run),
        "overwrite": bool(overwrite),
        "restored_profiles": restored_profiles,
        "skipped_existing_profiles": skipped_existing_profiles,
        "already_installed": already_installed,
        "pending_reinstall": pending_reinstall,
    }


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(
        description="WCOS installed Windows app setup manifest export & restore helper (P7-38, offline-only)."
    )
    ap.add_argument("--state-root", type=_raw_cli_path, default=app_installer.DEFAULT_STATE_ROOT)
    ap.add_argument("--profiles-dir", type=_raw_cli_path, default=None)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_exp = sub.add_parser("export", help="Export metadata-only app list & per-app compatibility profiles")
    p_exp.add_argument("--output", type=_raw_cli_path, default=None, help="Write manifest JSON (0600) to PATH")

    p_val = sub.add_parser("validate", help="Validate a setup manifest file fail-closed")
    p_val.add_argument("manifest", type=_raw_cli_path)

    p_res = sub.add_parser("restore", help="Restore per-app profiles and list apps requiring reinstall")
    p_res.add_argument("manifest", type=_raw_cli_path)
    p_res.add_argument("--overwrite", action="store_true", help="Overwrite existing local per-app profiles")
    p_res.add_argument("--dry-run", action="store_true", help="Preview restore actions without writing files")

    args = ap.parse_args(argv)
    try:
        if args.cmd == "export":
            manifest = export_manifest(state_root=args.state_root, profiles_dir=args.profiles_dir)
            if args.output is not None:
                write_manifest(manifest, args.output)
            print(json.dumps(manifest, indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "validate":
            manifest = load_manifest(args.manifest)
            print(json.dumps({"ok": True, "schema": manifest["schema"], "counts": manifest["counts"]}, indent=2, allow_nan=False))
            return 0
        if args.cmd == "restore":
            result = restore_manifest(
                args.manifest,
                state_root=args.state_root,
                profiles_dir=args.profiles_dir,
                overwrite=args.overwrite,
                dry_run=args.dry_run,
            )
            print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
            return 0
    except (ManifestError, app_installer.InstallError, compat_profile.ProfileError, OSError) as exc:
        print(f"setup-manifest: error: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
