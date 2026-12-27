#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS Phase 7 (P7-27) visible A/B slot status and safe rollback backend/CLI.

Reads systemd-boot BLS entries on the ESP (/efi/loader/entries/), reports
active and previous A/B slot versions, health, and boot-counting state in
human-readable or JSON form for Shell's Settings > Recovery UI, and safely
arms or cancels a verified rollback to the previous working slot without ever
modifying or wiping the persistent wcos-data partition.

Host-testable, offline, zero network.
"""
from __future__ import annotations

import argparse
import datetime as dt
import errno
import json
import os
import pathlib
import re
import secrets
import stat
import sys
import tempfile
from dataclasses import asdict, dataclass

SCHEMA_VERSION = "wcos-ab-rollback-status-v1"
RECEIPT_SCHEMA = "wcos-ab-rollback-receipt-v1"

SLOT_PARTUUIDS: dict[str, str] = {
    "a": "4f68bce3-0000-4000-8000-0000000000a1",
    "b": "4f68bce3-0000-4000-8000-0000000000b2",
}
WCOS_DATA_PARTUUID = "0fc63daf-0000-4000-8000-00000000da7a"

ENTRY_NAME_RE = re.compile(r"^wcos-([ab])(?:\+(\d+)(?:-(\d+))?)?\.conf$")
FORBIDDEN_CMDLINE_RE = re.compile(
    r"\b(?:wcos\.wipe|wcos\.factory_reset|systemd\.factory_reset|wipefs|mkfs\.)\b",
    re.IGNORECASE,
)


@dataclass
class SlotInfo:
    slot: str
    entry_file: str
    title: str
    version: int
    linux_path: str
    linux_present: bool
    options: str
    expected_partuuid: str
    partuuid_ok: bool
    destructive_flags: bool
    tries_left: int | None
    tries_done: int
    health: str  # "blessed" | "pending" | "bad" | "invalid"
    bootable: bool


FORBIDDEN_PATH_PREFIXES = ("/dev", "/proc", "/sys")
MAX_STATE_BYTES = 1 * 1024 * 1024
MAX_CONF_BYTES = 256 * 1024


USER_PATH_PII_RE = re.compile(
    r"""(?i)([/\\](?:home|Users|run[/\\]media|media|mnt)[/\\]|[A-Za-z]:[/\\]+Users[/\\]+)[^/\s'"\\,;]+|(?:(?<=file://localhost)|(?<![A-Za-z0-9_]))[/\\]root(?:[/\\][^/\s'"\\,;]*|(?![A-Za-z0-9_-]))"""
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
    _repl = lambda m: f"{m.group(1)}[REDACTED]" if m.group(1) else "[REDACTED]"
    if "%" in text or "&" in text:
        dec = _decode_pct_ascii(text)
        if dec != text:
            dec_out = USER_PATH_PII_RE.sub(_repl, dec)
            if dec_out != dec:
                return dec_out
    out = USER_PATH_PII_RE.sub(_repl, text)
    return out


def _is_readonly_fs(path: pathlib.Path) -> bool:
    probe = path
    while not os.path.lexists(str(probe)) and probe != probe.parent:
        probe = probe.parent
    if probe.is_symlink():
        return False
    try:
        st_mode = os.lstat(probe).st_mode
        if stat.S_ISDIR(st_mode) and (stat.S_IMODE(st_mode) & 0o222) == 0:
            return True
    except OSError:
        pass
    try:
        st = os.statvfs(probe)
    except OSError:
        return False
    flag = getattr(st, "f_flag", None)
    return isinstance(flag, int) and bool(flag & getattr(os, "ST_RDONLY", 1))


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, errno.ENOSYS):
            raise


def _assert_safe_path(path: pathlib.Path, label: str = "path") -> None:
    raw = str(path)
    if not raw.strip() or "\x00" in raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"refusing empty, NUL, or control-character path for {label}")
    safe_raw = _redact_user_path(raw)
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"refusing path traversal for {label}: {safe_raw}")
    if path.is_symlink():
        raise ValueError(f"refusing symlink for {label}: {safe_raw}")
    for ancestor in path.parents:
        if ancestor == pathlib.Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise ValueError(f"refusing symlinked ancestor for {label}: {_redact_user_path(str(ancestor))}")
        if ancestor.exists() and not ancestor.is_dir():
            raise ValueError(f"non-directory ancestor refused for {label}: {_redact_user_path(str(ancestor))}")
    norm_raw = re.sub(r"/+", "/", raw.replace("\\", "/"))
    for candidate in (raw, norm_raw, str(path.resolve(strict=False)), str(path.parent.resolve(strict=False))):
        for prefix in FORBIDDEN_PATH_PREFIXES:
            if candidate == prefix or candidate.startswith(prefix + "/"):
                raise ValueError(f"refusing system path for {label}: {safe_raw}")
    if os.path.lexists(raw):
        st = os.lstat(raw)
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise ValueError(f"refusing special file for {label}: {safe_raw}")
        if label == "esp_dir" and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory {label}: {safe_raw}")


def _read_regular_text(path: pathlib.Path, label: str, max_bytes: int = MAX_CONF_BYTES) -> str:
    _assert_safe_path(path, label=label)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise ValueError(f"cannot safely open {label} {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing non-regular {label}: {path}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"refusing unreadable {label}: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label} exceeds size cap ({max_bytes} bytes): {path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > max_bytes:
        raise ValueError(f"{label} exceeds size cap ({max_bytes} bytes): {path}")
    return data.decode("utf-8")


def _strict_json_loads(raw: str, label: str) -> object:
    def _no_dup(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r} in {label}")
            out[k] = v
        return out

    def _reject_const(tok: str) -> None:
        raise ValueError(f"non-standard JSON constant {tok!r} in {label}")

    return json.loads(raw, object_pairs_hook=_no_dup, parse_constant=_reject_const)


def _write_atomic(path: pathlib.Path, content: str, mode: int = 0o644) -> None:
    _assert_safe_path(path, label="output file")
    if _is_readonly_fs(path.parent):
        raise PermissionError(errno.EROFS, "read-only filesystem or directory", str(path.parent))
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    tmp_path: pathlib.Path | None = None
    fd = -1
    for attempt in range(32):
        candidate = path.parent / f".wcos-ab-{os.getpid()}-{secrets.token_hex(6)}-{attempt}.tmp"
        try:
            fd = os.open(str(candidate), flags, mode)
            tmp_path = candidate
            break
        except FileExistsError:
            continue
    if fd < 0 or tmp_path is None:
        raise OSError(f"unable to create atomic temp file in {path.parent}")
    try:
        _best_effort_fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp_path), str(path))
    except Exception:
        if fd >= 0:
            os.close(fd)
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def _parse_bls(path: pathlib.Path) -> dict[str, str]:
    fields: dict[str, str] = {}
    for raw in _read_regular_text(path, "bls_entry", MAX_CONF_BYTES).splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            fields[parts[0]] = parts[1].strip()
    return fields


def _read_loader_default(esp_dir: pathlib.Path) -> str | None:
    loader_conf = esp_dir / "loader" / "loader.conf"
    if loader_conf.is_symlink():
        raise ValueError(f"refusing symlinked loader.conf: {loader_conf}")
    if not loader_conf.is_file():
        return None
    for raw in _read_regular_text(loader_conf, "loader.conf", MAX_CONF_BYTES).splitlines():
        line = raw.strip()
        if line.startswith("default "):
            return line.split(None, 1)[1].strip()
    return None


def _set_loader_default(esp_dir: pathlib.Path, default_value: str) -> None:
    loader_conf = esp_dir / "loader" / "loader.conf"
    if loader_conf.is_symlink():
        raise ValueError(f"refusing to edit symlinked loader.conf: {loader_conf}")
    lines: list[str] = []
    replaced = False
    if loader_conf.is_file():
        for raw in _read_regular_text(loader_conf, "loader.conf", MAX_CONF_BYTES).splitlines():
            if raw.strip().startswith("default "):
                lines.append(f"default {default_value}")
                replaced = True
            else:
                lines.append(raw)
    if not replaced:
        lines.insert(0, f"default {default_value}")
    if not any(ln.strip().startswith("editor ") for ln in lines):
        lines.append("editor no")
    _write_atomic(loader_conf, "\n".join(lines) + "\n", mode=0o644)


def scan_slots(esp_dir: pathlib.Path) -> tuple[dict[str, SlotInfo], str | None]:
    _assert_safe_path(esp_dir, label="esp_dir")
    loader_dir = esp_dir / "loader"
    if loader_dir.is_symlink():
        raise ValueError(f"refusing symlinked loader dir: {loader_dir}")
    entries_dir = loader_dir / "entries"
    if entries_dir.is_symlink():
        raise ValueError(f"refusing symlinked entries dir: {entries_dir}")
    slots: dict[str, SlotInfo] = {}
    safe_entry: str | None = None
    if not entries_dir.is_dir():
        return slots, safe_entry

    for p in sorted(entries_dir.iterdir()):
        if p.is_symlink() or not p.is_file() or p.suffix != ".conf":
            continue
        if p.name in ("safe-wcos.conf", "wcos-safe.conf"):
            safe_entry = p.name
            continue
        m = ENTRY_NAME_RE.match(p.name)
        if not m:
            continue
        slot = m.group(1)
        tries_left = int(m.group(2)) if m.group(2) is not None else None
        tries_done = int(m.group(3)) if m.group(3) is not None else 0
        fields = _parse_bls(p)
        title = fields.get("title", f"WCOS Slot {slot.upper()}")
        try:
            version = int(fields.get("version", "0"))
        except ValueError:
            version = 0
        linux_path = fields.get("linux", "")
        rel_linux = linux_path.lstrip("/")
        linux_file = (esp_dir / rel_linux) if rel_linux else None
        linux_present = bool(
            linux_file is not None
            and linux_file.is_file()
            and not linux_file.is_symlink()
            and str(linux_file.resolve()).startswith(str(esp_dir.resolve()))
        )
        options = fields.get("options", "")
        expected_uuid = SLOT_PARTUUIDS[slot]
        partuuid_ok = f"root=PARTUUID={expected_uuid}" in options
        destructive = bool(FORBIDDEN_CMDLINE_RE.search(options))

        if not linux_present or not partuuid_ok or destructive:
            health = "invalid"
            bootable = False
        elif tries_left is None:
            health = "blessed"
            bootable = True
        elif tries_left > 0:
            health = "pending"
            bootable = True
        else:
            health = "bad"
            bootable = False

        slots[slot] = SlotInfo(
            slot=slot,
            entry_file=p.name,
            title=title,
            version=version,
            linux_path=linux_path,
            linux_present=linux_present,
            options=options,
            expected_partuuid=expected_uuid,
            partuuid_ok=partuuid_ok,
            destructive_flags=destructive,
            tries_left=tries_left,
            tries_done=tries_done,
            health=health,
            bootable=bootable,
        )
    return slots, safe_entry


def detect_active_slot(
    slots: dict[str, SlotInfo],
    cmdline: str | None = None,
    explicit_slot: str | None = None,
) -> str | None:
    if explicit_slot in ("a", "b"):
        return explicit_slot
    if cmdline:
        for slot, uuid in SLOT_PARTUUIDS.items():
            if f"root=PARTUUID={uuid}" in cmdline:
                return slot
    bootable = [s for s in slots.values() if s.bootable]
    if bootable:
        bootable.sort(key=lambda s: (-s.version, s.slot))
        return bootable[0].slot
    return next(iter(sorted(slots)), None)


def _read_state(state_file: pathlib.Path | None) -> dict | None:
    if state_file is None:
        return None
    _assert_safe_path(state_file, label="state_file")
    if not state_file.exists():
        return None
    flags = (
        os.O_RDONLY
        | os.O_CLOEXEC
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(str(state_file), flags)
    except OSError as exc:
        raise ValueError(f"cannot safely open state_file {state_file}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing non-regular state_file: {state_file}")
        if st.st_size > MAX_STATE_BYTES:
            raise ValueError(f"state_file exceeds 1 MiB size cap ({state_file})")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(MAX_STATE_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > MAX_STATE_BYTES:
        raise ValueError(f"state_file exceeds 1 MiB size cap ({state_file})")
    try:
        parsed = _strict_json_loads(data.decode("utf-8"), f"state_file ({state_file})")
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"corrupted or truncated state_file JSON ({state_file}): {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"state_file JSON must be an object ({state_file})")
    return parsed


def build_status(
    esp_dir: pathlib.Path,
    cmdline: str | None = None,
    explicit_slot: str | None = None,
    state_file: pathlib.Path | None = None,
) -> dict:
    slots, safe_entry = scan_slots(esp_dir)
    active = detect_active_slot(slots, cmdline=cmdline, explicit_slot=explicit_slot)
    previous = ("b" if active == "a" else "a") if active in ("a", "b") else None
    prev_info = slots.get(previous) if previous else None
    loader_default = _read_loader_default(esp_dir)
    armed_state = _read_state(state_file)

    rollback_available = False
    rollback_reason = ""
    if previous is None or prev_info is None:
        rollback_reason = "No previous system slot entry found on the EFI partition."
    elif prev_info.destructive_flags:
        rollback_reason = "Previous slot contains forbidden wipe/reset kernel flags."
    elif not prev_info.linux_present:
        rollback_reason = f"Previous slot kernel image is missing ({prev_info.linux_path or 'unset'})."
    elif not prev_info.partuuid_ok:
        rollback_reason = "Previous slot root PARTUUID does not match the expected WCOS A/B slot."
    elif prev_info.health == "bad":
        rollback_reason = f"Previous slot ({previous.upper()}) failed boot verification and is marked bad."
    elif prev_info.bootable:
        rollback_available = True
        rollback_reason = "Verified previous slot is ready for one-click rollback."
    else:
        rollback_reason = f"Previous slot ({previous.upper()}) is not bootable ({prev_info.health})."

    rollback_armed = bool(
        prev_info is not None
        and loader_default == prev_info.entry_file
    )

    if rollback_available and prev_info is not None:
        boot_menu_hint = (
            f"To return to the previous version (Slot {prev_info.slot.upper()}, v{prev_info.version}), "
            "pick 'Start previous version' in the boot menu or use Settings > Recovery > Roll back."
        )
    else:
        boot_menu_hint = (
            "Rollback is currently unavailable because no verified previous slot is present. "
            "Safe Mode remains available from the boot menu."
        )

    return {
        "schema": SCHEMA_VERSION,
        "esp_dir": str(esp_dir),
        "loader_default": loader_default,
        "active_slot": active,
        "previous_slot": previous,
        "slots": {k: asdict(v) for k, v in sorted(slots.items())},
        "rollback_available": rollback_available,
        "rollback_armed": rollback_armed,
        "rollback_reason": rollback_reason,
        "armed_receipt": armed_state,
        "safe_mode_entry": safe_entry,
        "user_data_protected": True,
        "wcos_data_partuuid": WCOS_DATA_PARTUUID,
        "boot_menu_hint": boot_menu_hint,
    }


def _update_entry_title(entry_path: pathlib.Path, new_title: str) -> None:
    if entry_path.is_symlink():
        raise ValueError(f"refusing to edit symlinked entry: {entry_path}")
    lines = _read_regular_text(entry_path, "bls_entry", MAX_CONF_BYTES).splitlines()
    out: list[str] = []
    replaced = False
    for raw in lines:
        if raw.strip().startswith("title "):
            out.append(f"title {new_title}")
            replaced = True
        else:
            out.append(raw)
    if not replaced:
        out.insert(0, f"title {new_title}")
    _write_atomic(entry_path, "\n".join(out) + "\n", mode=0o644)


def ensure_boot_menu_labels(
    esp_dir: pathlib.Path,
    cmdline: str | None = None,
    explicit_slot: str | None = None,
) -> dict:
    status = build_status(esp_dir, cmdline=cmdline, explicit_slot=explicit_slot)
    entries_dir = esp_dir / "loader" / "entries"
    updated: list[str] = []
    active = status["active_slot"]
    previous = status["previous_slot"]

    if active and active in status["slots"]:
        s = status["slots"][active]
        p = entries_dir / s["entry_file"]
        title = f"WCOS (Slot {active.upper()}, v{s['version']})"
        _update_entry_title(p, title)
        updated.append(s["entry_file"])

    if previous and previous in status["slots"] and status["slots"][previous]["bootable"]:
        s = status["slots"][previous]
        p = entries_dir / s["entry_file"]
        title = f"WCOS - Start previous version (Slot {previous.upper()}, v{s['version']})"
        _update_entry_title(p, title)
        updated.append(s["entry_file"])

    return {"ok": True, "updated_entries": updated}


# --- A/B update: GPU driver lockstep (docs/kernel/GPU_DRIVER_PACKAGING.md 4.2) ---

GPU_BRANCHES = {"nvidia-open": "nvidia-open-wcos", "nvidia-580": "nvidia-580-wcos"}
GPU_REQUIRED_MODULES = ("nvidia", "nvidia-modeset", "nvidia-drm", "nvidia-uvm")
GPU_NVIDIA_OPTIONS = ("modprobe.blacklist=nouveau", "nvidia_drm.modeset=1", "nvidia_drm.fbdev=1")
GPU_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")
GPU_SHA_RE = re.compile(r"^[0-9a-fA-F]{64}$")
GPU_RECORD_SCHEMA = "wcos-ab-gpu-slot-v1"
GPU_MAX_BYTES = 1024 * 1024 * 1024
UPDATE_CHOICES = [
    {"id": "wait", "label": "Wait for driver update"},
    {"id": "nouveau", "label": "Switch back to `nouveau` and upgrade now"},
]


def _gpu_open(path: pathlib.Path):
    _assert_safe_path(path, "driver extension file")
    fd = os.open(
        str(path),
        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0),
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("driver extension contains a non-regular file")
        if st.st_size > GPU_MAX_BYTES:
            raise ValueError("driver extension file exceeds size cap")
        return os.fdopen(fd, "rb"), st
    except BaseException:
        os.close(fd)
        raise


def _gpu_hash_file(path: pathlib.Path, dest: pathlib.Path | None = None) -> tuple[str, int]:
    import hashlib

    fh, st = _gpu_open(path)
    h = hashlib.sha256()
    total = 0
    out = None
    try:
        if dest is not None:
            _assert_safe_path(dest, "staged driver file")
            dest.parent.mkdir(parents=True, exist_ok=True)
            out = open(dest, "xb")
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > GPU_MAX_BYTES:
                raise ValueError("driver extension file exceeds size cap")
            h.update(chunk)
            if out is not None:
                out.write(chunk)
        if out is not None:
            out.flush()
            _best_effort_fchmod(out.fileno(), stat.S_IMODE(st.st_mode) & 0o755)
            os.fsync(out.fileno())
    finally:
        fh.close()
        if out is not None:
            out.close()
    return h.hexdigest(), total


def _gpu_ext_name(path: pathlib.Path) -> str:
    name = path.name[:-4] if path.name.endswith(".raw") and not path.is_dir() else path.name
    if not GPU_TOKEN_RE.fullmatch(name):
        raise ValueError("invalid driver extension name")
    return name


def _gpu_parse_env(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError("invalid driver extension metadata")
        key, value = line.split("=", 1)
        key = key.strip()
        if key in out:
            raise ValueError(f"duplicate driver extension metadata key: {key}")
        out[key] = value.strip().strip('"').strip("'")
    return out


def _gpu_raw_reader(path: pathlib.Path):
    import importlib.util

    here = pathlib.Path(__file__).resolve().parent
    candidates = (here / "verify-gpu-sysext.py", here.parent / "sysext" / "verify-gpu-sysext.py")
    for candidate in candidates:
        if candidate.is_file() and not candidate.is_symlink():
            name = "_wcos_ab_gpu_verifier"
            spec = importlib.util.spec_from_file_location(name, candidate)
            if spec is None or spec.loader is None:
                break
            mod = importlib.util.module_from_spec(spec)
            previous = sys.modules.get(name)
            old_bytecode = sys.dont_write_bytecode
            sys.modules[name] = mod
            sys.dont_write_bytecode = True
            try:
                spec.loader.exec_module(mod)
                return mod.SysextReader(path)
            except RuntimeError as exc:
                raise ValueError(str(exc)) from exc
            finally:
                sys.dont_write_bytecode = old_bytecode
                if previous is None:
                    sys.modules.pop(name, None)
                else:
                    sys.modules[name] = previous
    raise ValueError("raw driver extension cannot be verified: GPU extension verifier is unavailable")


class _GpuArtifact:
    def __init__(self, path: pathlib.Path):
        self.path = path
        _assert_safe_path(path, "driver extension")
        if not path.exists():
            raise ValueError("driver extension is missing")
        self.name = _gpu_ext_name(path)
        self.is_dir = path.is_dir()
        self.files: dict[str, pathlib.Path] = {}
        self.raw = None
        if self.is_dir:
            def fail(exc: OSError) -> None:
                raise exc

            for root, dirs, files in os.walk(path, followlinks=False, onerror=fail):
                for entry in dirs + files:
                    p = pathlib.Path(root) / entry
                    st = p.lstat()
                    if stat.S_ISLNK(st.st_mode):
                        raise ValueError("driver extension contains a symlink")
                    if stat.S_ISDIR(st.st_mode):
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        raise ValueError("driver extension contains a non-regular file")
                    self.files[p.relative_to(path).as_posix()] = p
        else:
            if not path.name.endswith(".raw"):
                raise ValueError("driver extension must be a directory or a .raw image")
            self.raw = _gpu_raw_reader(path)

    def read(self, rel: str) -> bytes | None:
        if self.is_dir:
            p = self.files.get(rel)
            if p is None:
                return None
            fh, st = _gpu_open(p)
            with fh:
                if st.st_size > 16 * 1024 * 1024:
                    raise ValueError("driver extension metadata exceeds size cap")
                data = fh.read(16 * 1024 * 1024 + 1)
            if len(data) > 16 * 1024 * 1024:
                raise ValueError("driver extension metadata exceeds size cap")
            return data
        return self.raw.read_bytes(rel)

    def metadata(self) -> dict[str, str]:
        data = self.read(f"usr/lib/extension-release.d/extension-release.{self.name}")
        if data is None:
            raise ValueError("driver extension metadata is missing")
        return _gpu_parse_env(data.decode("utf-8"))


def _gpu_module_stem(filename: str) -> str | None:
    for suffix in (".ko.zst", ".ko.xz", ".ko.gz", ".ko"):
        if filename.endswith(suffix):
            return filename[: -len(suffix)]
    return None


def verify_update_driver(
    artifact: pathlib.Path,
    *,
    kernel_release: str,
    branch: str,
    expected_sha256: str | None,
    expected_abi_sha256: str | None = None,
) -> dict:
    """Verify a GPU extension against a separately supplied SHA-256 pin.

    For a directory, the pin is the SHA-256 of its manifest, which must list
    every other file. For a .raw image, the pin is the SHA-256 of the image.
    """
    import hashlib

    if not expected_sha256 or not GPU_SHA_RE.fullmatch(expected_sha256):
        raise ValueError("a pinned SHA-256 is required to verify the driver extension")
    expected_sha256 = expected_sha256.lower()
    art = _GpuArtifact(artifact)
    manifest_rel = f"usr/share/wcos-gpu/{art.name}.manifest.json"
    release_rel = f"usr/lib/extension-release.d/extension-release.{art.name}"
    modprobe_rel = "usr/lib/modprobe.d/60-wcos-nvidia.conf"
    meta = art.metadata()
    if meta.get("ID") != "wcos" or meta.get("ARCHITECTURE") != "x86-64":
        raise ValueError("driver extension is not for WCOS x86-64")
    actual_branch = meta.get("WCOS_GPU_BRANCH", "")
    if actual_branch not in GPU_BRANCHES or meta.get("WCOS_GPU_PACKAGE") != GPU_BRANCHES[actual_branch]:
        raise ValueError("driver extension has an unsupported NVIDIA branch")
    if actual_branch != branch:
        raise ValueError(f"driver extension branch {actual_branch!r} does not match active branch {branch!r}")
    if meta.get("WCOS_KERNEL_RELEASE") != kernel_release:
        raise ValueError(
            f"driver extension is for kernel {meta.get('WCOS_KERNEL_RELEASE', '')!r}, "
            f"not {kernel_release!r}"
        )
    if expected_abi_sha256 is not None:
        if not GPU_SHA_RE.fullmatch(expected_abi_sha256):
            raise ValueError("invalid kernel ABI SHA-256")
        if meta.get("WCOS_KERNEL_ABI_SHA256", "").lower() != expected_abi_sha256.lower():
            raise ValueError("driver extension does not match the new kernel ABI")

    manifest_bytes = art.read(manifest_rel)
    if manifest_bytes is None:
        raise ValueError("driver extension manifest is missing")
    manifest = _strict_json_loads(manifest_bytes.decode("utf-8"), "driver extension manifest")
    if not isinstance(manifest, dict):
        raise ValueError("driver extension manifest must be an object")
    if (
        manifest.get("extension_name") != art.name
        or manifest.get("kernel_release") != kernel_release
        or manifest.get("branch") != branch
    ):
        raise ValueError("driver extension manifest does not match its metadata")
    if manifest.get("kernel_abi_sha256") not in (None, "", meta.get("WCOS_KERNEL_ABI_SHA256")):
        raise ValueError("driver extension manifest has a conflicting kernel ABI")

    digest = hashlib.sha256(manifest_bytes).hexdigest() if art.is_dir else _gpu_hash_file(artifact)[0]
    if digest != expected_sha256:
        raise ValueError("driver extension does not match the pinned SHA-256")

    files = manifest.get("files_sha256")
    if not isinstance(files, dict) or not files:
        raise ValueError("driver extension manifest has no file hashes")
    total = 0
    for rel, expected in files.items():
        if (
            not isinstance(rel, str)
            or not rel
            or rel.startswith("/")
            or "\\" in rel
            or any(part in ("", ".", "..") for part in rel.split("/"))
            or any(ord(c) < 32 or ord(c) == 127 for c in rel)
        ):
            raise ValueError("driver extension manifest contains an unsafe path")
        if not isinstance(expected, str) or not GPU_SHA_RE.fullmatch(expected):
            raise ValueError("driver extension manifest contains an invalid file hash")
        if art.is_dir:
            p = art.files.get(rel)
            if p is None:
                raise ValueError(f"driver extension file is missing: {rel}")
            actual, size = _gpu_hash_file(p)
        else:
            if any(c in rel for c in ('"', "'", " ")):
                raise ValueError("raw driver extension manifest contains an unsafe path")
            data = art.read(rel)
            if data is None:
                raise ValueError(f"driver extension file is missing: {rel}")
            actual, size = hashlib.sha256(data).hexdigest(), len(data)
        total += size
        if total > GPU_MAX_BYTES:
            raise ValueError("driver extension exceeds size cap")
        if actual != expected.lower():
            raise ValueError(f"driver extension file hash mismatch: {rel}")
    if art.is_dir and set(art.files) != set(files) | {manifest_rel}:
        raise ValueError("driver extension contains files not listed in its manifest")

    mod_dir = f"usr/lib/modules/{kernel_release}/updates/wcos-gpu"
    if art.is_dir:
        names = [rel[len(mod_dir) + 1 :] for rel in art.files if rel.startswith(mod_dir + "/")]
        names = [n for n in names if "/" not in n]
    else:
        names = art.raw.list_dir(mod_dir)
    modules: dict[str, str] = {}
    for name in names:
        stem = _gpu_module_stem(name)
        if stem in GPU_REQUIRED_MODULES:
            if stem in modules:
                raise ValueError(f"driver extension contains duplicate module: {stem}")
            modules[stem] = f"{mod_dir}/{name}"
    for stem in GPU_REQUIRED_MODULES:
        if stem not in modules:
            raise ValueError(f"driver extension is missing required module: {stem}")
    for rel in (release_rel, modprobe_rel, *modules.values()):
        if rel not in files:
            raise ValueError(f"driver extension manifest does not cover required file: {rel}")
    dropin = art.read(modprobe_rel)
    if dropin is None:
        raise ValueError("driver extension modprobe configuration is missing")
    lines = [line.split("#", 1)[0].split() for line in dropin.decode("utf-8").splitlines()]
    if ["blacklist", "nouveau"] not in lines or not any(
        len(line) >= 3 and line[:2] == ["options", "nvidia_drm"] and "modeset=1" in line[2:]
        for line in lines
    ):
        raise ValueError("driver extension modprobe configuration is invalid")
    return {
        "extension": artifact.name,
        "branch": branch,
        "kernel_release": kernel_release,
        "sha256": digest,
    }


def _gpu_values(options: str, key: str) -> list[str]:
    values = []
    for token in options.split():
        if token == key:
            values.append("")
        elif token.startswith(key + "="):
            values.append(token.split("=", 1)[1])
    return values


def _gpu_has_nvidia_flags(options: str) -> bool:
    for token in options.split():
        for key in ("modprobe.blacklist", "module_blacklist"):
            if token.startswith(key + "="):
                if "nouveau" in token.split("=", 1)[1].split(","):
                    return True
        if token in ("nvidia_drm.modeset=1", "nvidia_drm.fbdev=1"):
            return True
    return False


def _gpu_record_path(esp_dir: pathlib.Path, slot: str) -> pathlib.Path:
    return esp_dir / "loader" / f"wcos-gpu-{slot}.json"


def _gpu_read_record(esp_dir: pathlib.Path, slot: str) -> dict | None:
    path = _gpu_record_path(esp_dir, slot)
    _assert_safe_path(path, "slot driver record")
    if not path.exists():
        return None
    record = _strict_json_loads(_read_regular_text(path, "slot driver record"), "slot driver record")
    if (
        not isinstance(record, dict)
        or record.get("schema") != GPU_RECORD_SCHEMA
        or record.get("slot") != slot
        or record.get("driver") not in (*GPU_BRANCHES, "nouveau")
    ):
        raise ValueError(f"invalid driver record for slot {slot.upper()}")
    return record


def _gpu_recorded_artifact(esp_dir: pathlib.Path, slot: str, record: dict) -> pathlib.Path:
    store = record.get("store")
    if store is None:
        base = esp_dir / "wcos-gpu"
    elif isinstance(store, str) and store and pathlib.Path(store).is_absolute():
        base = pathlib.Path(store)
    else:
        raise ValueError("invalid driver store in slot record")
    generation = record.get("generation")
    extension = record.get("extension")
    if not isinstance(generation, str) or not re.fullmatch(r"gen-[0-9a-f]{16}", generation):
        raise ValueError("invalid driver generation in slot record")
    if not isinstance(extension, str) or not GPU_TOKEN_RE.fullmatch(extension):
        raise ValueError("invalid driver extension in slot record")
    return base / slot / generation / extension


def _gpu_slot_driver(esp_dir: pathlib.Path, info: SlotInfo) -> dict | None:
    """Check that a managed slot still has the driver recorded for it."""
    record = _gpu_read_record(esp_dir, info.slot)
    if record is None:
        if _gpu_values(info.options, "wcos.gpu_extension"):
            raise ValueError(f"driver record is missing for slot {info.slot.upper()}")
        return None
    driver = record["driver"]
    kernel = record.get("kernel_release")
    if not isinstance(kernel, str) or not GPU_TOKEN_RE.fullmatch(kernel):
        raise ValueError("invalid kernel release in slot driver record")
    if _gpu_values(info.options, "wcos.gpu_driver") != [driver]:
        raise ValueError(f"boot entry and driver record disagree for slot {info.slot.upper()}")
    if _gpu_values(info.options, "wcos.kernel_release") != [kernel]:
        raise ValueError(f"boot entry and driver record disagree on kernel for slot {info.slot.upper()}")
    if driver == "nouveau":
        if _gpu_has_nvidia_flags(info.options) or _gpu_values(info.options, "wcos.gpu_extension"):
            raise ValueError(f"nouveau slot {info.slot.upper()} still has NVIDIA boot options")
        return {"driver": "nouveau", "kernel_release": kernel}
    artifact = _gpu_recorded_artifact(esp_dir, info.slot, record)
    if _gpu_values(info.options, "wcos.gpu_extension") != [artifact.name]:
        raise ValueError(f"boot entry and driver record disagree on extension for slot {info.slot.upper()}")
    verified = verify_update_driver(
        artifact,
        kernel_release=kernel,
        branch=driver,
        expected_sha256=record.get("sha256") if isinstance(record.get("sha256"), str) else None,
        expected_abi_sha256=record.get("kernel_abi_sha256"),
    )
    return {
        "driver": driver,
        "kernel_release": kernel,
        "extension": verified["extension"],
        "sha256": verified["sha256"],
    }


def _gpu_active_extension_branch(path: pathlib.Path, *, ignore_unrelated: bool = False) -> str | None:
    _assert_safe_path(path, "active extension")
    looks_nvidia = path.name.startswith("wcos-nvidia")
    if ignore_unrelated and not looks_nvidia:
        # Other system extensions may live beside the GPU extension.
        if path.is_dir():
            rel = path / "usr" / "lib" / "extension-release.d" / f"extension-release.{path.name}"
            if not os.path.lexists(rel):
                return None
            meta = _GpuArtifact(path).metadata()
            if "WCOS_GPU_BRANCH" not in meta:
                return None
        else:
            return None
    meta = _GpuArtifact(path).metadata()
    branch = meta.get("WCOS_GPU_BRANCH")
    if branch is None and not looks_nvidia:
        return None
    if branch not in GPU_BRANCHES or meta.get("WCOS_GPU_PACKAGE") != GPU_BRANCHES.get(branch):
        raise ValueError("active NVIDIA extension has an unsupported branch")
    return branch


def _gpu_cmdline_slot(cmdline: str | None) -> str | None:
    found = []
    for value in _gpu_values(cmdline or "", "root"):
        for slot, uuid in SLOT_PARTUUIDS.items():
            if value.lower() == f"partuuid={uuid}".lower():
                found.append(slot)
    if len(set(found)) > 1:
        raise ValueError("command line identifies more than one A/B slot")
    return found[0] if found else None


def _gpu_rewrite_options(options: str, driver: str, kernel_release: str, extension: str | None) -> str:
    out: list[str] = []
    for token in options.split():
        key = token.split("=", 1)[0]
        if key in ("wcos.gpu_driver", "wcos.gpu_extension", "wcos.kernel_release"):
            continue
        if key in ("modprobe.blacklist", "module_blacklist") and "=" in token:
            rest = [m for m in token.split("=", 1)[1].split(",") if m and m != "nouveau"]
            if rest:
                out.append(f"{key}={','.join(rest)}")
            continue
        if key in ("nvidia_drm.modeset", "nvidia_drm.fbdev"):
            continue
        if driver != "nouveau" and token == "systemd.sysext=0":
            continue
        out.append(token)
    out.extend([f"wcos.kernel_release={kernel_release}", f"wcos.gpu_driver={driver}"])
    if driver != "nouveau":
        out.extend(GPU_NVIDIA_OPTIONS)
        if extension:
            out.append(f"wcos.gpu_extension={extension}")
    return " ".join(out)


def _gpu_overlap(a: pathlib.Path, b: pathlib.Path) -> bool:
    a = a.resolve(strict=False)
    b = b.resolve(strict=False)
    return a == b or a in b.parents or b in a.parents


def _prepare_update(
    esp_dir: pathlib.Path,
    *,
    new_kernel_release: str,
    cmdline: str | None,
    explicit_slot: str | None,
    active_extension: pathlib.Path | None,
    active_extensions_dir: pathlib.Path | None,
    active_driver: str | None,
    driver_extension: pathlib.Path | None,
    driver_sha256: str | None,
    new_kernel_abi_sha256: str | None,
    driver_store: pathlib.Path | None,
    choice: str | None,
) -> tuple[dict, dict]:
    if not isinstance(new_kernel_release, str) or not GPU_TOKEN_RE.fullmatch(new_kernel_release):
        raise ValueError("invalid new kernel release")
    if choice not in (None, "wait", "nouveau"):
        raise ValueError("invalid update choice")
    if active_driver is not None and active_driver not in GPU_BRANCHES:
        raise ValueError("invalid active NVIDIA driver branch")
    if new_kernel_abi_sha256 is not None and not GPU_SHA_RE.fullmatch(new_kernel_abi_sha256):
        raise ValueError("invalid kernel ABI SHA-256")

    slots, _ = scan_slots(esp_dir)
    detected = _gpu_cmdline_slot(cmdline)
    if explicit_slot is not None and explicit_slot not in ("a", "b"):
        raise ValueError("invalid active slot")
    if explicit_slot and detected and explicit_slot != detected:
        raise ValueError("explicit active slot conflicts with the running command line")
    active = explicit_slot or detected
    if active is None:
        raise ValueError("cannot determine the active slot; pass --active-slot")
    target = "b" if active == "a" else "a"
    entries = esp_dir / "loader" / "entries"
    if entries.is_dir():
        for slot in ("a", "b"):
            matches = [p for p in entries.iterdir() if (m := ENTRY_NAME_RE.match(p.name)) and m.group(1) == slot]
            if len(matches) != 1 or matches[0].is_symlink() or not matches[0].is_file():
                raise ValueError(f"slot {slot.upper()} must have exactly one regular boot entry")
    if active not in slots or target not in slots:
        raise ValueError("both A/B slots are required for an update")
    current, inactive = slots[active], slots[target]
    if not current.bootable:
        raise ValueError("active slot is not bootable, so rollback could not be guaranteed")
    if not inactive.linux_present or not inactive.partuuid_ok or inactive.destructive_flags:
        raise ValueError("inactive slot has a missing kernel, wrong root partition, or forbidden boot flags")

    old_entry = entries / inactive.entry_file
    old_text = _read_regular_text(old_entry, "bls_entry")
    counts: dict[str, int] = {}
    for line in old_text.splitlines():
        parts = line.strip().split(None, 1)
        if parts and not parts[0].startswith("#"):
            counts[parts[0]] = counts.get(parts[0], 0) + 1
    for field in ("options", "version", "linux"):
        if counts.get(field, 0) > 1:
            raise ValueError(f"inactive boot entry has multiple {field} lines")
    if _gpu_values(inactive.options, "root") != [f"PARTUUID={SLOT_PARTUUIDS[target]}"]:
        raise ValueError("inactive boot entry has an ambiguous or incorrect root partition")
    linux = pathlib.Path(inactive.linux_path.lstrip("/"))
    if ".." in linux.parts:
        raise ValueError("inactive boot entry has an unsafe kernel path")
    _assert_safe_path(esp_dir / linux, "inactive kernel")
    if inactive.linux_path == current.linux_path:
        raise ValueError("active and inactive slots share the same kernel image")

    branches: set[str] = set()
    nvidia = False
    option_sets = [current.options]
    if detected == active and cmdline:
        option_sets.append(cmdline)
    for options in option_sets:
        if _gpu_has_nvidia_flags(options):
            nvidia = True
        for value in _gpu_values(options, "wcos.gpu_driver"):
            if value in GPU_BRANCHES:
                nvidia = True
                branches.add(value)
            elif value != "nouveau":
                raise ValueError(f"unknown active GPU driver: {value!r}")
        if _gpu_values(options, "wcos.gpu_extension"):
            nvidia = True

    current_record = _gpu_read_record(esp_dir, active)
    if current_record is not None and current_record["driver"] in GPU_BRANCHES:
        nvidia = True
        branches.add(current_record["driver"])

    active_paths: list[tuple[pathlib.Path, bool]] = []
    if active_extension is not None:
        active_paths.append((active_extension, False))
    if active_extensions_dir is not None:
        _assert_safe_path(active_extensions_dir, "active extensions directory")
        if not active_extensions_dir.is_dir():
            raise ValueError("active extensions directory is missing")
        active_paths.extend((p, True) for p in sorted(active_extensions_dir.iterdir()))
    for path, ignore in active_paths:
        branch = _gpu_active_extension_branch(path, ignore_unrelated=ignore)
        if branch is not None:
            nvidia = True
            branches.add(branch)
    if active_driver is not None:
        nvidia = True
        branches.add(active_driver)
    if len(branches) > 1:
        raise ValueError("conflicting active NVIDIA driver branches")
    current_branch = next(iter(branches), None)

    store = driver_store if driver_store is not None else esp_dir / "wcos-gpu"
    _assert_safe_path(store, "driver store")
    if store.exists() and not store.is_dir():
        raise ValueError("driver store is not a directory")
    if _gpu_overlap(store, esp_dir / "loader") or store.resolve(strict=False) == esp_dir.resolve(strict=False):
        raise ValueError("driver store must not overlap boot loader entries")
    target_store = store / target
    _assert_safe_path(target_store, "inactive slot driver store")
    if target_store.exists() and not target_store.is_dir():
        raise ValueError("inactive slot driver store is not a directory")

    protected = [path for path, _ in active_paths]
    if current_record is not None and current_record["driver"] in GPU_BRANCHES:
        protected.append(_gpu_recorded_artifact(esp_dir, active, current_record))
    for path in protected:
        if _gpu_overlap(path, target_store):
            raise ValueError("inactive slot driver store overlaps the active slot's driver")

    result = {
        "schema": "wcos-ab-update-v1",
        "ok": False,
        "status": "blocked",
        "armed": False,
        "from_slot": active,
        "to_slot": target,
        "new_kernel_release": new_kernel_release,
        "previous_driver": (current_branch or "nvidia-unknown") if nvidia else "nouveau",
        "driver": None,
        "choices": [],
        "error": None,
    }
    context = {
        "current": current,
        "inactive": inactive,
        "old_entry": old_entry,
        "old_text": old_text,
        "store": store,
        "verified": None,
    }

    def blocked(reason: str) -> tuple[dict, dict]:
        result["error"] = reason
        result["choices"] = [dict(c) for c in UPDATE_CHOICES]
        return result, context

    if choice == "wait":
        return blocked("Waiting for a driver update; no boot entry was changed.")

    if nvidia and choice != "nouveau":
        if current_branch is None:
            return blocked("An NVIDIA driver is active, but its branch could not be identified.")
        if driver_extension is None:
            return blocked(f"No matching {current_branch} driver extension was provided for kernel {new_kernel_release}.")
        try:
            verified = verify_update_driver(
                driver_extension,
                kernel_release=new_kernel_release,
                branch=current_branch,
                expected_sha256=driver_sha256,
                expected_abi_sha256=new_kernel_abi_sha256,
            )
        except (ValueError, OSError, RuntimeError) as exc:
            return blocked(_redact_user_path(str(exc)))
        if _gpu_overlap(driver_extension, target_store):
            raise ValueError("candidate driver extension overlaps the inactive slot driver store")
        context["verified"] = verified
        result["driver"] = current_branch
        result["extension"] = verified["extension"]
        result["driver_sha256"] = verified["sha256"]
    else:
        result["driver"] = "nouveau"

    result["ok"] = True
    result["status"] = "ready"
    return result, context


def arm_update(
    esp_dir: pathlib.Path,
    *,
    new_kernel_release: str,
    cmdline: str | None = None,
    explicit_slot: str | None = None,
    active_extension: pathlib.Path | None = None,
    active_extensions_dir: pathlib.Path | None = None,
    active_driver: str | None = None,
    driver_extension: pathlib.Path | None = None,
    driver_sha256: str | None = None,
    new_kernel_abi_sha256: str | None = None,
    driver_store: pathlib.Path | None = None,
    choice: str | None = None,
    state_file: pathlib.Path | None = None,
    dry_run: bool = False,
) -> tuple[bool, dict]:
    """Verify and stage the inactive slot's driver, then arm a three-try boot."""
    import shutil

    result, ctx = _prepare_update(
        esp_dir,
        new_kernel_release=new_kernel_release,
        cmdline=cmdline,
        explicit_slot=explicit_slot,
        active_extension=active_extension,
        active_extensions_dir=active_extensions_dir,
        active_driver=active_driver,
        driver_extension=driver_extension,
        driver_sha256=driver_sha256,
        new_kernel_abi_sha256=new_kernel_abi_sha256,
        driver_store=driver_store,
        choice=choice,
    )
    if not result["ok"]:
        return False, result
    if _read_state(state_file) is not None:
        raise ValueError("a rollback is already armed; cancel it before arming an update")

    current: SlotInfo = ctx["current"]
    inactive: SlotInfo = ctx["inactive"]
    active, target = current.slot, inactive.slot
    old_entry: pathlib.Path = ctx["old_entry"]
    new_entry = old_entry.parent / f"wcos-{target}+3.conf"
    loader = esp_dir / "loader" / "loader.conf"
    record_path = _gpu_record_path(esp_dir, target)
    _gpu_read_record(esp_dir, target)  # Refuse to overwrite a corrupted record.

    verified = ctx["verified"]
    driver = result["driver"]
    extension = verified["extension"] if verified else None
    options = _gpu_rewrite_options(inactive.options, driver, new_kernel_release, extension)
    version = max(current.version, inactive.version) + 1
    replacements = {"options": options, "version": str(version)}
    lines = []
    seen = set()
    for line in ctx["old_text"].splitlines():
        parts = line.strip().split(None, 1)
        if parts and parts[0] in replacements:
            lines.append(f"{parts[0]} {replacements[parts[0]]}")
            seen.add(parts[0])
        else:
            lines.append(line)
    for key, value in replacements.items():
        if key not in seen:
            lines.append(f"{key} {value}")
    new_text = "\n".join(lines) + "\n"
    result["to_entry"] = new_entry.name
    result["dry_run"] = dry_run
    if dry_run:
        return True, result

    snapshots: dict[pathlib.Path, str | None] = {}
    for path in (old_entry, new_entry, loader, record_path):
        _assert_safe_path(path, "update output")
        snapshots[path] = _read_regular_text(path, "update output") if path.exists() else None
    for directory in (esp_dir, old_entry.parent, esp_dir / "loader"):
        if _is_readonly_fs(directory):
            raise OSError(errno.EROFS, "EFI system partition is mounted read-only")

    store: pathlib.Path = ctx["store"]
    generation_dir: pathlib.Path | None = None
    record = {
        "schema": GPU_RECORD_SCHEMA,
        "slot": target,
        "driver": driver,
        "kernel_release": new_kernel_release,
    }
    try:
        if verified is not None:
            assert driver_extension is not None
            target_store = store / target
            target_store.mkdir(parents=True, exist_ok=True)
            if _is_readonly_fs(target_store):
                raise OSError(errno.EROFS, "driver store is mounted read-only")
            generation = f"gen-{secrets.token_hex(8)}"
            candidate_dir = target_store / generation
            candidate_dir.mkdir(mode=0o755)
            generation_dir = candidate_dir
            dest = generation_dir / verified["extension"]
            if driver_extension.is_dir():
                source = _GpuArtifact(driver_extension)
                dest.mkdir(mode=0o755)
                for rel, src in sorted(source.files.items()):
                    _gpu_hash_file(src, dest / rel)
            else:
                _gpu_hash_file(driver_extension, dest)
            copied = verify_update_driver(
                dest,
                kernel_release=new_kernel_release,
                branch=driver,
                expected_sha256=verified["sha256"],
                expected_abi_sha256=new_kernel_abi_sha256,
            )
            if copied != verified:
                raise ValueError("staged driver extension differs from the verified driver")
            record.update(
                {
                    "store": None if driver_store is None else str(driver_store.absolute()),
                    "generation": generation,
                    "extension": verified["extension"],
                    "sha256": verified["sha256"],
                    "kernel_abi_sha256": new_kernel_abi_sha256,
                }
            )

        _write_atomic(record_path, json.dumps(record, indent=2, sort_keys=True) + "\n", mode=0o644)
        _write_atomic(new_entry, new_text, mode=0o644)
        if old_entry != new_entry:
            old_entry.unlink()
        # The wildcard lets systemd-boot fall back to the previous slot when
        # the new entry exhausts its three boot attempts.
        _set_loader_default(esp_dir, "wcos-*")
    except BaseException:
        errors = []
        for path, content in snapshots.items():
            try:
                if content is None:
                    if os.path.lexists(path):
                        path.unlink()
                else:
                    _write_atomic(path, content, mode=0o644)
            except (OSError, ValueError) as exc:
                errors.append(str(exc))
        if generation_dir is not None and not errors:
            shutil.rmtree(generation_dir, ignore_errors=True)
        if errors:
            raise OSError("update failed and boot state could not be fully restored: " + "; ".join(errors))
        raise

    result["status"] = "armed"
    result["armed"] = True
    return True, result


def arm_rollback(
    esp_dir: pathlib.Path,
    state_file: pathlib.Path,
    cmdline: str | None = None,
    explicit_slot: str | None = None,
    dry_run: bool = False,
) -> tuple[bool, dict]:
    _assert_safe_path(state_file, label="state_file")
    status = build_status(esp_dir, cmdline=cmdline, explicit_slot=explicit_slot, state_file=state_file)
    if not status["rollback_available"]:
        return False, {
            "ok": False,
            "error": status["rollback_reason"],
            "status": status,
        }

    prev = status["previous_slot"]
    prev_slot = status["slots"][prev]
    slots, _ = scan_slots(esp_dir)
    try:
        previous_driver = _gpu_slot_driver(esp_dir, slots[prev])
    except (ValueError, OSError, RuntimeError) as exc:
        return False, {
            "ok": False,
            "error": "Cannot restore the previous slot's driver: " + _redact_user_path(str(exc)),
            "status": status,
        }
    receipt = {
        "schema": RECEIPT_SCHEMA,
        "armed_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "from_slot": status["active_slot"],
        "to_slot": prev,
        "to_version": prev_slot["version"],
        "to_entry": prev_slot["entry_file"],
        "previous_default": status["loader_default"] or "wcos-*",
        "wcos_data_partuuid": WCOS_DATA_PARTUUID,
        "wcos_data_untouched": True,
        "dry_run": dry_run,
    }
    if previous_driver is not None:
        receipt["to_driver"] = previous_driver
    if not dry_run:
        if _is_readonly_fs(esp_dir):
            raise OSError(errno.EROFS, "EFI system partition is mounted read-only")
        if _is_readonly_fs(state_file.parent):
            raise OSError(errno.EROFS, "rollback state directory is mounted read-only")
        ensure_boot_menu_labels(esp_dir, cmdline=cmdline, explicit_slot=explicit_slot)
        _set_loader_default(esp_dir, prev_slot["entry_file"])
        _write_atomic(state_file, json.dumps(receipt, indent=2, allow_nan=False) + "\n", mode=0o600)

    return True, {"ok": True, "receipt": receipt}


def cancel_rollback(
    esp_dir: pathlib.Path,
    state_file: pathlib.Path,
) -> dict:
    _assert_safe_path(esp_dir, label="esp_dir")
    prev_state = _read_state(state_file)
    restore_default = (prev_state or {}).get("previous_default") or "wcos-*"
    _set_loader_default(esp_dir, restore_default)
    if state_file.exists():
        _assert_safe_path(state_file, label="state_file")
        state_file.unlink()
    return {"ok": True, "restored_default": restore_default}


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(
        description="WCOS P7-27 visible A/B slot status and safe rollback CLI."
    )
    ap.add_argument("--esp-dir", type=str, default="/efi")
    ap.add_argument(
        "--state-file",
        type=str,
        default="/var/lib/wcos/ab-rollback-state.json",
    )
    ap.add_argument("--cmdline", default=None, help="Override /proc/cmdline for host testing")
    ap.add_argument("--active-slot", choices=("a", "b"), default=None)
    ap.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="Show active/previous A/B slots and rollback readiness")
    p_arm = sub.add_parser("arm-rollback", help="Safely arm rollback to the previous verified slot")
    p_arm.add_argument("--dry-run", action="store_true", help="Validate without modifying ESP")
    sub.add_parser("cancel-rollback", help="Cancel an armed rollback and restore default wcos-*")
    sub.add_parser("ensure-boot-menu-labels", help="Ensure 'Start previous version' label on inactive slot")
    for command, help_text in (
        ("check-update", "Check whether the inactive slot can be armed for a new kernel"),
        ("arm-update", "Stage the matching GPU driver and arm the inactive slot"),
    ):
        pu = sub.add_parser(command, help=help_text)
        pu.add_argument("--new-kernel-release", required=True)
        pu.add_argument("--new-kernel-abi-sha256", default=None)
        pu.add_argument("--active-extension", default=None, help="Currently active GPU extension")
        pu.add_argument("--active-extensions-dir", default=None, help="Directory of currently active system extensions")
        pu.add_argument("--active-driver", choices=tuple(GPU_BRANCHES), default=None,
                        help="Identify the active NVIDIA branch on a slot without a driver record")
        pu.add_argument("--driver-extension", default=None, help="Driver extension for the new kernel")
        pu.add_argument("--driver-sha256", default=None,
                        help="Pinned SHA-256 of the .raw image or of the directory extension's manifest")
        pu.add_argument("--driver-store", default=None,
                        help="Directory holding separate a/ and b/ driver stores (default: <esp>/wcos-gpu)")
        pu.add_argument("--choice", choices=("wait", "nouveau"), default=None)
        if command == "arm-update":
            pu.add_argument("--dry-run", action="store_true", help="Validate without modifying anything")

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    update_path_flags = {
        "--active-extension", "--active-extensions-dir", "--driver-extension", "--driver-store"
    }
    path_flags = {"--esp-dir", "--state-file"} | update_path_flags
    for idx, tok in enumerate(raw_argv):
        if tok in path_flags and idx + 1 < len(raw_argv) and not raw_argv[idx + 1].strip():
            print(f"AB-ROLLBACK: ERROR - empty path argument refused for {tok}", file=sys.stderr)
            return 2
        if "=" in tok:
            flag, val = tok.split("=", 1)
            if flag in path_flags and not val.strip():
                print(f"AB-ROLLBACK: ERROR - empty path argument refused for {flag}", file=sys.stderr)
                return 2
    args = ap.parse_args(argv)
    for _lbl, _raw in (("--esp-dir", args.esp_dir), ("--state-file", args.state_file)):
        if not isinstance(_raw, str) or not _raw.strip():
            print(f"AB-ROLLBACK: ERROR - empty path argument refused for {_lbl}", file=sys.stderr)
            return 2
    args.esp_dir = pathlib.Path(args.esp_dir)
    args.state_file = pathlib.Path(args.state_file)
    cmdline = args.cmdline
    if cmdline is None:
        proc_cmdline = pathlib.Path("/proc/cmdline")
        if proc_cmdline.is_file():
            try:
                cmdline = proc_cmdline.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                cmdline = ""

    try:
        return _dispatch(args, cmdline)
    except (ValueError, OSError) as exc:
        print(f"AB-ROLLBACK: ERROR - {_redact_user_path(str(exc))}", file=sys.stderr)
        return 2


def _dispatch(args: argparse.Namespace, cmdline: str | None) -> int:
    if args.cmd in ("check-update", "arm-update"):
        def opt_path(value: str | None) -> pathlib.Path | None:
            return pathlib.Path(value) if value is not None else None

        ok, payload = arm_update(
            args.esp_dir,
            new_kernel_release=args.new_kernel_release,
            cmdline=cmdline,
            explicit_slot=args.active_slot,
            active_extension=opt_path(args.active_extension),
            active_extensions_dir=opt_path(args.active_extensions_dir),
            active_driver=args.active_driver,
            driver_extension=opt_path(args.driver_extension),
            driver_sha256=args.driver_sha256,
            new_kernel_abi_sha256=args.new_kernel_abi_sha256,
            driver_store=opt_path(args.driver_store),
            choice=args.choice,
            state_file=args.state_file,
            dry_run=args.cmd == "check-update" or args.dry_run,
        )
        if args.json:
            print(json.dumps(payload, indent=2, allow_nan=False))
        elif ok:
            mode = "ARMED" if payload["armed"] else "READY"
            print(
                f"AB-UPDATE ({mode}): slot {payload['from_slot']} -> slot {payload['to_slot']} "
                f"kernel={payload['new_kernel_release']} driver={payload['driver']}"
            )
        else:
            print(f"AB-UPDATE: BLOCKED - {_redact_user_path(str(payload['error']))}", file=sys.stderr)
            for item in payload["choices"]:
                print(f"  --choice {item['id']}: {item['label']}", file=sys.stderr)
        return 0 if ok else 1

    if args.cmd == "status":
        st = build_status(args.esp_dir, cmdline=cmdline, explicit_slot=args.active_slot, state_file=args.state_file)
        if args.json:
            print(json.dumps(st, indent=2, allow_nan=False))
        else:
            print(
                f"AB-ROLLBACK STATUS: active={st['active_slot']} previous={st['previous_slot']} "
                f"available={st['rollback_available']} armed={st['rollback_armed']}"
            )
            print(f"  {st['boot_menu_hint']}")
        return 0

    if args.cmd == "arm-rollback":
        ok, payload = arm_rollback(
            args.esp_dir,
            args.state_file,
            cmdline=cmdline,
            explicit_slot=args.active_slot,
            dry_run=args.dry_run,
        )
        if args.json:
            print(json.dumps(payload, indent=2, allow_nan=False))
        elif ok:
            r = payload["receipt"]
            mode = "DRY-RUN" if r["dry_run"] else "ARMED"
            print(f"AB-ROLLBACK ({mode}): slot {r['from_slot']} -> slot {r['to_slot']} (v{r['to_version']})")
        else:
            print(f"AB-ROLLBACK: REFUSED - {_redact_user_path(str(payload['error']))}", file=sys.stderr)
        return 0 if ok else 1

    if args.cmd == "cancel-rollback":
        res = cancel_rollback(args.esp_dir, args.state_file)
        if args.json:
            print(json.dumps(res, indent=2, allow_nan=False))
        else:
            print(f"AB-ROLLBACK: CANCELED (default restored to {res['restored_default']})")
        return 0

    if args.cmd == "ensure-boot-menu-labels":
        res = ensure_boot_menu_labels(args.esp_dir, cmdline=cmdline, explicit_slot=args.active_slot)
        if args.json:
            print(json.dumps(res, indent=2, allow_nan=False))
        else:
            print(f"AB-ROLLBACK: updated labels on {', '.join(res['updated_entries']) or 'none'}")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
