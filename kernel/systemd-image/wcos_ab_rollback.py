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

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    path_flags = {"--esp-dir", "--state-file"}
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
