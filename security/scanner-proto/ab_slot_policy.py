#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Fail-closed Phase 5 A/B slot anti-downgrade and boot-health rollback policy verifier.

Enforces WCOS A/B slot state invariants and transitions (empty, active, trial,
good, bad), monotonic Ed25519-signed security_epoch anti-downgrade checks tied
to installer_image_verify.py manifests, and automatic rollback to the known-good
fallback slot when trial boot counters exhaust or health checks fail.

Host-only, zero network I/O, never opens or writes block devices.
"""

from __future__ import annotations

import argparse
import copy
import errno
import json
import re
import os
import stat
import sys
import tempfile
from typing import Any

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import definitions as defs
import installer_image_verify as iiv

AB_STATE_FORMAT = 1
AB_STATE_TYPE = "wcos-ab-slot-state"
MAX_STATE_BYTES = 64 * 1024  # 64 KiB cap
MAX_SECURITY_EPOCH = iiv.MAX_SECURITY_EPOCH

DEFAULT_TRIAL_BOOTS = 3
MAX_TRIAL_BOOTS = 5

SLOT_NAMES = ("a", "b")
SLOT_STATES = frozenset({"empty", "active", "trial", "good", "bad"})

# Aligned with installer/repart.d/20-root-a.conf and 30-root-b.conf.
SLOT_METADATA: dict[str, dict[str, str]] = {
    "a": {
        "label": "wcos-root-a",
        "uuid": "4f68bce3-0000-4000-8000-0000000000a1",
    },
    "b": {
        "label": "wcos-root-b",
        "uuid": "4f68bce3-0000-4000-8000-0000000000b2",
    },
}

# Allowed per-slot state transitions in a single policy step.
ALLOWED_SLOT_TRANSITIONS: dict[str, frozenset[str]] = {
    "empty": frozenset({"empty", "trial"}),
    "active": frozenset({"active", "good", "bad"}),
    "trial": frozenset({"trial", "active", "bad"}),
    "good": frozenset({"good", "active", "trial", "bad"}),
    "bad": frozenset({"bad", "trial"}),
}

REQUIRED_STATE_KEYS = frozenset({
    "format",
    "type",
    "boot_slot",
    "min_security_epoch",
    "slots",
})
OPTIONAL_STATE_KEYS = frozenset({"last_transition"})
ALLOWED_STATE_KEYS = REQUIRED_STATE_KEYS | OPTIONAL_STATE_KEYS

REQUIRED_SLOT_KEYS = frozenset({
    "state",
    "security_epoch",
    "image_sha256",
    "image_version",
    "tries_left",
    "label",
    "uuid",
})

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_NOCTTY = getattr(os, "O_NOCTTY", 0)


class ABSlotPolicyError(RuntimeError):
    """Raised whenever an A/B slot state, transition, or anti-downgrade check fails."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.detail = message


def other_slot(slot: str) -> str:
    if slot == "a":
        return "b"
    if slot == "b":
        return "a"
    raise ABSlotPolicyError("bad_slot", f"unknown slot: {slot!r}")


def _check_positive_epoch(value: Any, field: str) -> int:
    if type(value) is not int or value < 1 or value > MAX_SECURITY_EPOCH:
        raise ABSlotPolicyError("bad_epoch", f"{field} must be a positive integer")
    return value


def _check_verified_manifest(manifest: Any) -> dict[str, Any]:
    if not isinstance(manifest, dict):
        raise ABSlotPolicyError("bad_manifest", "verified manifest must be a dict")
    if manifest.get("format") != iiv.IMAGE_MANIFEST_FORMAT:
        raise ABSlotPolicyError("bad_manifest", "unsupported manifest format")
    if manifest.get("type") != iiv.IMAGE_MANIFEST_TYPE:
        raise ABSlotPolicyError("bad_manifest", "unexpected manifest type")
    if "security_epoch" not in manifest:
        raise ABSlotPolicyError(
            "missing_epoch",
            "signed image manifest must include a positive integer security_epoch for A/B staging",
        )
    epoch = _check_positive_epoch(manifest["security_epoch"], "manifest.security_epoch")
    sha = manifest.get("image_sha256")
    if not isinstance(sha, str) or not iiv.SHA256_RE.fullmatch(sha):
        raise ABSlotPolicyError("bad_manifest", "invalid manifest image_sha256")
    ver = manifest.get("image_version")
    if not isinstance(ver, str) or not iiv.VERSION_RE.fullmatch(ver):
        raise ABSlotPolicyError("bad_manifest", "invalid manifest image_version")
    try:
        iiv.validate_privacy_defaults(manifest.get("privacy_defaults"))
    except iiv.InstallerTrustError as e:
        raise ABSlotPolicyError("privacy_policy", e.detail) from None
    out = dict(manifest)
    out["security_epoch"] = epoch
    return out


def _empty_slot(name: str) -> dict[str, Any]:
    meta = SLOT_METADATA[name]
    return {
        "state": "empty",
        "security_epoch": 0,
        "image_sha256": None,
        "image_version": None,
        "tries_left": 0,
        "label": meta["label"],
        "uuid": meta["uuid"],
    }


def validate_ab_state(state: Any) -> dict[str, Any]:
    """Validate an A/B slot state document fail-closed and return a deep copy."""
    if not isinstance(state, dict):
        raise ABSlotPolicyError("bad_state", "state must be a JSON object")
    keys = set(state.keys())
    missing = sorted(REQUIRED_STATE_KEYS - keys)
    extra = sorted(keys - ALLOWED_STATE_KEYS)
    if missing:
        raise ABSlotPolicyError("bad_state", f"state missing keys: {', '.join(missing)}")
    if extra:
        raise ABSlotPolicyError("bad_state", f"state has unexpected keys: {', '.join(extra)}")

    if type(state["format"]) is not int or state["format"] != AB_STATE_FORMAT:
        raise ABSlotPolicyError("bad_state", f"unsupported state format: {state['format']!r}")
    if state["type"] != AB_STATE_TYPE:
        raise ABSlotPolicyError("bad_state", f"unexpected state type: {state['type']!r}")

    boot_slot = state["boot_slot"]
    if boot_slot not in SLOT_NAMES:
        raise ABSlotPolicyError("bad_state", f"invalid boot_slot: {boot_slot!r}")

    min_epoch = _check_positive_epoch(state["min_security_epoch"], "min_security_epoch")

    if "last_transition" in state:
        lt = state["last_transition"]
        if not isinstance(lt, str) or not lt.strip() or len(lt) > 128 or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in lt):
            raise ABSlotPolicyError("bad_state", "invalid last_transition")

    slots = state["slots"]
    if not isinstance(slots, dict) or set(slots.keys()) != set(SLOT_NAMES):
        raise ABSlotPolicyError("bad_state", "slots must be an object with exact keys 'a' and 'b'")

    active_count = 0
    trial_count = 0

    for name in SLOT_NAMES:
        s = slots[name]
        if not isinstance(s, dict):
            raise ABSlotPolicyError("bad_state", f"slot {name!r} must be an object")
        skeys = set(s.keys())
        smissing = sorted(REQUIRED_SLOT_KEYS - skeys)
        sextra = sorted(skeys - REQUIRED_SLOT_KEYS)
        if smissing:
            raise ABSlotPolicyError("bad_state", f"slot {name!r} missing keys: {', '.join(smissing)}")
        if sextra:
            raise ABSlotPolicyError("bad_state", f"slot {name!r} unexpected keys: {', '.join(sextra)}")

        st_val = s["state"]
        if not isinstance(st_val, str) or st_val not in SLOT_STATES:
            raise ABSlotPolicyError("bad_state", f"slot {name!r} invalid state: {st_val!r}")

        meta = SLOT_METADATA[name]
        if s["label"] != meta["label"] or s["uuid"] != meta["uuid"]:
            raise ABSlotPolicyError(
                "bad_state",
                f"slot {name!r} partition label/uuid mismatch (got {s['label']!r}/{s['uuid']!r})",
            )

        tries = s["tries_left"]
        if type(tries) is not int or tries < 0 or tries > MAX_TRIAL_BOOTS:
            raise ABSlotPolicyError("bad_state", f"slot {name!r} invalid tries_left: {tries!r}")

        ep = s["security_epoch"]
        sha = s["image_sha256"]
        ver = s["image_version"]

        if st_val == "empty":
            if type(ep) is not int or ep != 0:
                raise ABSlotPolicyError("bad_state", f"empty slot {name!r} must have security_epoch 0")
            if sha is not None or ver is not None:
                raise ABSlotPolicyError("bad_state", f"empty slot {name!r} must have null image_sha256/image_version")
            if tries != 0:
                raise ABSlotPolicyError("bad_state", f"empty slot {name!r} must have tries_left 0")
        else:
            _check_positive_epoch(ep, f"slots.{name}.security_epoch")
            if not isinstance(sha, str) or not iiv.SHA256_RE.fullmatch(sha):
                raise ABSlotPolicyError("bad_state", f"slot {name!r} invalid image_sha256")
            if not isinstance(ver, str) or not iiv.VERSION_RE.fullmatch(ver):
                raise ABSlotPolicyError("bad_state", f"slot {name!r} invalid image_version")
            if st_val != "trial" and tries != 0:
                raise ABSlotPolicyError("bad_state", f"non-trial slot {name!r} ({st_val}) must have tries_left 0")

        if st_val == "active":
            active_count += 1
        elif st_val == "trial":
            trial_count += 1

    if active_count > 1:
        raise ABSlotPolicyError("bad_state", "at most one slot may be active")
    if trial_count > 1:
        raise ABSlotPolicyError("bad_state", "at most one slot may be in trial")
    if active_count + trial_count != 1:
        raise ABSlotPolicyError("bad_state", "exactly one slot must be active or trial (the boot_slot)")

    boot_entry = slots[boot_slot]
    peer_entry = slots[other_slot(boot_slot)]

    if boot_entry["state"] not in ("active", "trial"):
        raise ABSlotPolicyError(
            "bad_state",
            f"boot_slot {boot_slot!r} must be active or trial, got {boot_entry['state']!r}",
        )

    if boot_entry["security_epoch"] < min_epoch:
        raise ABSlotPolicyError(
            "downgrade_blocked",
            f"boot_slot {boot_slot!r} epoch {boot_entry['security_epoch']} < min_security_epoch {min_epoch}",
        )

    if boot_entry["state"] == "trial":
        if peer_entry["state"] != "good":
            raise ABSlotPolicyError(
                "no_fallback",
                f"trial boot_slot {boot_slot!r} requires fallback slot {other_slot(boot_slot)!r} in 'good' state, "
                f"got {peer_entry['state']!r}",
            )
        if peer_entry["security_epoch"] < min_epoch:
            raise ABSlotPolicyError(
                "downgrade_blocked",
                f"fallback slot {other_slot(boot_slot)!r} epoch {peer_entry['security_epoch']} "
                f"< min_security_epoch {min_epoch}",
            )
        if boot_entry["security_epoch"] < peer_entry["security_epoch"]:
            raise ABSlotPolicyError(
                "downgrade_blocked",
                f"trial slot {boot_slot!r} epoch {boot_entry['security_epoch']} "
                f"< fallback slot epoch {peer_entry['security_epoch']}",
            )

    return copy.deepcopy(state)


def initial_state_from_verified_manifest(
    verified_manifest: dict[str, Any],
    *,
    active_slot: str = "a",
) -> dict[str, Any]:
    """Build an initial post-install A/B state with active_slot populated and peer empty."""
    if active_slot not in SLOT_NAMES:
        raise ABSlotPolicyError("bad_slot", f"invalid active_slot: {active_slot!r}")
    m = _check_verified_manifest(verified_manifest)
    peer = other_slot(active_slot)
    meta = SLOT_METADATA[active_slot]
    state = {
        "format": AB_STATE_FORMAT,
        "type": AB_STATE_TYPE,
        "boot_slot": active_slot,
        "min_security_epoch": m["security_epoch"],
        "slots": {
            active_slot: {
                "state": "active",
                "security_epoch": m["security_epoch"],
                "image_sha256": m["image_sha256"],
                "image_version": m["image_version"],
                "tries_left": 0,
                "label": meta["label"],
                "uuid": meta["uuid"],
            },
            peer: _empty_slot(peer),
        },
        "last_transition": f"init:{active_slot}:epoch={m['security_epoch']}",
    }
    return validate_ab_state(state)


def stage_update(
    state: dict[str, Any],
    verified_manifest: dict[str, Any],
    *,
    trial_boots: int = DEFAULT_TRIAL_BOOTS,
    allow_same_epoch_reinstall: bool = False,
) -> dict[str, Any]:
    """Stage a verified signed image onto the inactive slot in 'trial' state.

    Enforces monotonic security_epoch anti-downgrade and preserves the current
    active slot as the 'good' fallback until the trial slot boots healthy.
    """
    cur = validate_ab_state(state)
    m = _check_verified_manifest(verified_manifest)

    if type(trial_boots) is not int or trial_boots < 1 or trial_boots > MAX_TRIAL_BOOTS:
        raise ABSlotPolicyError(
            "bad_policy",
            f"trial_boots must be an integer in 1..{MAX_TRIAL_BOOTS}, got {trial_boots!r}",
        )
    if type(allow_same_epoch_reinstall) is not bool:
        raise ABSlotPolicyError("bad_policy", "allow_same_epoch_reinstall must be bool")

    cur_slot = cur["boot_slot"]
    cur_entry = cur["slots"][cur_slot]
    if cur_entry["state"] != "active":
        raise ABSlotPolicyError(
            "trial_in_progress",
            f"cannot stage update while boot_slot {cur_slot!r} is in state {cur_entry['state']!r}; "
            "commit healthy or roll back first",
        )

    new_epoch = m["security_epoch"]
    min_epoch = cur["min_security_epoch"]
    cur_epoch = cur_entry["security_epoch"]

    if new_epoch < min_epoch:
        raise ABSlotPolicyError(
            "downgrade_blocked",
            f"candidate security_epoch {new_epoch} < min_security_epoch {min_epoch}",
        )
    if new_epoch < cur_epoch:
        raise ABSlotPolicyError(
            "downgrade_blocked",
            f"candidate security_epoch {new_epoch} < active slot epoch {cur_epoch}",
        )
    if new_epoch == cur_epoch and not allow_same_epoch_reinstall:
        raise ABSlotPolicyError(
            "downgrade_blocked",
            f"candidate security_epoch {new_epoch} equals active slot epoch {cur_epoch} "
            "(strictly newer epoch required unless allow_same_epoch_reinstall=True)",
        )

    target = other_slot(cur_slot)
    tmeta = SLOT_METADATA[target]

    nxt = copy.deepcopy(cur)
    nxt["slots"][cur_slot]["state"] = "good"
    nxt["slots"][cur_slot]["tries_left"] = 0
    nxt["slots"][target] = {
        "state": "trial",
        "security_epoch": new_epoch,
        "image_sha256": m["image_sha256"],
        "image_version": m["image_version"],
        "tries_left": trial_boots,
        "label": tmeta["label"],
        "uuid": tmeta["uuid"],
    }
    nxt["boot_slot"] = target
    # Keep min_security_epoch unchanged until trial boots healthy, so automatic
    # rollback to the 'good' fallback remains valid.
    nxt["last_transition"] = f"stage:{target}:epoch={new_epoch}:tries={trial_boots}"

    validate_transition(cur, nxt)
    return nxt


def stage_verified_bundle(
    state: dict[str, Any],
    bundle_dir: str,
    keys_dir: str,
    *,
    trial_boots: int = DEFAULT_TRIAL_BOOTS,
    allow_same_epoch_reinstall: bool = False,
    backend: str | None = None,
    expected_build_manifest_sha256: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any], int]:
    """Verify a signed installer bundle (Ed25519 + ADR-0005 + SHA-256) and stage it.

    Returns (new_state, verified_manifest, verified_read_only_fd). Closes the FD
    immediately if policy verification fails so callers never leak descriptors.
    """
    # Validate current state before opening any bundle files.
    cur = validate_ab_state(state)
    try:
        keys = defs.load_keys(keys_dir) if isinstance(keys_dir, str) else keys_dir
        fd, manifest = iiv.verify_and_open_verified_image(
            bundle_dir,
            keys,
            backend=backend,
            expected_build_manifest_sha256=expected_build_manifest_sha256,
        )
    except (iiv.InstallerTrustError, OSError, ValueError) as e:
        code = f"bundle_{e.code}" if isinstance(e, iiv.InstallerTrustError) else "bundle_io"
        detail = e.detail if isinstance(e, iiv.InstallerTrustError) else str(e)
        raise ABSlotPolicyError(code, detail) from None

    try:
        nxt = stage_update(
            cur,
            manifest,
            trial_boots=trial_boots,
            allow_same_epoch_reinstall=allow_same_epoch_reinstall,
        )
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    return nxt, manifest, fd


def record_boot_attempt(state: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Record a boot attempt for the current boot_slot.

    Returns (new_state, action) where action is one of:
    - "boot_active": boot_slot is confirmed active (no counter change).
    - "boot_trial": trial slot still had tries_left >= 1; decremented by 1 and boots trial.
    - "rollback_to_fallback": trial slot had tries_left == 0 (exhausted); marked 'bad'
      and rolled back automatically to the 'good' fallback slot as 'active'.
    """
    cur = validate_ab_state(state)
    bslot = cur["boot_slot"]
    bentry = cur["slots"][bslot]

    if bentry["state"] == "active":
        return cur, "boot_active"

    # bentry["state"] == "trial"
    nxt = copy.deepcopy(cur)
    if bentry["tries_left"] >= 1:
        remaining = bentry["tries_left"] - 1
        nxt["slots"][bslot]["tries_left"] = remaining
        nxt["last_transition"] = f"boot_trial:{bslot}:tries_left={remaining}"
        validate_transition(cur, nxt)
        return nxt, "boot_trial"

    # tries_left == 0 -> automatic rollback to known-good fallback
    fallback = other_slot(bslot)
    nxt["slots"][bslot]["state"] = "bad"
    nxt["slots"][bslot]["tries_left"] = 0
    nxt["slots"][fallback]["state"] = "active"
    nxt["slots"][fallback]["tries_left"] = 0
    nxt["boot_slot"] = fallback
    nxt["last_transition"] = f"rollback_exhausted:{bslot}->{fallback}"
    validate_transition(cur, nxt)
    return nxt, "rollback_to_fallback"


def record_boot_failure(state: dict[str, Any], *, reason: str = "health_check_failed") -> tuple[dict[str, Any], str]:
    """Immediately fail a trial boot and roll back to the known-good fallback slot."""
    cur = validate_ab_state(state)
    bslot = cur["boot_slot"]
    bentry = cur["slots"][bslot]
    if bentry["state"] != "trial":
        raise ABSlotPolicyError(
            "not_in_trial",
            f"record_boot_failure requires boot_slot {bslot!r} in 'trial', got {bentry['state']!r}",
        )
    if not isinstance(reason, str) or not reason or len(reason) > 64:
        raise ABSlotPolicyError("bad_policy", "reason must be a non-empty string (<= 64 chars)")

    fallback = other_slot(bslot)
    nxt = copy.deepcopy(cur)
    nxt["slots"][bslot]["state"] = "bad"
    nxt["slots"][bslot]["tries_left"] = 0
    nxt["slots"][fallback]["state"] = "active"
    nxt["slots"][fallback]["tries_left"] = 0
    nxt["boot_slot"] = fallback
    nxt["last_transition"] = f"rollback_failed:{bslot}->{fallback}:{reason}"
    validate_transition(cur, nxt)
    return nxt, "rollback_to_fallback"


def commit_boot_healthy(state: dict[str, Any]) -> dict[str, Any]:
    """Confirm the booted slot is healthy, promoting 'trial' -> 'active' and ratcheting min_security_epoch."""
    cur = validate_ab_state(state)
    bslot = cur["boot_slot"]
    bentry = cur["slots"][bslot]

    if bentry["state"] == "active":
        return cur

    # bentry["state"] == "trial"
    nxt = copy.deepcopy(cur)
    nxt["slots"][bslot]["state"] = "active"
    nxt["slots"][bslot]["tries_left"] = 0
    new_min = max(cur["min_security_epoch"], bentry["security_epoch"])
    nxt["min_security_epoch"] = new_min
    nxt["last_transition"] = f"commit_healthy:{bslot}:min_epoch={new_min}"
    validate_transition(cur, nxt)
    return nxt


def validate_transition(before: dict[str, Any], after: dict[str, Any]) -> None:
    """Verify that transitioning from 'before' to 'after' obeys all A/B and anti-downgrade invariants."""
    b = validate_ab_state(before)
    a = validate_ab_state(after)

    if a["min_security_epoch"] < b["min_security_epoch"]:
        raise ABSlotPolicyError(
            "downgrade_blocked",
            f"min_security_epoch decreased: {b['min_security_epoch']} -> {a['min_security_epoch']}",
        )

    for name in SLOT_NAMES:
        bs = b["slots"][name]
        as_ = a["slots"][name]
        allowed = ALLOWED_SLOT_TRANSITIONS[bs["state"]]
        if as_["state"] not in allowed:
            raise ABSlotPolicyError(
                "illegal_transition",
                f"slot {name!r} illegal state transition: {bs['state']} -> {as_['state']}",
            )
        if bs["state"] == "trial" and as_["state"] == "trial":
            if as_["tries_left"] != bs["tries_left"] - 1:
                raise ABSlotPolicyError(
                    "illegal_transition",
                    f"trial slot {name!r} tries_left must strictly decrement by 1 "
                    f"({bs['tries_left']} -> {as_['tries_left']})",
                )
            if as_["image_sha256"] != bs["image_sha256"] or as_["security_epoch"] != bs["security_epoch"]:
                raise ABSlotPolicyError(
                    "illegal_transition",
                    f"trial slot {name!r} image/epoch mutated without leaving trial state",
                )
        if bs["state"] == "good" and as_["state"] == "active":
            # Rollback must preserve the fallback slot's image and epoch unchanged.
            if as_["image_sha256"] != bs["image_sha256"] or as_["security_epoch"] != bs["security_epoch"]:
                raise ABSlotPolicyError(
                    "illegal_transition",
                    f"fallback slot {name!r} image/epoch mutated during rollback",
                )

    # Boot slot epoch cannot silently downgrade except on explicit rollback from trial -> good.
    b_boot = b["slots"][b["boot_slot"]]
    a_boot = a["slots"][a["boot_slot"]]
    is_rollback = (
        b_boot["state"] == "trial"
        and a["boot_slot"] == other_slot(b["boot_slot"])
        and a["slots"][b["boot_slot"]]["state"] == "bad"
        and a_boot["state"] == "active"
    )
    if not is_rollback and a_boot["security_epoch"] < b_boot["security_epoch"]:
        raise ABSlotPolicyError(
            "downgrade_blocked",
            f"boot_slot epoch downgraded without trial rollback: "
            f"{b_boot['security_epoch']} -> {a_boot['security_epoch']}",
        )


def _reject_constant(token: str) -> Any:
    raise ValueError(f"disallowed JSON constant: {token!r}")


_USER_PATH_RE = re.compile(r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s\'\"`:;,)\]]+|/root(?:[/\\][^/\\\s\'\"`:;,)\]]+)?(?![A-Za-z0-9_-]))", re.IGNORECASE)
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s\'\"`:;,)\]]+", re.IGNORECASE)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        out = _USER_PATH_RE.sub("/<user-dir>", str(text))
        return _WIN_USER_PATH_RE.sub("/<user-dir>", out)
    out = str(text)
    if "%" in out or "\\" in out or "&" in out:
        def _pct_tok(m: re.Match[str]) -> str:
            tok = m.group(0)
            if "%" not in tok and "\\" not in tok and "&" not in tok:
                return tok
            dec = tok
            for _ in range(3):
                nxt = re.sub(r"%(?:[uU]00)?([0-9A-Fa-f]{2})", lambda hm: chr(int(hm.group(1), 16)) if 0x21 <= int(hm.group(1), 16) <= 0x7E else hm.group(0), dec)
                if "&" in nxt:
                    nxt = re.sub(r"(?i)&#(?:92|x5c);|&bsol;", "\\\\", nxt)
                    nxt = re.sub(r"(?i)&#(?:47|x2f);|&sol;", "/", nxt)
                if nxt == dec:
                    break
                dec = nxt
            sub = _core(dec)
            if sub != dec:
                return sub
            if "\\" in dec:
                norm = dec.replace("\\", "/")
                sub_norm = _core(norm)
                if sub_norm != norm:
                    return sub_norm
            return tok
        out = re.sub(r"\S+", _pct_tok, out)
    return _core(out)


def _assert_writable_dir(dir_path: str, label: str = "state directory") -> None:
    cur = os.path.abspath(dir_path)
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            parent = os.path.dirname(cur)
            if parent == cur:
                raise ABSlotPolicyError("io", f"no existing ancestor for {label}: {_scrub_user_path(dir_path)}") from None
            cur = parent
            continue
        except OSError as exc:
            raise ABSlotPolicyError("io", f"cannot inspect {label}: {_scrub_user_path(exc)}") from None
        if stat.S_ISLNK(st.st_mode):
            raise ABSlotPolicyError("io", f"{label} has symlinked ancestor: {_scrub_user_path(cur)}")
        if not stat.S_ISDIR(st.st_mode):
            raise ABSlotPolicyError("io", f"{label} has non-directory ancestor: {_scrub_user_path(cur)}")
        if (st.st_mode & 0o222) == 0:
            raise ABSlotPolicyError("io", f"{label} is read-only (0o555/no write bits): {_scrub_user_path(cur)}")
        if hasattr(os, "statvfs"):
            try:
                stv = os.statvfs(cur)
            except OSError:
                stv = None
            if stv is not None and isinstance(getattr(stv, "f_flag", None), int) and (stv.f_flag & getattr(os, "ST_RDONLY", 1)):
                raise ABSlotPolicyError("io", f"{label} is on a read-only filesystem: {_scrub_user_path(cur)}")
        if not os.access(cur, os.W_OK | os.X_OK):
            raise ABSlotPolicyError("io", f"{label} is not writable: {_scrub_user_path(cur)}")
        return


def _check_safe_path(path: str, label: str = "state path") -> None:
    if not isinstance(path, str) or not path.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise ABSlotPolicyError("io", f"invalid {label}")
    parts = [part for part in path.replace("\\", "/").split("/") if part]
    if ".." in parts:
        raise ABSlotPolicyError("io", f"{label} must not contain '..': {_scrub_user_path(path)}")
    raw_norm = path.replace("\\", "/")
    slash_norm = re.sub(r"^/+", "/", raw_norm) if raw_norm.startswith("/") else raw_norm
    for candidate in (slash_norm, os.path.normpath(os.path.abspath(path)), os.path.realpath(path)):
        if candidate in ("/dev", "/proc", "/sys") or candidate.startswith(("/dev/", "/proc/", "/sys/")):
            raise ABSlotPolicyError("io", f"{label} must not point into /dev, /proc, or /sys: {_scrub_user_path(path)}")
    try:
        st_self = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        st_self = None
    if st_self is not None:
        if stat.S_ISLNK(st_self.st_mode):
            raise ABSlotPolicyError("io", f"{label} must not be a symlink: {_scrub_user_path(path)}")
        if stat.S_ISFIFO(st_self.st_mode) or stat.S_ISSOCK(st_self.st_mode) or stat.S_ISBLK(st_self.st_mode) or stat.S_ISCHR(st_self.st_mode):
            raise ABSlotPolicyError("io", f"{label} must not be a special file: {_scrub_user_path(path)}")
    cur = os.path.dirname(os.path.abspath(path))
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        try:
            st_cur = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            st_cur = None
        if st_cur is not None:
            if stat.S_ISLNK(st_cur.st_mode):
                raise ABSlotPolicyError("io", f"{label} has symlinked ancestor: {_scrub_user_path(cur)}")
            if not stat.S_ISDIR(st_cur.st_mode):
                raise ABSlotPolicyError("io", f"{label} has non-directory ancestor: {_scrub_user_path(cur)}")
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent


def load_state_file(path: str) -> dict[str, Any]:
    """Read and validate an A/B state JSON file fail-closed (no symlinks, no dup keys, capped size)."""
    _check_safe_path(path, "state path")
    try:
        fd = os.open(path, os.O_RDONLY | _NOFOLLOW | _CLOEXEC | _NONBLOCK | _NOCTTY)
    except OSError as e:
        raise ABSlotPolicyError("io", _scrub_user_path(f"cannot open state file {path}: {e.strerror or e}")) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ABSlotPolicyError("io", f"state path is not a regular file: {_scrub_user_path(path)}")
        if (st.st_mode & 0o444) == 0:
            raise ABSlotPolicyError("io", f"state file is unreadable (mode 000): {_scrub_user_path(path)}")
        if st.st_size > MAX_STATE_BYTES:
            raise ABSlotPolicyError("bad_state", f"state file exceeds size cap ({st.st_size} > {MAX_STATE_BYTES})")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, min(16384, MAX_STATE_BYTES - total + 1))
            if not buf:
                break
            total += len(buf)
            if total > MAX_STATE_BYTES:
                raise ABSlotPolicyError("bad_state", "state file exceeds size cap during read")
            chunks.append(buf)
    finally:
        os.close(fd)

    try:
        doc = json.loads(b"".join(chunks).decode("utf-8"), object_pairs_hook=defs._no_dups, parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError) as e:
        raise ABSlotPolicyError("bad_state", f"invalid state JSON: {e}") from None
    return validate_ab_state(doc)


def save_state_file(path: str, state: dict[str, Any]) -> None:
    """Validate and atomically persist an A/B state JSON file."""
    valid = validate_ab_state(state)
    _check_safe_path(path, "state path")
    if os.path.isdir(path):
        raise ABSlotPolicyError("io", f"state destination must not be a directory: {_scrub_user_path(path)}")
    parent = os.path.dirname(os.path.abspath(path))
    _assert_writable_dir(parent, "state directory")
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    except OSError as e:
        raise ABSlotPolicyError("io", _scrub_user_path(f"cannot create state directory: {e.strerror or e}")) from None

    payload = (json.dumps(valid, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".ab-slot-state-", suffix=".tmp", dir=parent)
    except OSError as e:
        raise ABSlotPolicyError("io", _scrub_user_path(f"cannot create temp state file (read-only or unwritable): {e.strerror or e}")) from None
    try:
        with os.fdopen(fd, "wb") as f:
            try:
                os.fchmod(f.fileno(), 0o600)
            except OSError as chmod_err:
                if chmod_err.errno not in (
                    errno.EPERM,
                    errno.EOPNOTSUPP,
                    getattr(errno, "ENOTSUP", errno.EOPNOTSUPP),
                    errno.EINVAL,
                ):
                    raise
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except OSError as e:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise ABSlotPolicyError("io", f"cannot persist state file: {e.strerror or e}") from None
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="ab_slot_policy.py",
        description="Fail-closed Phase 5 A/B slot anti-downgrade & boot-health rollback verifier.",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_val = sub.add_parser("validate-state", help="Validate an A/B slot state JSON file")
    p_val.add_argument("--state", required=True, help="Path to A/B slot state JSON file")

    p_tr = sub.add_parser("check-transition", help="Verify transition between two A/B state files")
    p_tr.add_argument("--before", required=True, help="Before state JSON file")
    p_tr.add_argument("--after", required=True, help="After state JSON file")

    p_stage = sub.add_parser("stage", help="Verify signed image bundle and stage onto inactive slot")
    p_stage.add_argument("--state", required=True, help="Current state JSON file")
    p_stage.add_argument("--out", required=True, help="Output state JSON file")
    p_stage.add_argument("--bundle", required=True, help="Signed installer image bundle directory")
    p_stage.add_argument("--keys", required=True, help="Trusted Ed25519 keys directory")
    p_stage.add_argument("--trial-boots", type=int, default=DEFAULT_TRIAL_BOOTS)
    p_stage.add_argument("--allow-same-epoch-reinstall", action="store_true")

    p_boot = sub.add_parser("boot-attempt", help="Record a boot attempt (decrement trial counter or auto-rollback)")
    p_boot.add_argument("--state", required=True)
    p_boot.add_argument("--out", required=True)

    p_ok = sub.add_parser("commit-healthy", help="Commit current trial slot healthy and ratchet min_security_epoch")
    p_ok.add_argument("--state", required=True)
    p_ok.add_argument("--out", required=True)

    p_fail = sub.add_parser("fail-trial", help="Fail current trial boot and roll back to fallback slot")
    p_fail.add_argument("--state", required=True)
    p_fail.add_argument("--out", required=True)
    p_fail.add_argument("--reason", default="health_check_failed")

    os.umask(0o077)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "validate-state":
            st = load_state_file(args.state)
            print(json.dumps({
                "status": "ok",
                "boot_slot": st["boot_slot"],
                "boot_state": st["slots"][st["boot_slot"]]["state"],
                "min_security_epoch": st["min_security_epoch"],
            }, allow_nan=False))
            return 0
        if args.cmd == "check-transition":
            b = load_state_file(args.before)
            a = load_state_file(args.after)
            validate_transition(b, a)
            print(json.dumps({
                "status": "ok",
                "before_boot_slot": b["boot_slot"],
                "after_boot_slot": a["boot_slot"],
                "min_security_epoch": a["min_security_epoch"],
            }, allow_nan=False))
            return 0
        if args.cmd == "stage":
            _check_safe_path(args.bundle, "bundle path")
            _check_safe_path(args.keys, "keys path")
            cur = load_state_file(args.state)
            nxt, manifest, fd = stage_verified_bundle(
                cur,
                args.bundle,
                args.keys,
                trial_boots=args.trial_boots,
                allow_same_epoch_reinstall=args.allow_same_epoch_reinstall,
            )
            os.close(fd)
            save_state_file(args.out, nxt)
            print(json.dumps({
                "status": "ok",
                "staged_slot": nxt["boot_slot"],
                "security_epoch": manifest["security_epoch"],
                "image_version": manifest["image_version"],
            }, allow_nan=False))
            return 0
        if args.cmd == "boot-attempt":
            cur = load_state_file(args.state)
            nxt, action = record_boot_attempt(cur)
            save_state_file(args.out, nxt)
            print(json.dumps({
                "status": "ok",
                "action": action,
                "boot_slot": nxt["boot_slot"],
                "boot_state": nxt["slots"][nxt["boot_slot"]]["state"],
            }, allow_nan=False))
            return 0
        if args.cmd == "commit-healthy":
            cur = load_state_file(args.state)
            nxt = commit_boot_healthy(cur)
            save_state_file(args.out, nxt)
            print(json.dumps({
                "status": "ok",
                "boot_slot": nxt["boot_slot"],
                "min_security_epoch": nxt["min_security_epoch"],
            }, allow_nan=False))
            return 0
        if args.cmd == "fail-trial":
            cur = load_state_file(args.state)
            nxt, action = record_boot_failure(cur, reason=args.reason)
            save_state_file(args.out, nxt)
            print(json.dumps({
                "status": "ok",
                "action": action,
                "boot_slot": nxt["boot_slot"],
            }, allow_nan=False))
            return 0
    except ABSlotPolicyError as e:
        detail = _scrub_user_path(e.detail)
        print(json.dumps({"status": "rejected", "code": e.code, "detail": detail}, allow_nan=False), file=sys.stderr)
        return 2
    except (OSError, ValueError) as e:
        detail = _scrub_user_path(e)
        print(json.dumps({"status": "rejected", "code": "io", "detail": detail}, allow_nan=False), file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
