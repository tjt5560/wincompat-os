#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Read-only, host-only recheck of a saved A/B update plan before it is applied.

Confirms that the supplied build manifest matches the plan and verifies the
candidate desktop root again. It never arms a slot or changes boot entries.
This command checks only the saved plan and desktop files; boot and driver
state still need to be checked separately before applying an update.

Exit codes: 0 = recheck passed, 1 = recheck failed, 2 = invalid input.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import sys

sys.dont_write_bytecode = True
HERE = pathlib.Path(__file__).resolve().parent
PLAN_SCHEMA = "wcos-ab-update-plan-v1"
MAX_PLAN_BYTES = 256 * 1024
SHA256_RE = re.compile(r"[0-9a-f]{64}")


def _load_verifier():
    spec = importlib.util.spec_from_file_location("wcos_ab_update_recheck_manifest", HERE / "build_manifest.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load desktop build manifest verifier")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


V = _load_verifier()


class RecheckError(ValueError):
    """The saved plan no longer matches the supplied desktop files."""


def _path(raw: str, label: str) -> pathlib.Path:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"empty path for {label}")
    try:
        raw.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"invalid text in path for {label}") from exc
    path = pathlib.Path(raw)
    V._assert_safe_host_path(path, label)
    return path


def _read(path: pathlib.Path, label: str, limit: int) -> bytes:
    V._assert_safe_host_path(path, label)
    fd, st = V._open_regular_nofollow(path)
    with os.fdopen(fd, "rb") as fh:
        if st.st_size > limit:
            raise ValueError(f"{label} exceeds size limit")
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{label} exceeds size limit")
    return data


def _json(raw: bytes, label: str):
    try:
        return V._strict_json_loads(raw.decode("utf-8"), label)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"malformed {label}: {exc}") from exc


def _check_plan(plan) -> str:
    if not isinstance(plan, dict) or plan.get("schema") != PLAN_SCHEMA:
        raise ValueError(f"saved plan must use schema {PLAN_SCHEMA}")
    if plan.get("status") != "ready" or plan.get("can_arm") is not True:
        raise RecheckError("saved plan is blocked or not ready")
    if plan.get("armed") is not False or plan.get("advisory") is not True:
        raise RecheckError("saved plan is not an unarmed advisory plan")
    if "error" not in plan or plan["error"] is not None:
        raise RecheckError("saved plan contains an error or is missing its error field")
    active = plan.get("active_slot")
    if active not in ("a", "b"):
        raise RecheckError("saved plan has an invalid active slot")
    target = "b" if active == "a" else "a"
    if plan.get("inactive_slot") != target or plan.get("proposed_entry") != f"wcos-{target}+3.conf":
        raise RecheckError("saved plan has an inconsistent target slot")
    desktop = plan.get("desktop_build_manifest")
    if (
        not isinstance(desktop, dict)
        or desktop.get("status") != "verified"
        or not isinstance(desktop.get("errors"), list)
        or desktop["errors"]
        or not isinstance(desktop.get("sha256"), str)
        or not SHA256_RE.fullmatch(desktop["sha256"])
    ):
        raise RecheckError("saved plan has no verified desktop build manifest")
    return desktop["sha256"]


def recheck(plan_path: pathlib.Path, build_path: pathlib.Path, candidate: pathlib.Path) -> dict:
    plan_raw = _read(plan_path, "saved plan", MAX_PLAN_BYTES)
    expected = _check_plan(_json(plan_raw, "saved plan"))
    build_raw = _read(build_path, "build manifest", V.MAX_JSON_BYTES)
    actual = hashlib.sha256(build_raw).hexdigest()
    if actual != expected:
        raise RecheckError("build manifest SHA-256 does not match the saved plan")
    build = _json(build_raw, "build manifest")
    variant = build.get("variant") if isinstance(build, dict) else None
    if not isinstance(variant, dict) or variant.get("wcos_desktop") is not True:
        raise RecheckError("build manifest does not describe a desktop image")
    errors = V.verify_manifest(build_path, candidate)
    if errors:
        raise RecheckError("candidate desktop verification failed: " + "; ".join(errors))
    if _read(build_path, "build manifest", V.MAX_JSON_BYTES) != build_raw:
        raise RecheckError("build manifest changed during recheck")
    if _read(plan_path, "saved plan", MAX_PLAN_BYTES) != plan_raw:
        raise RecheckError("saved plan changed during recheck")
    return {
        "status": "verified",
        "plan_sha256": hashlib.sha256(plan_raw).hexdigest(),
        "build_manifest_sha256": actual,
        "armed": False,
        "advisory": True,
        "note": "Read-only recheck. No slot was armed and no boot entry was changed. Check boot and driver state before applying.",
    }


def _clean(value: str) -> str:
    value = re.sub(r"[\x00-\x1f\x7f]", "?", value)
    return V._redact_user_path(value).encode("utf-8", "backslashreplace").decode("utf-8")


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(
        description="Recheck a saved A/B update plan against a desktop build manifest and candidate root. Read-only.",
        allow_abbrev=False,
    )
    ap.add_argument("--plan", required=True, help="Saved update plan (JSON)")
    ap.add_argument("--build-manifest", required=True, help="Desktop build manifest (JSON)")
    ap.add_argument("--candidate-root", required=True, help="Candidate desktop root directory")
    args = ap.parse_args(argv)
    try:
        plan = _path(args.plan, "saved plan")
        build = _path(args.build_manifest, "build manifest")
        candidate = _path(args.candidate_root, "candidate root")
        result = recheck(plan, build, candidate)
    except RecheckError as exc:
        print(f"AB-UPDATE-RECHECK: FAIL - {_clean(str(exc))}", file=sys.stderr)
        return 1
    except (ValueError, OSError, RuntimeError, RecursionError) as exc:
        print(f"AB-UPDATE-RECHECK: ERROR - {_clean(str(exc))}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
