#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Read-only, host-only recheck of a saved A/B update plan before it is applied.

Confirms that the supplied build manifest matches the plan and verifies the
candidate desktop root again. It never arms a slot or changes boot entries.
Optionally, --manifest, --esp-dir, --state-file, and --active-slot together
also rerun the read-only check of the current boot and driver state. Without
them, boot and driver state still need to be checked separately.
The result goes to standard output unless --output names a new file.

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
import tempfile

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
        "boot_and_driver_checked": False,
        "note": "Read-only recheck. No slot was armed and no boot entry was changed. Check boot and driver state before applying.",
    }


def _load_planner():
    try:
        spec = importlib.util.spec_from_file_location("wcos_ab_update_recheck_planner", HERE / "wcos_ab_update_plan.py")
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load A/B update planner")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return module
    except (ImportError, SyntaxError) as exc:
        raise RuntimeError(f"cannot load A/B update planner: {exc}") from exc


def recheck_boot(plan_path: pathlib.Path, build_path: pathlib.Path, candidate: pathlib.Path,
                 manifest: str, esp_dir: str, state_file: str, active_slot: str) -> dict:
    result = recheck(plan_path, build_path, candidate)
    plan_raw = _read(plan_path, "saved plan", MAX_PLAN_BYTES)
    if hashlib.sha256(plan_raw).hexdigest() != result["plan_sha256"]:
        raise RecheckError("saved plan changed during recheck")
    plan = _json(plan_raw, "saved plan")
    _check_plan(plan)

    planner = _load_planner()
    manifest_path = planner._path(manifest, "update manifest")
    esp = planner._path(esp_dir, "esp_dir")
    state = planner._path(state_file, "state_file")
    if active_slot not in ("a", "b"):
        raise ValueError("active slot must be a or b")

    raw = planner.AB._read_regular_text(manifest_path, "update manifest", planner.MAX_MANIFEST_BYTES).encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    expected = plan.get("manifest_sha256")
    if not isinstance(expected, str) or not SHA256_RE.fullmatch(expected):
        raise RecheckError("saved plan has no valid update manifest SHA-256")
    if digest != expected:
        raise RecheckError("update manifest SHA-256 does not match the saved plan")
    update, parsed_raw = planner._read_manifest(manifest_path)
    if parsed_raw != raw:
        raise RecheckError("update manifest changed during recheck")

    if active_slot != plan["active_slot"]:
        raise RecheckError("current active slot differs from the saved plan")

    paths = {key: planner._path(update[key], key, manifest_path.parent)
             for key in planner.PATH_FIELDS if key in update}
    command = [
        sys.executable, "-B", str(planner.CHECKER),
        f"--esp-dir={esp}", f"--state-file={state}",
        f"--active-slot={active_slot}", "--cmdline=", "--json",
        "check-update", f"--new-kernel-release={update['new_kernel_release']}",
    ]
    for key in planner.OPTIONAL_FIELDS:
        if key in update:
            value = str(paths[key]) if key in paths else update[key]
            command.append(f"--{key.replace('_', '-')}={value}")

    ready, current, error = planner._evaluate(command, update, active_slot)
    if not ready:
        raise RecheckError("update is now blocked: " + (error or "update check failed"))

    compared = {
        "active_slot": current.get("from_slot"),
        "inactive_slot": current.get("to_slot"),
        "new_kernel_release": current.get("new_kernel_release"),
        "previous_driver": current.get("previous_driver"),
        "driver": current.get("driver"),
        "extension": current.get("extension"),
        "driver_sha256": current.get("driver_sha256"),
        "proposed_entry": current.get("to_entry"),
    }
    compared = planner._redact(compared)
    for key, value in compared.items():
        if key not in plan or plan[key] != value:
            raise RecheckError(f"current {key} differs from the saved plan")

    after = planner.AB._read_regular_text(manifest_path, "update manifest", planner.MAX_MANIFEST_BYTES).encode("utf-8")
    if after != raw:
        raise RecheckError("update manifest changed during recheck")
    if _read(plan_path, "saved plan", MAX_PLAN_BYTES) != plan_raw:
        raise RecheckError("saved plan changed during recheck")
    if hashlib.sha256(_read(build_path, "build manifest", V.MAX_JSON_BYTES)).hexdigest() != result["build_manifest_sha256"]:
        raise RecheckError("build manifest changed during recheck")

    result.update({
        "boot_and_driver_checked": True,
        "manifest_sha256": digest,
        "boot_and_driver": compared,
        "note": "Read-only recheck. Boot and driver state were checked. No slot was armed and no boot entry was changed.",
    })
    return result


def _inside(path: pathlib.Path, directory: pathlib.Path) -> bool:
    path = pathlib.Path(os.path.abspath(path))
    directory = pathlib.Path(os.path.abspath(directory))
    resolved_path = path.resolve(strict=False)
    resolved_dir = directory.resolve(strict=False)
    for a, b in ((path, directory), (resolved_path, resolved_dir)):
        if a == b or b in a.parents:
            return True
    # Also detect directories reached through another mount.
    try:
        target = directory.stat()
    except FileNotFoundError:
        return False
    for ancestor in (resolved_path, *resolved_path.parents):
        try:
            current = ancestor.stat()
        except FileNotFoundError:
            continue
        if (current.st_dev, current.st_ino) == (target.st_dev, target.st_ino):
            return True
    return False


def _output_path(raw: str, plan: pathlib.Path, build: pathlib.Path, candidate: pathlib.Path,
                 args: argparse.Namespace) -> pathlib.Path:
    output = _path(raw, "recheck output")
    if output.name in ("", ".", "..") or raw.endswith("/"):
        raise ValueError("recheck output must name a new file")
    protected = [plan, build, candidate, pathlib.Path("/efi"), pathlib.Path("/boot"),
                 pathlib.Path("/usr/lib/systemd")]
    for value in (args.manifest, args.esp_dir, args.state_file):
        if value is not None and value.strip():
            protected.append(pathlib.Path(value))
    if args.esp_dir is not None and args.esp_dir.strip():
        protected.append(pathlib.Path(args.esp_dir) / "wcos-gpu")
    if args.manifest is not None and args.manifest.strip():
        planner = _load_planner()
        try:
            manifest_path = planner._path(args.manifest, "update manifest")
            update, _ = planner._read_manifest(manifest_path)
            drivers = [planner._path(update[key], key, manifest_path.parent)
                       for key in planner.PATH_FIELDS if key in update]
        except (ValueError, OSError, RuntimeError):
            # The recheck itself reports invalid update manifests. Nothing is
            # written unless that recheck succeeds.
            drivers = []
        protected.extend(drivers)
    for item in protected:
        if _inside(output, item):
            raise ValueError("recheck output must be outside the candidate root, boot, driver, and input paths")
    if os.path.lexists(output):
        raise ValueError("recheck output already exists; refusing to overwrite it")
    if not output.parent.is_dir():
        raise ValueError("recheck output directory does not exist")
    return output


def _write_output(output: pathlib.Path, content: str) -> None:
    V._assert_safe_host_path(output, "recheck output")
    fd, name = tempfile.mkstemp(prefix=".wcos-update-recheck-", dir=output.parent)
    tmp = pathlib.Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            os.fchmod(fh.fileno(), 0o600)
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        V._assert_safe_host_path(output, "recheck output")
        # Linking fails if anything already exists at the destination.
        os.link(tmp, output, follow_symlinks=False)
    finally:
        tmp.unlink(missing_ok=True)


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
    ap.add_argument("--manifest", default=None, help="Original update manifest (JSON)")
    ap.add_argument("--esp-dir", default=None, help="Current local copy of the EFI system partition")
    ap.add_argument("--state-file", default=None, help="Current rollback state file (may be absent)")
    ap.add_argument("--active-slot", default=None, choices=("a", "b"), help="Current active slot")
    ap.add_argument("--output", default=None, help="New file for the JSON result; existing files are never overwritten")
    args = ap.parse_args(argv)
    try:
        plan = _path(args.plan, "saved plan")
        build = _path(args.build_manifest, "build manifest")
        candidate = _path(args.candidate_root, "candidate root")
        boot = (args.manifest, args.esp_dir, args.state_file, args.active_slot)
        if args.output is not None and any(value is None for value in boot) and any(value is not None for value in boot):
            raise ValueError("--manifest, --esp-dir, --state-file, and --active-slot must be supplied together")
        if args.output is not None:
            _output_path(args.output, plan, build, candidate, args)
        if all(value is None for value in boot):
            result = recheck(plan, build, candidate)
        elif any(value is None for value in boot):
            raise ValueError("--manifest, --esp-dir, --state-file, and --active-slot must be supplied together")
        else:
            result = recheck_boot(plan, build, candidate, *boot)
        content = json.dumps(result, indent=2, allow_nan=False)
        if args.output is not None:
            output = _output_path(args.output, plan, build, candidate, args)
            _write_output(output, content + "\n")
    except RecheckError as exc:
        print(f"AB-UPDATE-RECHECK: FAIL - {_clean(str(exc))}", file=sys.stderr)
        return 1
    except (ValueError, OSError, RuntimeError, RecursionError) as exc:
        print(f"AB-UPDATE-RECHECK: ERROR - {_clean(str(exc))}", file=sys.stderr)
        return 2
    if args.output is None:
        print(content)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
