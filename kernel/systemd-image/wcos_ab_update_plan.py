#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only offline A/B update planner.

Reads a local JSON update manifest, runs the existing read-only check-update
validation, and writes a plan. It never arms a slot or changes boot entries.

Manifest (schema wcos-ab-update-manifest-v1):
  required: new_kernel_release
  optional: new_kernel_abi_sha256, active_extension, active_extensions_dir,
            active_driver, driver_extension, driver_sha256, driver_store, choice
Relative artifact paths are resolved against the manifest's directory.

Optional: --build-manifest and --candidate-root verify a candidate desktop root
against its build manifest. Without these options the plan is unchanged.

Exit codes: 0 = inactive slot can be armed, 1 = blocked plan, 2 = refused input
or output. Without --output the plan is written to standard output.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
CHECKER = HERE / "wcos_ab_rollback.py"
BUILD_MANIFEST = HERE / "build_manifest.py"
MANIFEST_SCHEMA = "wcos-ab-update-manifest-v1"
PLAN_SCHEMA = "wcos-ab-update-plan-v1"
MAX_MANIFEST_BYTES = 256 * 1024
PATH_FIELDS = ("active_extension", "active_extensions_dir", "driver_extension", "driver_store")
HASH_FIELDS = ("new_kernel_abi_sha256", "driver_sha256")
OPTIONAL_FIELDS = (
    "new_kernel_abi_sha256", "active_extension", "active_extensions_dir",
    "active_driver", "driver_extension", "driver_sha256", "driver_store", "choice",
)
ALLOWED_FIELDS = {"schema", "new_kernel_release", *OPTIONAL_FIELDS}


def _load_checker():
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("wcos_ab_update_plan_checker", CHECKER)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load A/B update checker")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


AB = _load_checker()


def _path(raw: str, label: str, base: pathlib.Path | None = None) -> pathlib.Path:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"empty or non-string path for {label}")
    try:
        raw.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"invalid text in path for {label}") from exc
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"control character in path for {label}")
    if ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"refusing path traversal for {label}")
    p = pathlib.Path(raw)
    if not p.is_absolute():
        p = (base if base is not None else pathlib.Path.cwd()) / p
    AB._assert_safe_path(p, label=label)
    return p


def _read_manifest(path: pathlib.Path) -> tuple[dict, bytes]:
    text = AB._read_regular_text(path, "update manifest", MAX_MANIFEST_BYTES)
    try:
        data = AB._strict_json_loads(text, "update manifest")
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"malformed update manifest: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("update manifest must be a JSON object")
    unknown = sorted(set(data) - ALLOWED_FIELDS)
    if unknown:
        raise ValueError(f"unknown update manifest fields: {', '.join(unknown)}")
    if data.get("schema") != MANIFEST_SCHEMA:
        raise ValueError(f"update manifest schema must be {MANIFEST_SCHEMA}")
    release = data.get("new_kernel_release")
    if not isinstance(release, str) or not AB.GPU_TOKEN_RE.fullmatch(release):
        raise ValueError("update manifest needs a valid new_kernel_release")
    for key in OPTIONAL_FIELDS:
        if key in data and (not isinstance(data[key], str) or not data[key].strip()):
            raise ValueError(f"update manifest field {key} must be a non-empty string")
    for key in HASH_FIELDS:
        if key in data and not AB.GPU_SHA_RE.fullmatch(data[key]):
            raise ValueError(f"update manifest field {key} must be a SHA-256")
    if "active_driver" in data and data["active_driver"] not in AB.GPU_BRANCHES:
        raise ValueError("invalid active NVIDIA driver branch in update manifest")
    if "choice" in data and data["choice"] not in ("wait", "nouveau"):
        raise ValueError("invalid update choice in update manifest")
    return data, text.encode("utf-8")


def _inside(path: pathlib.Path, directory: pathlib.Path) -> bool:
    return path == directory or directory in path.parents


def _redact(value):
    if isinstance(value, str):
        return AB._redact_user_path(value)
    if isinstance(value, list):
        return [_redact(v) for v in value]
    if isinstance(value, dict):
        return {k: _redact(v) for k, v in value.items()}
    return value


def _evaluate(command: list[str], manifest: dict, active: str) -> tuple[bool, dict, str | None]:
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        run = subprocess.run(command, capture_output=True, text=True, check=False, env=env, timeout=120)
    except subprocess.TimeoutExpired:
        return False, {}, "check-update timed out"
    if run.returncode == 2:
        return False, {}, run.stderr.strip() or "check-update refused the update"
    try:
        result = AB._strict_json_loads(run.stdout, "check-update output")
    except (ValueError, RecursionError):
        return False, {}, "check-update returned no valid result"
    target = "b" if active == "a" else "a"
    if (
        not isinstance(result, dict)
        or result.get("schema") != "wcos-ab-update-v1"
        or result.get("armed") is not False
        or result.get("from_slot") != active
        or result.get("to_slot") != target
        or result.get("new_kernel_release") != manifest["new_kernel_release"]
    ):
        return False, {}, "check-update returned an inconsistent result"
    if (
        run.returncode == 0
        and result.get("ok") is True
        and result.get("status") == "ready"
        and result.get("dry_run") is True
        and result.get("error") is None
        and result.get("driver") in ("nouveau", *AB.GPU_BRANCHES)
        and result.get("to_entry") == f"wcos-{target}+3.conf"
    ):
        return True, result, None
    if run.returncode == 1 and result.get("ok") is False and result.get("status") == "blocked":
        error = result.get("error")
        return False, result, error if isinstance(error, str) and error else "update is blocked"
    return False, {}, "check-update returned an inconsistent result"


def _write_new(path: pathlib.Path, content: str) -> None:
    AB._assert_safe_path(path, "plan output")
    if not path.parent.is_dir():
        raise ValueError("plan output directory does not exist")
    fd, name = tempfile.mkstemp(prefix=".wcos-update-plan-", dir=path.parent)
    tmp = pathlib.Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        # Linking fails if anything already exists at the destination.
        os.link(tmp, path, follow_symlinks=False)
    finally:
        tmp.unlink(missing_ok=True)


def _verify_desktop(build_manifest_path: pathlib.Path, candidate_root: pathlib.Path) -> dict:
    digest = None
    errors: list[str] = []
    try:
        _path(str(build_manifest_path), "build manifest")
        _path(str(candidate_root), "candidate root")
        sys.dont_write_bytecode = True
        spec = importlib.util.spec_from_file_location("wcos_ab_update_build_manifest", BUILD_MANIFEST)
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load desktop build manifest verifier")
        verifier = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = verifier
        spec.loader.exec_module(verifier)
        text = AB._read_regular_text(build_manifest_path, "build manifest", verifier.MAX_JSON_BYTES)
        raw = text.encode("utf-8")
        digest = hashlib.sha256(raw).hexdigest()
        data = verifier._strict_json_loads(text, "build manifest")
        variant = data.get("variant") if isinstance(data, dict) else None
        if not isinstance(variant, dict) or variant.get("wcos_desktop") is not True:
            errors.append("build manifest does not describe a desktop image")
        else:
            # Verify the same bytes that are recorded in the plan.
            with tempfile.TemporaryDirectory(prefix="wcos-ab-manifest-") as td:
                snapshot = pathlib.Path(td).resolve() / "build-manifest.json"
                with snapshot.open("xb") as fh:
                    fh.write(raw)
                errors.extend(verifier.verify_manifest(snapshot, candidate_root))
            after = AB._read_regular_text(build_manifest_path, "build manifest", verifier.MAX_JSON_BYTES)
            if after.encode("utf-8") != raw:
                errors.append("build manifest changed during validation")
    except (ValueError, OSError, RuntimeError, ImportError, SyntaxError, RecursionError) as exc:
        errors.append(str(exc) or type(exc).__name__)
    return {
        "status": "failed" if errors else "verified",
        "sha256": digest,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(
        description="Write a read-only plan for an offline A/B update. Never arms a slot.",
        allow_abbrev=False,
    )
    ap.add_argument("--manifest", required=True, help="Local update manifest (JSON)")
    ap.add_argument("--esp-dir", required=True, help="Local copy or directory of the EFI system partition")
    ap.add_argument("--state-file", required=True, help="Rollback state file to check (may be absent)")
    ap.add_argument("--active-slot", required=True, choices=("a", "b"))
    ap.add_argument("--build-manifest", default=None, help="Optional desktop build manifest to verify")
    ap.add_argument("--candidate-root", default=None, help="Candidate desktop root to verify against --build-manifest")
    ap.add_argument("--output", default=None, help="New plan file; existing files are never overwritten")
    args = ap.parse_args(argv)

    try:
        if (args.build_manifest is None) != (args.candidate_root is None):
            raise ValueError("--build-manifest and --candidate-root must be supplied together")
        manifest_path = _path(args.manifest, "update manifest")
        manifest, raw = _read_manifest(manifest_path)
        esp = _path(args.esp_dir, "esp_dir")
        state = _path(args.state_file, "state_file")
        paths = {key: _path(manifest[key], key, manifest_path.parent) for key in PATH_FIELDS if key in manifest}
        store = paths.get("driver_store", esp / "wcos-gpu")

        output = None
        if args.output is not None:
            output = _path(args.output, "plan output")
            if os.path.lexists(output):
                raise ValueError("plan output already exists; refusing to overwrite it")
            desktop_inputs = []
            if args.build_manifest is not None:
                for value in (args.build_manifest, args.candidate_root):
                    if value:
                        desktop_inputs.append(pathlib.Path(os.path.abspath(value)))
            protected = [esp, store, state, manifest_path, *paths.values(), *desktop_inputs,
                         pathlib.Path("/efi"), pathlib.Path("/boot"), pathlib.Path("/usr/lib/systemd")]
            for item in protected:
                if _inside(output, item):
                    raise ValueError("plan output must be outside boot, driver, and input paths")
            if not output.parent.is_dir():
                raise ValueError("plan output directory does not exist")

        command = [
            sys.executable, "-B", str(CHECKER),
            f"--esp-dir={esp}", f"--state-file={state}",
            f"--active-slot={args.active_slot}", "--cmdline=", "--json",
            "check-update", f"--new-kernel-release={manifest['new_kernel_release']}",
        ]
        for key in OPTIONAL_FIELDS:
            if key in manifest:
                value = str(paths[key]) if key in paths else manifest[key]
                command.append(f"--{key.replace('_', '-')}={value}")

        ready, result, error = _evaluate(command, manifest, args.active_slot)
        desktop_check = None
        if args.build_manifest is not None:
            try:
                bm = _path(args.build_manifest, "build manifest")
                candidate = _path(args.candidate_root, "candidate root")
            except (ValueError, OSError, RuntimeError) as exc:
                desktop_check = {"status": "failed", "sha256": None, "errors": [str(exc)]}
            else:
                desktop_check = _verify_desktop(bm, candidate)
            if desktop_check["status"] != "verified":
                failure = "desktop build manifest verification failed: " + "; ".join(desktop_check["errors"])
                error = failure if ready or not error else f"{error}; {failure}"
                ready = False
                result = dict(result)
                result["choices"] = []

        _, after = _read_manifest(manifest_path)
        if after != raw:
            raise ValueError("update manifest changed during validation")

        target = "b" if args.active_slot == "a" else "a"
        plan = {
            "schema": PLAN_SCHEMA,
            "status": "ready" if ready else "blocked",
            "can_arm": ready,
            "armed": False,
            "advisory": True,
            "manifest_sha256": hashlib.sha256(raw).hexdigest(),
            "active_slot": args.active_slot,
            "inactive_slot": target,
            "new_kernel_release": manifest["new_kernel_release"],
            "previous_driver": result.get("previous_driver"),
            "driver": result.get("driver") if ready else None,
            "extension": result.get("extension") if ready else None,
            "driver_sha256": result.get("driver_sha256") if ready else None,
            "proposed_entry": result.get("to_entry") if ready else None,
            "choices": [] if ready else result.get("choices", []),
            "error": None if ready else error,
            "note": "Planning only. No slot was armed and no boot entry was changed. Validate again before applying.",
        }
        if desktop_check is not None:
            plan["desktop_build_manifest"] = desktop_check
        content = json.dumps(_redact(plan), indent=2, allow_nan=False) + "\n"
        if output is None:
            sys.stdout.write(content)
        else:
            _write_new(output, content)
        return 0 if ready else 1
    except (ValueError, OSError, RuntimeError) as exc:
        message = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "?", str(exc))
        print(f"AB-UPDATE-PLAN: ERROR - {AB._redact_user_path(message)}".encode("utf-8", "backslashreplace").decode("utf-8"),
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
