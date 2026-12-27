#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline corresponding-source bundle manifest generator for Public Release Gate #2.

Generates a packaging plan for Linux, Wine, and GTK 4 and validates it with
``source_offer_audit.py``. The plan is not a packaged source bundle and does not
complete the human legal review. No network access and no signing keys.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any


def _load_audit():
    path = Path(__file__).resolve().with_name("source_offer_audit.py")
    spec = importlib.util.spec_from_file_location("wcos_bundle_source_offer_audit", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load source_offer_audit.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = previous
    return mod


audit = _load_audit()
Error = audit.SourceOfferAuditError

SCHEMA = "wcos-phase6-source-bundle-manifest-v1"
LINUX_PIN = "kernel/preview/package-vm-preview.sh"
WINE_PIN = "kernel/systemd-image/WINE_IN_SYSTEMD_IMAGE.md"
GTK_PIN = "kernel/systemd-image/DESKTOP_PACKAGES.md"
COMPONENTS = ("linux-kernel", "wine", "gtk4")
VERSION = r"[0-9][A-Za-z0-9.+~-]*"
CONTACT_PLACEHOLDER = "[MAINTAINER MUST ADD DISTRIBUTOR CONTACT]"


def _fail(message: str) -> None:
    raise Error("source_bundle_manifest", message)


def _canonical(data: Any) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _repo_file(root: Path, rel: str) -> dict[str, str]:
    raw = audit._read_regular_bytes(root / rel, rel)
    return {
        "repository_path": rel,
        "bundle_path": f"wcos/{rel}",
        "sha256": _sha(raw),
        "status": "TO_PACKAGE",
    }


def _pin(root: Path, rel: str, pattern: str) -> tuple[re.Match[str], dict[str, str]]:
    raw = audit._read_regular_bytes(root / rel, rel)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        _fail(f"{rel} is not valid UTF-8")
    matches = list(re.finditer(pattern, text, re.MULTILINE))
    if len(matches) != 1:
        _fail(f"{rel} must contain exactly one matching version record (found {len(matches)})")
    return matches[0], {"path": rel, "sha256": _sha(raw)}


def _hash_archive(path: Path) -> dict[str, Any]:
    audit._check_safe_path(path, "source_archive")
    audit._assert_no_symlink_ancestors(path, "source_archive")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_CLOEXEC", 0)
    fd = os.open(os.fspath(path), flags)
    with os.fdopen(fd, "rb") as fh:
        before = os.fstat(fh.fileno())
        if not stat.S_ISREG(before.st_mode):
            _fail("source archive must be a regular file")
        digest = hashlib.sha256()
        size = 0
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
        after = os.fstat(fh.fileno())
    if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    ) or size != after.st_size:
        _fail("source archive changed while being read")
    if size == 0:
        _fail("source archive is empty")
    return {"sha256": digest.hexdigest(), "size_bytes": size}


def _kernel_patches(root: Path) -> list[dict[str, str]]:
    base = root / "kernel" / "patches"
    if base.is_symlink():
        _fail("kernel/patches is a symlink")
    if not base.exists():
        return []
    audit._assert_no_symlink_ancestors(base, "kernel/patches")
    if not base.is_dir():
        _fail("kernel/patches is not a directory")
    result: list[dict[str, str]] = []

    def on_error(exc: OSError) -> None:
        raise exc

    for current, dirs, files in os.walk(base, followlinks=False, onerror=on_error):
        dirs.sort()
        for name in dirs:
            if (Path(current) / name).is_symlink():
                _fail("kernel/patches contains a symlink")
        for name in sorted(files):
            path = Path(current) / name
            result.append(_repo_file(root, path.relative_to(root).as_posix()))
    return sorted(result, key=lambda item: item["repository_path"])


def _licence(spdx: str, comp: str, upstream_files: list[str], notes: str) -> dict[str, Any]:
    return {
        "spdx": spdx,
        "files": [
            {
                "source": f"{comp} corresponding source: {name}",
                "bundle_path": f"licenses/{comp}/{name}",
                "status": "TO_PACKAGE",
            }
            for name in upstream_files
        ],
        "notes": notes,
    }


def _build(root: Path, archives: dict[str, dict[str, Any]]) -> dict[str, Any]:
    base = audit.run_source_offer_audit(root)
    if not base.get("passed"):
        _fail("existing source-offer audit failed: " + "; ".join(base.get("findings", [])))
    if base.get("public_release_human_review_still_required") is not True:
        _fail("existing audit did not retain the human legal review requirement")

    linux_match, linux_pin = _pin(root, LINUX_PIN, r'^KVER="([0-9]+\.[0-9]+(?:\.[0-9]+)?)"\s*$')
    wine_match, wine_pin = _pin(
        root,
        WINE_PIN,
        r"^\|\s*wine, wine64, wine32:i386, libwine \(amd64\+i386\)\s*\|\s*(" + VERSION + r")\s*\|",
    )
    gtk_match, gtk_pin = _pin(
        root,
        GTK_PIN,
        r"^\|\s*gtk4 (" + VERSION + r")\s*\|([^|\n]*)\|([^|\n]*)\|\s*$",
    )
    linux_ver = linux_match.group(1)
    wine_ver = wine_match.group(1)
    gtk_ver = gtk_match.group(1)

    audited = base["components"]
    wine_series = audited["wine"]["pinned_feature_series"]
    if wine_series != "wine-" + wine_ver.split(".")[0]:
        _fail(f"Wine version {wine_ver} does not match audited series {wine_series}")
    if not gtk_ver.startswith("4."):
        _fail(f"GTK version {gtk_ver} is not a GTK 4 version")

    linux = audited["linux-kernel"]
    linux_files = [
        _repo_file(root, "kernel/config/wcos.config"),
        _repo_file(root, "kernel/boot/build-kernel.sh"),
        _repo_file(root, "kernel/config/gpu-hardware.config"),
        _repo_file(root, "kernel/config/merge_hardware_config.py"),
    ]
    hw_dir = root / "kernel" / "config" / "hardware"
    audit._assert_no_symlink_ancestors(hw_dir, "kernel/config/hardware")
    if not hw_dir.is_dir():
        _fail("kernel/config/hardware is missing")
    for path in sorted(hw_dir.glob("*.config")):
        linux_files.append(_repo_file(root, path.relative_to(root).as_posix()))
    linux_files.extend(_kernel_patches(root))

    major = linux_ver.split(".")[0]
    components: dict[str, dict[str, Any]] = {
        "linux-kernel": {
            "display_name": "Linux kernel",
            "version": linux_ver,
            "spdx": "GPL-2.0-only",
            "upstream_url": f"https://cdn.kernel.org/pub/linux/kernel/v{major}.x/linux-{linux_ver}.tar.xz",
            "version_record": linux_pin,
            "version_record_kind": "release-packaging-default",
            "config_sha256": linux["config_sha256"],
            "localversion": linux["localversion"],
            "licence": _licence(
                "GPL-2.0-only",
                "linux-kernel",
                ["COPYING", "LICENSES/preferred/GPL-2.0", "LICENSES/exceptions/Linux-syscall-note"],
                "Also preserve the licence notices for individual kernel files and any separately licensed firmware.",
            ),
            "repository_files": linux_files,
            "maintainer_actions": [
                "Confirm the final image was built from this kernel version; the packaging script can use a local build version instead of its default.",
                "Package the exact upstream source, the resolved .config of the shipped kernel, all local patches, and the scripts used to build and install the kernel and modules.",
            ],
        },
        "wine": {
            "display_name": "Wine",
            "version": wine_ver,
            "spdx": "LGPL-2.1-or-later",
            "upstream_url": f"https://sources.debian.org/src/wine/{wine_ver}/",
            "version_record": wine_pin,
            "version_record_kind": "recorded-image-version",
            "licence": _licence(
                "LGPL-2.1-or-later",
                "wine",
                ["LICENSE", "COPYING.LIB", "debian/copyright"],
                "Preserve Wine copyright notices and ship the LGPL text with the image.",
            ),
            "repository_files": [
                _repo_file(root, "kernel/boot/build-rootfs.sh"),
                _repo_file(root, "docs/compat/WINE_INTEGRATION.md"),
            ],
            "maintainer_actions": [
                "Confirm the Wine version installed in the final image; the root filesystem build installs Wine without an exact version lock.",
                "Package the exact distribution source package, including its .dsc file, original archives, and distribution patches, plus any WCOS modifications.",
                "Keep Wine dynamically linked and allow users to replace it with a rebuilt version.",
            ],
        },
        "gtk4": {
            "display_name": "GTK 4",
            "version": gtk_ver,
            "spdx": "LGPL-2.1-or-later",
            "upstream_url": f"https://sources.debian.org/src/gtk4/{gtk_ver}/",
            "version_record": gtk_pin,
            "version_record_kind": "recorded-image-version",
            "licence": _licence(
                "LGPL-2.1-or-later",
                "gtk4",
                ["COPYING", "debian/copyright"],
                "Recorded distribution licence: " + gtk_match.group(3).strip() + ".",
            ),
            "rust_bindings": audited["gtk4"]["pinned_crates"],
            "repository_files": [
                _repo_file(root, "shell/native/Cargo.toml"),
                _repo_file(root, "shell/native/Cargo.lock"),
                _repo_file(root, "shell/native/.cargo/config.toml"),
                _repo_file(root, GTK_PIN),
            ],
            "maintainer_actions": [
                "Confirm the GTK 4 library version installed in the final image; the recorded version comes from an earlier package simulation. The Rust binding crate versions are not the GTK 4 library version.",
                "Package the exact distribution source package, including its .dsc file, original archives, and distribution patches, plus any WCOS modifications.",
                "Keep GTK 4 dynamically linked so users can relink or replace the library.",
                "Review the separate licensing questions for GTK 4 dependencies recorded in kernel/systemd-image/DESKTOP_PACKAGES.md, including libcloudproviders and LZO.",
            ],
        },
    }

    for comp in COMPONENTS:
        rec = components[comp]
        rec["linkage"] = audited[comp]["linkage"]
        rec["written_offer_valid_years"] = audit.MIN_WRITTEN_OFFER_YEARS
        if comp in archives:
            info = archives[comp]
            rec["source_tarball_sha256"] = info["sha256"]
            rec["source_archive"] = {
                "bundle_path": f"sources/{comp}/source-archive",
                "sha256": info["sha256"],
                "size_bytes": info["size_bytes"],
                "status": "HASHED_LOCALLY_TO_PACKAGE",
            }
        else:
            rec["source_archive"] = {
                "bundle_path": f"sources/{comp}/source-archive",
                "sha256": None,
                "size_bytes": None,
                "status": "TO_COLLECT",
            }

    listing = "\n".join(
        f"- {components[c]['display_name']} {components[c]['version']} ({components[c]['spdx']})"
        for c in COMPONENTS
    )
    offer_text = (
        "DRAFT WRITTEN OFFER - not valid for distribution until completed and reviewed.\n\n"
        "For at least three years after the last distribution of this WCOS release, the distributor "
        "will give any third party, for a charge no more than the cost of physically performing the "
        "source distribution, a complete machine-readable copy of the corresponding source code for "
        "the following components:\n\n"
        f"{listing}\n\n"
        "The source includes all modifications and distribution patches, the kernel configuration, "
        "and the scripts used to control compilation and installation. Each component remains under "
        "its own licence.\n\n"
        f"Send requests to: {CONTACT_PLACEHOLDER}\n"
    )

    doc: dict[str, Any] = {
        "schema": SCHEMA,
        "status": "DRAFT_PENDING_PACKAGING_AND_HUMAN_REVIEW",
        "public_release_human_review_still_required": True,
        "source_offer_bundle_packaged": False,
        "signed": False,
        "components": components,
        "written_offer": {
            "bundle_path": "WRITTEN-OFFER.txt",
            "status": "DRAFT",
            "valid_years": audit.MIN_WRITTEN_OFFER_YEARS,
            "contact_required": True,
            "text": offer_text,
        },
        "project_licence_files": [
            _repo_file(root, "LICENSE"),
            _repo_file(root, "LICENSES/MPL-2.0.txt"),
        ],
        "redistribution_doc": {
            "path": base["redistribution_doc"]["path"],
            "sha256": base["redistribution_doc"]["sha256"],
        },
        "legal_review": {
            "status": "PENDING_HUMAN_SIGNOFF",
            "items": [
                "Compare every recorded version and source archive with the final release image.",
                "Include corresponding source for all other GPL and LGPL packages in the final image; this manifest covers only Linux, Wine, and GTK 4.",
                "Complete the distributor contact in the written offer, or ship the corresponding source alongside the binaries.",
                "Verify licence notices and dynamic linking on the final release image.",
                "Obtain human legal sign-off before public redistribution.",
            ],
        },
    }
    doc["manifest_sha256"] = _sha(_canonical(doc))
    return doc


def _audit_file(root: Path, path: Path, doc: dict[str, Any]) -> dict[str, Any]:
    result = audit.run_source_offer_audit(root, source_offer_manifest=path)
    if not result.get("passed"):
        _fail("existing source-offer audit failed: " + "; ".join(result.get("findings", [])))
    if (
        result.get("public_release_human_review_still_required") is not True
        or doc.get("public_release_human_review_still_required") is not True
    ):
        _fail("human legal review requirement must remain true")
    manifest_audit = result["source_offer_manifest"]
    if not manifest_audit.get("provided") or not manifest_audit.get("passed"):
        _fail("existing audit did not validate the generated manifest")
    for comp in COMPONENTS:
        checked = manifest_audit["components"].get(comp, {})
        rec = doc["components"][comp]
        if checked.get("version") != rec["version"] or checked.get("spdx") != rec["spdx"]:
            _fail(f"{comp}: existing audit result does not match the manifest")
    return result


def _root(repo_root: Path) -> Path:
    audit._check_safe_path(repo_root, "repo_root")
    if not repo_root.is_dir():
        _fail(f"not an existing directory: {audit._scrub_user_path(repo_root)}")
    return repo_root.resolve()


def _archive_records(archives: dict[str, Path] | None) -> dict[str, dict[str, Any]]:
    records: dict[str, dict[str, Any]] = {}
    for comp, path in (archives or {}).items():
        if comp not in COMPONENTS:
            _fail(f"unknown component: {comp}")
        records[comp] = _hash_archive(path)
    return records


def _inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            _fail(f"duplicate JSON key: {key}")
        out[key] = value
    return out


def _reject_constant(value: str) -> Any:
    _fail(f"invalid JSON constant: {value}")


def _load_manifest(path: Path) -> dict[str, Any]:
    raw = audit._read_regular_bytes(path, "source_bundle_manifest")
    try:
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_pairs,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Error("source_bundle_manifest", f"invalid JSON: {exc}") from None
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        _fail(f"expected a {SCHEMA} manifest")
    return data


def generate_manifest(
    repo_root: Path,
    *,
    out_path: Path | None = None,
    archives: dict[str, Path] | None = None,
) -> dict[str, Any]:
    root = _root(repo_root)
    doc = _build(root, _archive_records(archives))
    with tempfile.TemporaryDirectory(prefix="wcos-source-manifest-") as td:
        temp = Path(td).resolve() / "manifest.json"
        audit._atomic_write_0600_json(temp, doc)
        _audit_file(root, temp, doc)

    if out_path is not None:
        audit._check_safe_path(out_path, "out_path")
        if ".." in out_path.parts:
            _fail("output path must not contain '..'")
        audit._assert_no_symlink_ancestors(out_path, "out_path")
        absolute = Path(os.path.abspath(os.fspath(out_path)))
        if _inside(absolute, root):
            _fail("write the generated manifest outside the repository")
        for source in (archives or {}).values():
            if os.path.abspath(os.fspath(source)) == os.fspath(absolute):
                _fail("output path must not overwrite a source archive")
        if absolute.exists():
            _load_manifest(absolute)
        audit._atomic_write_0600_json(absolute, doc)
    return doc


def verify_manifest(
    repo_root: Path,
    manifest_path: Path,
    *,
    archives: dict[str, Path] | None = None,
) -> dict[str, Any]:
    """Verify a saved manifest against the current repository and the existing audit.

    Recorded local archive hashes are retained unless the caller supplies archives
    again, in which case those archives are re-read and compared.
    """
    root = _root(repo_root)
    doc = _load_manifest(manifest_path)
    if doc.get("public_release_human_review_still_required") is not True:
        _fail("manifest must keep public_release_human_review_still_required true")

    recorded: dict[str, dict[str, Any]] = {}
    components = doc.get("components")
    if not isinstance(components, dict) or set(components) != set(COMPONENTS):
        _fail("manifest must contain exactly linux-kernel, wine, and gtk4")
    for comp in COMPONENTS:
        rec = components[comp]
        if not isinstance(rec, dict):
            _fail(f"{comp}: component must be an object")
        if "source_tarball_sha256" in rec:
            archive = rec.get("source_archive")
            if not isinstance(archive, dict):
                _fail(f"{comp}: missing source archive record")
            recorded[comp] = {
                "sha256": archive.get("sha256"),
                "size_bytes": archive.get("size_bytes"),
            }
    recorded.update(_archive_records(archives))
    expected = _build(root, recorded)
    if _canonical(doc) != _canonical(expected):
        _fail("manifest was modified or is out of date with the repository or supplied archives")
    _audit_file(root, manifest_path, doc)
    return doc


def _parse_archives(values: list[str]) -> dict[str, Path]:
    result: dict[str, Path] = {}
    for value in values:
        comp, sep, raw = value.partition("=")
        if not sep or comp not in COMPONENTS:
            _fail("--source-archive must be COMPONENT=PATH for linux-kernel, wine, or gtk4")
        if comp in result:
            _fail(f"duplicate source archive for {comp}")
        result[comp] = audit._parse_cli_path(raw, "source_archive")
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Offline corresponding-source bundle manifest generator (Gate #2)")
    ap.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[2]))
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--out", default=None, help="Write the validated manifest as atomic 0600 JSON outside the repository")
    mode.add_argument("--verify", default=None, help="Verify a previously generated manifest against the current repository")
    ap.add_argument(
        "--source-archive",
        action="append",
        default=[],
        metavar="COMPONENT=PATH",
        help="Hash a local source archive for linux-kernel, wine, or gtk4 (repeatable)",
    )
    args = ap.parse_args(argv)
    os.umask(0o077)
    try:
        root = audit._parse_cli_path(args.repo_root, "repo_root")
        archives = _parse_archives(args.source_archive)
        if args.verify is not None:
            doc = verify_manifest(root, audit._parse_cli_path(args.verify, "verify"), archives=archives)
        else:
            out = audit._parse_cli_path(args.out, "out_path") if args.out is not None else None
            doc = generate_manifest(root, out_path=out, archives=archives)
    except Exception as exc:
        print(f"SOURCE-BUNDLE-MANIFEST: FAIL ({audit._scrub_user_path(exc)})", file=sys.stderr)
        return 2

    if args.out is None and args.verify is None:
        print(json.dumps(doc, indent=2, sort_keys=True, allow_nan=False))
    else:
        action = "verified" if args.verify is not None else "generated"
        print(
            f"SOURCE-BUNDLE-MANIFEST: PASS ({action}, components={len(doc['components'])}, "
            f"status={doc['status']}, human_review_required={doc['public_release_human_review_still_required']}, "
            f"manifest={doc['manifest_sha256'][:16]}...)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
