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
import lzma
import os
import re
import stat
import sys
import tarfile
import tempfile
import zlib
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


def _add_firmware(doc: dict[str, Any], firmware_root: str | Path) -> None:
    """Add staged firmware licence documents using the source-offer audit checks."""
    firmware = audit._collect_firmware_licenses(firmware_root)
    for item in firmware["files"]:
        item["bundle_path"] = "licenses/firmware/" + item["path"][len("usr/share/licenses/wcos-firmware/"):]
    doc["firmware"] = firmware
    doc["legal_review"]["items"].append(
        "Review the staged firmware licences and WHENCE before redistributing firmware."
    )
    doc.pop("manifest_sha256", None)
    doc["manifest_sha256"] = _sha(_canonical(doc))


def _protect_firmware_output(output: Path, firmware_root: str | Path) -> None:
    target = Path(os.path.abspath(os.fspath(output)))
    staged = Path(os.path.abspath(os.fspath(firmware_root)))
    if _inside(target, staged) or _inside(target.resolve(), staged.resolve()):
        _fail("output must not be written inside the firmware root")


def generate_manifest(
    repo_root: Path,
    *,
    out_path: Path | None = None,
    archives: dict[str, Path] | None = None,
    firmware_root: str | Path | None = None,
) -> dict[str, Any]:
    root = _root(repo_root)
    doc = _build(root, _archive_records(archives))
    if firmware_root is not None:
        _add_firmware(doc, firmware_root)
        if out_path is not None:
            _protect_firmware_output(out_path, firmware_root)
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
    firmware_root: str | Path | None = None,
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
    if firmware_root is not None:
        _add_firmware(expected, firmware_root)
    elif "firmware" in doc:
        _fail("manifest contains firmware licence documents; supply --firmware-root to verify it")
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


LAYOUT_SCHEMA = "wcos-phase6-source-bundle-layout-v1"
MAX_ARCHIVE_MEMBERS = 1_000_000
DISTRO_SOURCES = {"wine": "wine", "gtk4": "gtk4"}


def _open_archive(path: Path):
    audit._check_safe_path(path, "source_archive")
    audit._assert_no_symlink_ancestors(path, "source_archive")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_CLOEXEC", 0)
    fh = os.fdopen(os.open(os.fspath(path), flags), "rb")
    if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
        fh.close()
        _fail("source archive must be a regular file")
    return fh


def _member_path(name: str, comp: str) -> str:
    if not name or name.startswith("/") or "\\" in name or any(ord(c) < 32 or ord(c) == 127 for c in name):
        _fail(f"{comp}: archive contains an unsafe member path")
    parts = name.split("/")
    if ".." in parts:
        _fail(f"{comp}: archive contains a parent-directory member path")
    return "/".join(p for p in parts if p not in ("", "."))


def _inspect_archive(
    path: Path,
    comp: str,
    wanted: set[str],
    *,
    debian_only: bool = False,
    expected_sha256: str | None = None,
    expected_size: int | None = None,
) -> dict[str, Any]:
    """Hash and inspect a tar archive without extracting anything to disk."""
    with _open_archive(path) as fh:
        before = os.fstat(fh.fileno())
        digest = hashlib.sha256()
        size = 0
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
        actual = digest.hexdigest()
        if expected_sha256 is not None and actual != expected_sha256:
            _fail(f"{comp}: source archive SHA-256 does not match the recorded hash")
        if expected_size is not None and size != expected_size:
            _fail(f"{comp}: source archive size does not match the recorded size")
        fh.seek(0)

        roots: set[str] = set()
        found: dict[str, bytes] = {}
        count = 0
        try:
            with tarfile.open(fileobj=fh, mode="r|*") as tf:
                for member in tf:
                    count += 1
                    if count > MAX_ARCHIVE_MEMBERS:
                        _fail(f"{comp}: archive has too many members")
                    name = _member_path(member.name, comp)
                    if not name:
                        if member.isdir():
                            continue
                        _fail(f"{comp}: archive contains an empty member path")
                    if member.ischr() or member.isblk() or member.isfifo():
                        _fail(f"{comp}: archive contains a special file")
                    if debian_only:
                        top, _, _rest = name.partition("/")
                        if top != "debian":
                            _fail(f"{comp}: distribution archive contains files outside debian/")
                        rel = name
                    else:
                        top, sep, rel = name.partition("/")
                        roots.add(top)
                        if len(roots) > 1:
                            _fail(f"{comp}: archive must contain a single top-level directory")
                        if not sep:
                            if not member.isdir():
                                _fail(f"{comp}: archive must contain a single top-level directory")
                            continue
                    if rel not in wanted:
                        continue
                    if rel in found:
                        _fail(f"{comp}: archive contains duplicate metadata file {rel}")
                    if not member.isfile():
                        _fail(f"{comp}: archive metadata file {rel} is not a regular file")
                    if member.size <= 0 or member.size > audit.MAX_FILE_BYTES:
                        _fail(f"{comp}: archive metadata file {rel} is empty or too large")
                    extracted = tf.extractfile(member)
                    if extracted is None:
                        _fail(f"{comp}: cannot read archive metadata file {rel}")
                    with extracted:
                        data = extracted.read(audit.MAX_FILE_BYTES + 1)
                    if len(data) != member.size:
                        _fail(f"{comp}: truncated archive metadata file {rel}")
                    if not data.strip():
                        _fail(f"{comp}: archive metadata file {rel} is empty")
                    found[rel] = data
        except Error:
            raise
        except (tarfile.TarError, EOFError, OSError, ValueError, lzma.LZMAError, zlib.error) as exc:
            raise Error(
                "source_bundle_manifest",
                f"{comp}: cannot read source archive as a tar archive ({type(exc).__name__})",
            ) from None

        after = os.fstat(fh.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            _fail(f"{comp}: source archive changed while being checked")
    return {
        "sha256": actual,
        "size_bytes": size,
        "root": next(iter(roots)) if roots else "",
        "files": found,
        "member_count": count,
    }


def _text(data: bytes, comp: str, name: str) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise Error("source_bundle_manifest", f"{comp}: {name} is not valid UTF-8") from None


def _upstream_version(comp: str, pinned: str) -> str:
    if comp == "linux-kernel":
        return pinned
    version = pinned.split(":", 1)[-1]
    if "-" in version:
        version = version.rsplit("-", 1)[0]
    return re.sub(r"(?:~repack|\+ds|\+dfsg)[0-9.]*$", "", version)


def _archive_version(comp: str, files: dict[str, bytes]) -> str:
    if comp == "linux-kernel":
        if "Makefile" not in files:
            _fail("linux-kernel: archive is missing Makefile")
        text = _text(files["Makefile"], comp, "Makefile")
        values: dict[str, str] = {}
        header = text.splitlines()[:20]
        for key in ("VERSION", "PATCHLEVEL", "SUBLEVEL", "EXTRAVERSION"):
            matches = [
                m.group(1).strip()
                for line in header
                if (m := re.match(rf"^{key}\s*=(.*)$", line))
            ]
            if len(matches) != 1:
                _fail(f"linux-kernel: Makefile must define {key} exactly once in its header")
            values[key] = matches[0]
        for key in ("VERSION", "PATCHLEVEL", "SUBLEVEL"):
            if not values[key].isdigit():
                _fail(f"linux-kernel: invalid {key} in Makefile")
        version = f"{values['VERSION']}.{values['PATCHLEVEL']}"
        if values["SUBLEVEL"] != "0":
            version += f".{values['SUBLEVEL']}"
        return version + values["EXTRAVERSION"]

    if comp == "wine":
        if "VERSION" not in files:
            _fail("wine: archive is missing VERSION")
        text = _text(files["VERSION"], comp, "VERSION").strip()
        match = re.fullmatch(r"Wine version ([0-9][A-Za-z0-9.+~-]*)", text)
        if not match:
            _fail("wine: VERSION does not identify a Wine release")
        return match.group(1)

    if "meson.build" not in files:
        _fail("gtk4: archive is missing meson.build")
    text = _text(files["meson.build"], comp, "meson.build")
    project = re.search(r"(?ms)^\s*project\s*\(\s*(['\"])gtk\1\s*,(.*?)\)", text)
    if not project:
        _fail("gtk4: meson.build does not define the gtk project")
    versions = re.findall(r"\bversion\s*:\s*(['\"])([^'\"]+)\1", project.group(2))
    if len(versions) != 1:
        _fail("gtk4: meson.build must define one GTK version")
    return versions[0][1]


def _check_changelog(comp: str, data: bytes | None, pinned: str) -> str:
    if data is None:
        _fail(
            f"{comp}: archive has no debian/changelog; supply the distribution source package "
            "with --distribution-dsc so the exact distribution version can be checked"
        )
    first = _text(data, comp, "debian/changelog").splitlines()[0]
    match = re.match(r"^([a-z0-9][a-z0-9+.-]*) \(([^()\s]+)\)\s+\S+;", first)
    if not match:
        _fail(f"{comp}: debian/changelog has an invalid first entry")
    if match.group(1) != DISTRO_SOURCES[comp] or match.group(2) != pinned:
        _fail(
            f"{comp}: distribution changelog identifies {match.group(1)} {match.group(2)}, "
            f"expected {DISTRO_SOURCES[comp]} {pinned}"
        )
    return match.group(2)


def _read_dsc(path: Path, comp: str, pinned: str) -> dict[str, Any]:
    raw = audit._read_regular_bytes(path, "distribution_dsc")
    text = _text(raw, comp, "distribution .dsc")
    if text.startswith("-----BEGIN PGP SIGNED MESSAGE-----"):
        parts = text.split("-----BEGIN PGP SIGNATURE-----", 1)
        if len(parts) != 2:
            _fail(f"{comp}: distribution .dsc has an incomplete signature block")
        text = parts[0]
    fields: dict[str, str] = {}
    checksums: dict[str, dict[str, Any]] = {}
    current = ""
    for line in text.splitlines():
        if line.startswith((" ", "\t")):
            if current == "Checksums-Sha256":
                match = re.fullmatch(r"\s+([0-9a-f]{64})\s+([0-9]+)\s+([A-Za-z0-9][A-Za-z0-9.+_~-]*)\s*", line)
                if not match:
                    _fail(f"{comp}: distribution .dsc has an invalid SHA-256 entry")
                name = match.group(3)
                if name in checksums or ".." in name:
                    _fail(f"{comp}: distribution .dsc has a duplicate or unsafe file name")
                checksums[name] = {"sha256": match.group(1), "size_bytes": int(match.group(2))}
            continue
        if not line.strip():
            current = ""
            continue
        match = re.match(r"^([A-Za-z0-9-]+):\s*(.*)$", line)
        if match:
            current = match.group(1)
            if current in fields:
                _fail(f"{comp}: distribution .dsc has duplicate field {current}")
            fields[current] = match.group(2).strip()
        else:
            current = ""
    if fields.get("Source") != DISTRO_SOURCES[comp] or fields.get("Version") != pinned:
        _fail(f"{comp}: distribution .dsc does not match {DISTRO_SOURCES[comp]} {pinned}")
    if fields.get("Format") not in ("3.0 (quilt)", "3.0 (native)"):
        _fail(f"{comp}: unsupported distribution source format")
    if not checksums:
        _fail(f"{comp}: distribution .dsc has no SHA-256 checksums")
    return {"sha256": _sha(raw), "format": fields["Format"], "checksums": checksums}


def _offer_contact(contact: str | None) -> str | None:
    if contact is None:
        return None
    value = contact.strip()
    if (
        not value
        or len(value) > 300
        or any(ord(c) < 32 or ord(c) == 127 for c in contact)
        or "[" in value
        or "]" in value
    ):
        _fail("offer contact must be a single line of 1 to 300 characters without placeholders")
    return value


def check_bundle_layout(
    repo_root: Path,
    manifest_path: Path,
    archives: dict[str, Path],
    *,
    distribution_dsc: dict[str, Path] | None = None,
    offer_contact: str | None = None,
    firmware_root: str | Path | None = None,
) -> dict[str, Any]:
    root = _root(repo_root)
    distribution_dsc = distribution_dsc or {}
    if set(archives) != set(COMPONENTS):
        _fail("layout check requires local source archives for linux-kernel, wine, and gtk4")
    for comp in distribution_dsc:
        if comp not in DISTRO_SOURCES:
            _fail("--distribution-dsc is only supported for wine and gtk4")
    contact = _offer_contact(offer_contact)

    manifest = _load_manifest(manifest_path)
    components = manifest.get("components")
    if not isinstance(components, dict):
        _fail("manifest has no components")
    for comp in COMPONENTS:
        rec = components.get(comp)
        if not isinstance(rec, dict):
            _fail(f"{comp}: manifest component is missing")
        archive = rec.get("source_archive")
        digest = rec.get("source_tarball_sha256")
        if (
            not isinstance(digest, str)
            or not audit.SHA256_HEX_RE.match(digest)
            or not isinstance(archive, dict)
            or archive.get("sha256") != digest
            or not isinstance(archive.get("size_bytes"), int)
        ):
            _fail(
                f"{comp}: manifest has no recorded source archive hash; regenerate it with "
                "--source-archive for every component"
            )

    # Check the saved manifest against the current repository and existing audit.
    if firmware_root is not None:
        manifest = verify_manifest(root, manifest_path, firmware_root=firmware_root)
    else:
        manifest = verify_manifest(root, manifest_path)
    components = manifest["components"]

    layout: list[dict[str, Any]] = []
    checked: dict[str, Any] = {}
    for comp in COMPONENTS:
        rec = components[comp]
        pinned = rec["version"]
        licences = [
            item["bundle_path"].removeprefix(f"licenses/{comp}/")
            for item in rec["licence"]["files"]
        ]
        version_file = {"linux-kernel": "Makefile", "wine": "VERSION", "gtk4": "meson.build"}[comp]
        wanted = set(licences) | {version_file}
        if comp in DISTRO_SOURCES:
            wanted.add("debian/changelog")

        inspected = _inspect_archive(
            archives[comp],
            comp,
            wanted,
            expected_sha256=rec["source_tarball_sha256"],
            expected_size=rec["source_archive"]["size_bytes"],
        )
        files = dict(inspected["files"])
        version = _archive_version(comp, files)
        upstream = _upstream_version(comp, pinned)
        if comp == "linux-kernel" and upstream.endswith(".0") and upstream.count(".") == 2:
            upstream = upstream[:-2]
        if version != upstream:
            _fail(f"{comp}: archive contains version {version}, expected {upstream} (pinned {pinned})")

        layout.append({
            "bundle_path": rec["source_archive"]["bundle_path"],
            "component": comp,
            "kind": "source-archive",
            "sha256": inspected["sha256"],
            "size_bytes": inspected["size_bytes"],
        })

        distro_info = None
        if comp in distribution_dsc:
            dsc_path = distribution_dsc[comp]
            dsc = _read_dsc(dsc_path, comp, pinned)
            primary_name = archives[comp].name
            primary = dsc["checksums"].get(primary_name)
            if primary is None or primary != {
                "sha256": inspected["sha256"],
                "size_bytes": inspected["size_bytes"],
            }:
                _fail(f"{comp}: distribution .dsc does not match the supplied source archive")
            debian_count = 0
            for name, info in sorted(dsc["checksums"].items()):
                if name == primary_name:
                    continue
                extra = dsc_path.parent / name
                if ".debian.tar." in name:
                    debian_count += 1
                    if debian_count > 1:
                        _fail(f"{comp}: distribution .dsc lists multiple Debian archives")
                    deb = _inspect_archive(
                        extra,
                        comp,
                        {"debian/changelog", "debian/copyright"},
                        debian_only=True,
                        expected_sha256=info["sha256"],
                        expected_size=info["size_bytes"],
                    )
                    for key in ("debian/changelog", "debian/copyright"):
                        if key in files:
                            _fail(f"{comp}: {key} exists in both the source and distribution archives")
                        if key in deb["files"]:
                            files[key] = deb["files"][key]
                else:
                    actual = _hash_archive(extra)
                    if actual != info:
                        _fail(f"{comp}: additional distribution source file {name} does not match its .dsc")
                layout.append({
                    "bundle_path": f"sources/{comp}/distribution/{name}",
                    "component": comp,
                    "kind": "distribution-source",
                    "sha256": info["sha256"],
                    "size_bytes": info["size_bytes"],
                })
            if dsc["format"] == "3.0 (quilt)" and debian_count != 1:
                _fail(f"{comp}: distribution .dsc does not list a Debian archive")
            dsc_size = len(audit._read_regular_bytes(dsc_path, "distribution_dsc"))
            layout.append({
                "bundle_path": f"sources/{comp}/distribution/{comp}.dsc",
                "component": comp,
                "kind": "distribution-dsc",
                "sha256": dsc["sha256"],
                "size_bytes": dsc_size,
            })
            distro_info = {"sha256": dsc["sha256"], "signature_verified": False}

        if comp in DISTRO_SOURCES:
            _check_changelog(comp, files.get("debian/changelog"), pinned)

        for name in licences:
            if name not in files:
                _fail(f"{comp}: required licence file {name} is missing from the source archives")
            layout.append({
                "bundle_path": f"licenses/{comp}/{name}",
                "component": comp,
                "kind": "licence",
                "sha256": _sha(files[name]),
                "size_bytes": len(files[name]),
            })

        checked[comp] = {
            "version": pinned,
            "upstream_version": version,
            "spdx": rec["spdx"],
            "archive_root": inspected["root"],
            "sha256": inspected["sha256"],
            "distribution_dsc": distro_info,
            "passed": True,
        }
        for item in rec["repository_files"]:
            layout.append({
                "bundle_path": item["bundle_path"],
                "component": comp,
                "kind": "repository-file",
                "sha256": item["sha256"],
            })

    for item in manifest["project_licence_files"]:
        layout.append({
            "bundle_path": item["bundle_path"],
            "component": "wcos",
            "kind": "licence",
            "sha256": item["sha256"],
        })

    if firmware_root is not None:
        for item in manifest["firmware"]["files"]:
            layout.append({
                "bundle_path": item["bundle_path"],
                "component": "firmware",
                "kind": "licence" if item["kind"] == "license" else "whence",
                "sha256": item["sha256"],
                "size_bytes": item["size_bytes"],
            })

    offer_text = manifest["written_offer"]["text"]
    if contact is not None:
        draft_header = "DRAFT WRITTEN OFFER - not valid for distribution until completed and reviewed.\n\n"
        if not offer_text.startswith(draft_header) or offer_text.count(CONTACT_PLACEHOLDER) != 1:
            _fail("unexpected written-offer template")
        offer_text = offer_text[len(draft_header):].replace(CONTACT_PLACEHOLDER, contact)
    offer_bytes = offer_text.encode("utf-8")
    layout.append({
        "bundle_path": manifest["written_offer"]["bundle_path"],
        "component": "all",
        "kind": "written-offer",
        "sha256": _sha(offer_bytes),
        "size_bytes": len(offer_bytes),
    })
    paths = [item["bundle_path"] for item in layout]
    if len(paths) != len(set(paths)):
        _fail("bundle layout contains duplicate destination paths")

    report: dict[str, Any] = {
        "schema": LAYOUT_SCHEMA,
        "passed": True,
        "status": "ARCHIVES_CHECKED_PENDING_HUMAN_REVIEW",
        "public_release_human_review_still_required": True,
        "source_offer_bundle_packaged": False,
        "signed": False,
        "manifest_sha256": manifest["manifest_sha256"],
        "components": checked,
        "layout": layout,
        "written_offer": {
            "bundle_path": manifest["written_offer"]["bundle_path"],
            "status": "READY_FOR_HUMAN_REVIEW" if contact is not None else "DRAFT",
            "valid_years": manifest["written_offer"]["valid_years"],
            "contact_required": contact is None,
            "text": offer_text,
        },
        "legal_review": manifest["legal_review"],
    }
    if firmware_root is not None:
        report["firmware"] = manifest["firmware"]
    report["layout_sha256"] = _sha(_canonical(report))
    return report


def _check_layout_output(root: Path, path: Path, protected: list[Path]) -> Path:
    audit._check_safe_path(path, "out_path")
    if ".." in path.parts:
        _fail("output path must not contain '..'")
    audit._assert_no_symlink_ancestors(path, "out_path")
    absolute = Path(os.path.abspath(os.fspath(path)))
    if _inside(absolute, root):
        _fail("write layout check output outside the repository")
    for item in protected:
        other = Path(os.path.abspath(os.fspath(item)))
        if absolute == other:
            _fail("layout check output must not overwrite an input file")
        if absolute.exists() and other.exists() and os.path.samefile(absolute, other):
            _fail("layout check output must not overwrite an input file")
    if absolute.exists() or absolute.is_symlink():
        _fail("layout check output already exists; choose a new output path")
    return absolute


def _write_new_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(os.fspath(path), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            os.fchmod(fh.fileno(), 0o600)
            fh.write(text)
    except Exception:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def _parse_dsc_args(values: list[str]) -> dict[str, Path]:
    result: dict[str, Path] = {}
    for value in values:
        comp, sep, raw = value.partition("=")
        if not sep or comp not in DISTRO_SOURCES:
            _fail("--distribution-dsc must be COMPONENT=PATH for wine or gtk4")
        if comp in result:
            _fail(f"duplicate distribution .dsc for {comp}")
        result[comp] = audit._parse_cli_path(raw, "distribution_dsc")
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Offline corresponding-source bundle manifest generator (Gate #2)")
    ap.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[2]))
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--out", default=None, help="Write the validated manifest as atomic 0600 JSON outside the repository")
    mode.add_argument("--verify", default=None, help="Verify a previously generated manifest against the current repository")
    mode.add_argument("--check-layout", default=None, metavar="MANIFEST", help="Check all three local source archives against a saved manifest")
    ap.add_argument(
        "--source-archive",
        action="append",
        default=[],
        metavar="COMPONENT=PATH",
        help="Hash a local source archive for linux-kernel, wine, or gtk4 (repeatable)",
    )
    ap.add_argument("--distribution-dsc", action="append", default=[], metavar="COMPONENT=PATH",
                    help="Local Debian .dsc for a split Wine or GTK 4 source package (layout check only)")
    ap.add_argument("--offer-contact", default=None,
                    help="Distributor contact to put in the written offer (layout check only)")
    ap.add_argument("--layout-out", default=None, help="Write the layout check report as new 0600 JSON")
    ap.add_argument("--offer-out", default=None, help="Write the written offer as a new 0600 text file")
    ap.add_argument("--firmware-root", default=None,
                    help="Optional staged root whose firmware licences and WHENCE are included for pending human review")
    args = ap.parse_args(argv)
    os.umask(0o077)
    try:
        root = audit._parse_cli_path(args.repo_root, "repo_root")
        archives = _parse_archives(args.source_archive)
        if args.check_layout is not None:
            manifest_path = audit._parse_cli_path(args.check_layout, "check_layout")
            dsc = _parse_dsc_args(args.distribution_dsc)
            report = check_bundle_layout(
                root, manifest_path, archives,
                distribution_dsc=dsc, offer_contact=args.offer_contact,
                **({"firmware_root": args.firmware_root} if args.firmware_root is not None else {}),
            )
            protected = [manifest_path, *archives.values(), *dsc.values()]
            resolved = _root(root)
            outputs: dict[str, Path] = {}
            for label, raw in (("layout", args.layout_out), ("offer", args.offer_out)):
                if raw is not None:
                    outputs[label] = _check_layout_output(
                        resolved, audit._parse_cli_path(raw, label), protected + list(outputs.values())
                    )
                    if args.firmware_root is not None:
                        _protect_firmware_output(outputs[label], args.firmware_root)
            if "offer" in outputs:
                _write_new_text(outputs["offer"], report["written_offer"]["text"])
            if "layout" in outputs:
                _write_new_text(
                    outputs["layout"],
                    json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n",
                )
            if outputs:
                print(
                    "SOURCE-BUNDLE-LAYOUT: PASS "
                    f"(components={len(report['components'])}, "
                    f"offer={report['written_offer']['status']}, human_review_required=True)"
                )
            else:
                print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.distribution_dsc or args.offer_contact is not None or args.layout_out is not None or args.offer_out is not None:
            _fail("--distribution-dsc, --offer-contact, --layout-out, and --offer-out require --check-layout")
        extra = {"firmware_root": args.firmware_root} if args.firmware_root is not None else {}
        if args.verify is not None:
            doc = verify_manifest(root, audit._parse_cli_path(args.verify, "verify"), archives=archives, **extra)
        else:
            out = audit._parse_cli_path(args.out, "out_path") if args.out is not None else None
            doc = generate_manifest(root, out_path=out, archives=archives, **extra)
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
