#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Read-only, host-only firmware redistribution review prepared from a staged root."""
from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

sys.dont_write_bytecode = True

FW = "usr/lib/firmware"
LIC = "usr/share/licenses/wcos-firmware"
MANIFEST = LIC + "/FIRMWARE_MANIFEST.json"
SCHEMA = "wcos-firmware-bundle-v1"
REQUIRED = ("gpu", "wifi", "bluetooth", "sof_audio")
ALLOWED = REQUIRED + ("ethernet",)
MAX_FILE = 256 * 1024 * 1024
MAX_DOC = 16 * 1024 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}")
PRIVATE = re.compile(
    r"""(?i)([/\\](?:home|Users|run[/\\]media|media|mnt)[/\\]|[A-Za-z]:[/\\]+Users[/\\]+)[^/\s'"\\,;]+|(?<![A-Za-z0-9_])/root(?:[/\\][^/\s'"\\,;]*|(?![A-Za-z0-9_-]))"""
)
FW_SUFFIXES = (".zst", ".xz", ".bin", ".ucode", ".sfi", ".ri", ".fw", ".tplg")


class AuditError(Exception):
    def __init__(self, code, path="", message=""):
        super().__init__(message or code)
        self.code = code
        self.path = path
        self.message = message or code


def redact(value):
    if isinstance(value, str):
        return PRIVATE.sub("[REDACTED]", value)
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, dict):
        return {redact(k): redact(v) for k, v in value.items()}
    return value


def relative(value):
    if not isinstance(value, str) or not value.strip():
        raise AuditError("unsafe_path", "", "manifest path must be a non-empty relative path")
    candidates = [value]
    decoded = value
    for _ in range(4):
        nxt = re.sub(r"%([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), decoded)
        if nxt == decoded:
            break
        decoded = nxt
        candidates.append(decoded)
    for candidate in candidates:
        parts = candidate.split("/")
        if (candidate.startswith("/") or re.match(r"^[A-Za-z]:", candidate)
                or "\\" in candidate
                or any(ord(c) < 32 or ord(c) == 127 for c in candidate)
                or any(p in (".", "..") for p in parts)):
            raise AuditError("unsafe_path", value, "unsafe path in firmware manifest")
    if any(p == "" for p in value.split("/")):
        raise AuditError("unsafe_path", value, "empty component in firmware manifest path")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise AuditError("unsafe_path", "", "manifest path is not valid UTF-8") from None
    return value


def strict_json(data):
    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                raise ValueError("duplicate key")
            out[key] = value
        return out

    def constant(_):
        raise ValueError("non-finite number")

    return json.loads(data.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)


class Tree:
    def __init__(self, raw):
        if (not raw or not raw.strip() or "\\" in raw
                or any(ord(c) < 32 or ord(c) == 127 for c in raw)
                or ".." in raw.split("/")):
            raise AuditError("invalid_root", "", "invalid staged root")
        root = Path(os.path.abspath(raw))
        if root == Path("/"):
            raise AuditError("invalid_root", "", "the live root filesystem is refused")
        for prefix in ("/dev", "/proc", "/sys"):
            if str(root) == prefix or str(root).startswith(prefix + "/"):
                raise AuditError("invalid_root", "", "system directory is refused as a staged root")
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open("/", flags)
        try:
            for part in root.parts[1:]:
                try:
                    st = os.stat(part, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    raise AuditError("invalid_root", "", "staged root does not exist") from None
                if stat.S_ISLNK(st.st_mode):
                    raise AuditError("symlink", "", "symlink in staged root path is refused")
                if not stat.S_ISDIR(st.st_mode):
                    raise AuditError("invalid_root", "", "staged root is not a directory")
                nxt = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = nxt
        except BaseException:
            os.close(fd)
            raise
        self.fd = fd

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def open(self, rel, directory=False):
        fd = os.dup(self.fd)
        walked = []
        try:
            parts = rel.split("/")
            for i, part in enumerate(parts):
                walked.append(part)
                current = "/".join(walked)
                want_dir = directory or i < len(parts) - 1
                try:
                    st = os.stat(part, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    raise AuditError("missing_file", current, "file or directory is missing") from None
                if stat.S_ISLNK(st.st_mode):
                    raise AuditError("symlink", current, "symlink is refused")
                if want_dir and not stat.S_ISDIR(st.st_mode):
                    raise AuditError("invalid_file", current, "expected a directory")
                if not want_dir and not stat.S_ISREG(st.st_mode):
                    raise AuditError("invalid_file", current, "expected a regular file")
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
                if want_dir:
                    flags |= os.O_DIRECTORY
                try:
                    nxt = os.open(part, flags, dir_fd=fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        try:
                            linked = stat.S_ISLNK(os.stat(part, dir_fd=fd, follow_symlinks=False).st_mode)
                        except OSError:
                            linked = False
                        if linked:
                            raise AuditError("symlink", current, "symlink is refused") from None
                    raise
                os.close(fd)
                fd = nxt
            return fd
        except BaseException:
            os.close(fd)
            raise

    def read(self, rel, limit=MAX_FILE, collect=False):
        fd = self.open(rel)
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise AuditError("invalid_file", rel, "expected a regular file")
            if not st.st_mode & 0o444:
                raise AuditError("invalid_file", rel, "file is unreadable")
            if st.st_size > limit:
                raise AuditError("invalid_file", rel, "file exceeds size limit")
            digest = hashlib.sha256()
            chunks = []
            size = 0
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                size += len(chunk)
                if size > limit:
                    raise AuditError("invalid_file", rel, "file exceeds size limit")
                digest.update(chunk)
                if collect:
                    chunks.append(chunk)
            return {"path": rel, "sha256": digest.hexdigest(), "size": size}, b"".join(chunks)

    def walk(self, rel, record):
        found = []

        def visit(fd, current, depth):
            if depth > 100:
                record(AuditError("invalid_file", current, "directory nesting is too deep"))
                return
            with os.scandir(fd) as it:
                names = sorted(e.name for e in it)
            for name in names:
                child = current + "/" + name
                try:
                    st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    if stat.S_ISLNK(st.st_mode):
                        record(AuditError("symlink", child, "symlink is refused"))
                    elif stat.S_ISDIR(st.st_mode):
                        sub = self.open(child, directory=True)
                        try:
                            visit(sub, child, depth + 1)
                        finally:
                            os.close(sub)
                    elif stat.S_ISREG(st.st_mode):
                        found.append(child)
                    else:
                        record(AuditError("invalid_file", child, "special file is refused"))
                except AuditError as exc:
                    record(exc)
                except OSError:
                    record(AuditError("io_error", child, "cannot inspect staged path"))

        try:
            fd = self.open(rel, directory=True)
        except AuditError as exc:
            record(exc)
            return found
        except OSError:
            record(AuditError("io_error", rel, "cannot inspect staged directory"))
            return found
        try:
            visit(fd, rel, 0)
        except OSError:
            record(AuditError("io_error", rel, "cannot inspect staged directory"))
        finally:
            os.close(fd)
        return found


def load_build_manifest(raw):
    if (not isinstance(raw, str) or not raw.strip() or "\\" in raw
            or any(ord(c) < 32 or ord(c) == 127 for c in raw)
            or ".." in raw.split("/") or raw.endswith("/")):
        raise AuditError("invalid_build_manifest", "", "invalid build manifest path")
    path = Path(os.path.abspath(raw))
    if path == Path("/"):
        raise AuditError("invalid_build_manifest", "", "invalid build manifest path")
    if path.parent == Path("/"):
        parent = Tree.__new__(Tree)
        parent.fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    else:
        parent = Tree(str(path.parent))
    try:
        info, data = parent.read(path.name, MAX_DOC, collect=True)
    finally:
        parent.close()
    return info, strict_json(data)


def cross_check(raw, report, build_manifest, declared):
    check = {"result": "fail", "sha256": None, "recorded_count": 0, "matched_count": 0}
    report["build_manifest"] = check
    issues = report["issues"]
    failed = []

    def fail(code, path, message):
        item = {"code": code, "path": path, "message": message}
        if item not in issues:
            issues.append(item)
        failed.append(True)
        check["result"] = "fail"

    try:
        info, doc = load_build_manifest(build_manifest)
        if not isinstance(doc, dict):
            raise ValueError("build manifest is not an object")
    except AuditError as exc:
        code = "symlink" if exc.code == "symlink" else "invalid_build_manifest"
        fail(code, "", "cannot read build manifest: " + exc.message)
        return
    except (OSError, ValueError, UnicodeError, RecursionError):
        fail("invalid_build_manifest", "", "build manifest is missing, unreadable, or invalid")
        return

    check["sha256"] = info["sha256"]
    section = doc.get("firmware")
    if section is None or section == {} or (
            isinstance(section, dict) and "files" in section and section["files"] == {}):
        fail("missing_build_firmware", "", "build manifest has no firmware records")
        return
    if (not isinstance(section, dict) or set(section) != {"version", "files"}
            or type(section.get("version")) is not int or section["version"] != 1
            or not isinstance(section.get("files"), dict)):
        fail("invalid_build_firmware", "", "build manifest firmware records are invalid or unsupported")
        return

    files = section["files"]
    check["recorded_count"] = len(files)
    if "/" + MANIFEST not in files:
        fail("missing_build_firmware", MANIFEST, "build manifest does not record FIRMWARE_MANIFEST.json")

    previous = {}
    entries = [report["manifest"], report["whence"]]
    for item in report["firmware"]:
        entries.extend((item, item.get("license"), item.get("whence")))
    entries.extend(report["unlisted_firmware"])
    entries.extend(report["unlisted_license_files"])
    for entry in entries:
        if isinstance(entry, dict) and entry.get("path"):
            previous[entry["path"]] = entry

    try:
        tree = Tree(raw)
    except (AuditError, OSError, ValueError):
        fail("invalid_root", "", "cannot open staged root")
        return
    try:
        recorded = set()
        for guest in sorted(files):
            rec = files[guest]
            try:
                prefix = next((p for p in ("/" + FW, "/" + LIC) if guest.startswith(p + "/")), None)
                if prefix is None:
                    raise AuditError("unsafe_path", guest, "unexpected path in build manifest firmware records")
                relative(guest[len(prefix) + 1:])
            except AuditError:
                fail("unsafe_path", guest, "unsafe or unexpected path in build manifest firmware records")
                continue
            rel = guest[1:]
            recorded.add(rel)
            if (not isinstance(rec, dict) or set(rec) != {"sha256", "size_bytes"}
                    or not isinstance(rec.get("sha256"), str) or not SHA256.fullmatch(rec["sha256"])
                    or type(rec.get("size_bytes")) is not int or rec["size_bytes"] < 0):
                fail("invalid_build_firmware", rel, "invalid firmware record in build manifest")
                continue
            ok = True
            if rel not in declared:
                fail("build_extra_record", rel, "build manifest records a file not declared by FIRMWARE_MANIFEST.json")
                ok = False
            try:
                actual, _ = tree.read(rel)
            except AuditError as exc:
                code = "build_missing_file" if exc.code == "missing_file" else exc.code
                fail(code, rel, "cannot read file recorded by build manifest: " + exc.message)
                continue
            except OSError:
                fail("io_error", rel, "cannot read file recorded by build manifest")
                continue
            if actual["sha256"] != rec["sha256"]:
                fail("build_hash_mismatch", rel, "file SHA-256 does not match the build manifest")
                ok = False
            if actual["size"] != rec["size_bytes"]:
                fail("build_size_mismatch", rel, "file size does not match the build manifest")
                ok = False
            earlier = previous.get(rel)
            if earlier is not None and earlier.get("sha256") is not None and (
                    earlier["sha256"] != actual["sha256"] or earlier.get("size") != actual["size"]):
                fail("build_changed_file", rel, "file changed during the firmware audit")
                ok = False
            if ok:
                check["matched_count"] += 1

        for rel in sorted(declared - recorded):
            fail("build_missing_record", rel, "staged firmware inventory file is not recorded by the build manifest")
        extras = {item["path"] for item in report["unlisted_firmware"] + report["unlisted_license_files"]}
        for rel in sorted(extras - declared):
            fail("build_extra_file", rel, "staged file is extra to the declared firmware inventory")
    finally:
        tree.close()

    if not failed:
        check["result"] = "pass"


def audit(raw, build_manifest=None):
    issues = []

    def record(exc):
        item = {"code": exc.code, "path": exc.path, "message": exc.message}
        if item not in issues:
            issues.append(item)

    report = {
        "result": "fail",
        "host_only": True,
        "review_status": "pending_human_review",
        "redistribution_approved": False,
        "manifest": None,
        "upstream_tag": None,
        "whence": None,
        "firmware": [],
        "unlisted_firmware": [],
        "unlisted_license_files": [],
        "issues": issues,
    }
    try:
        tree = Tree(raw)
    except (AuditError, OSError, ValueError) as exc:
        record(exc if isinstance(exc, AuditError) else AuditError("invalid_root", "", "cannot open staged root"))
        report["result"] = "error"
        if build_manifest is not None:
            report["build_manifest"] = {"result": "fail", "sha256": None, "recorded_count": 0, "matched_count": 0}
        return redact(report)

    declared_fw = set()
    declared_docs = {MANIFEST}
    docs = {}

    def document(value, kind):
        try:
            rel = relative(value)
        except AuditError as exc:
            if value is None or value == "":
                record(AuditError("missing_" + kind, MANIFEST, f"manifest does not name a {kind} file"))
            else:
                record(exc)
            return None
        path = LIC + "/" + rel
        declared_docs.add(path)
        if rel == "FIRMWARE_MANIFEST.json" or rel.split("/")[:2] == ["lib", "firmware"]:
            record(AuditError("invalid_" + kind, path, f"invalid {kind} file"))
            return {"path": path, "sha256": None, "size": None}
        if path in docs:
            info, error = docs[path]
            if error is not None:
                record(error)
            return info
        error = None
        info = {"path": path, "sha256": None, "size": None}
        try:
            info, data = tree.read(path, MAX_DOC, collect=True)
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                raise AuditError("invalid_" + kind, path, f"{kind} file is not UTF-8 text") from None
            if not text.strip():
                raise AuditError("empty_" + kind, path, f"{kind} file is empty")
            if "\x00" in text:
                raise AuditError("invalid_" + kind, path, f"{kind} file contains invalid text")
        except AuditError as exc:
            error = exc
            if exc.code == "missing_file":
                error = AuditError("missing_" + kind, exc.path, f"{kind} file is missing")
            record(error)
        except OSError:
            error = AuditError("io_error", path, f"cannot read {kind} file")
            record(error)
        docs[path] = (info, error)
        return info

    try:
        manifest = None
        try:
            info, data = tree.read(MANIFEST, MAX_DOC, collect=True)
            report["manifest"] = info
            manifest = strict_json(data)
            if not isinstance(manifest, dict):
                raise ValueError("manifest is not an object")
            if manifest.get("schema") != SCHEMA:
                raise ValueError("unsupported schema")
        except AuditError as exc:
            record(exc)
            manifest = None
        except (ValueError, UnicodeError, RecursionError):
            record(AuditError("invalid_manifest", MANIFEST, "firmware manifest is invalid or unsupported"))
            manifest = None
        except OSError:
            record(AuditError("io_error", MANIFEST, "cannot read firmware manifest"))
            manifest = None

        if manifest is not None:
            tag = manifest.get("upstream_tag")
            if isinstance(tag, str) and tag.strip():
                report["upstream_tag"] = tag
            else:
                record(AuditError("invalid_manifest", MANIFEST, "firmware manifest has no upstream tag"))
            whence_value = manifest.get("whence_file")
            report["whence"] = document(whence_value, "whence")
            categories = manifest.get("categories")
            if not isinstance(categories, dict):
                record(AuditError("invalid_manifest", MANIFEST, "firmware manifest categories are invalid"))
                categories = {}
            for cat in REQUIRED:
                if cat not in categories:
                    record(AuditError("invalid_manifest", MANIFEST, f"required firmware category {cat} is missing"))
            for cat, entries in categories.items():
                if cat not in ALLOWED:
                    record(AuditError("invalid_manifest", MANIFEST, "firmware manifest has an unknown category"))
                if not isinstance(entries, list) or not entries:
                    record(AuditError("invalid_manifest", MANIFEST, "firmware category must be a non-empty list"))
                    continue
                for entry in entries:
                    if not isinstance(entry, dict):
                        record(AuditError("invalid_manifest", MANIFEST, "firmware entry is not an object"))
                        continue
                    item = {
                        "path": None,
                        "category": cat,
                        "sha256": None,
                        "expected_sha256": None,
                        "size": None,
                        "redistributable": entry.get("redistributable") is True,
                        "license": None,
                        "whence": report["whence"],
                    }
                    report["firmware"].append(item)
                    try:
                        rel = relative(entry.get("path"))
                        path = FW + "/" + rel
                        item["path"] = path
                        if path in declared_fw:
                            record(AuditError("duplicate_entry", path, "firmware file is listed more than once"))
                        declared_fw.add(path)
                        if not rel.endswith(".zst"):
                            record(AuditError("invalid_firmware", path, "firmware file is not a .zst file"))
                        expected = entry.get("sha256")
                        if isinstance(expected, str) and SHA256.fullmatch(expected):
                            item["expected_sha256"] = expected
                        else:
                            record(AuditError("invalid_hash", path, "firmware manifest has no valid SHA-256"))
                        try:
                            info, _ = tree.read(path)
                            item["sha256"] = info["sha256"]
                            item["size"] = info["size"]
                            if info["size"] == 0:
                                record(AuditError("empty_firmware", path, "firmware file is empty"))
                            if item["expected_sha256"] is not None and info["sha256"] != item["expected_sha256"]:
                                record(AuditError("hash_mismatch", path, "firmware SHA-256 does not match the manifest"))
                        except AuditError as exc:
                            record(exc)
                        except OSError:
                            record(AuditError("io_error", path, "cannot read firmware file"))
                    except AuditError as exc:
                        record(exc)

                    if not item["redistributable"]:
                        record(AuditError("not_redistributable", item["path"] or MANIFEST,
                                          "firmware entry is not marked redistributable"))
                    license_value = entry.get("license_file")
                    if license_value is not None and license_value == whence_value:
                        record(AuditError("invalid_license", item["path"] or MANIFEST,
                                          "WHENCE cannot also serve as the license file"))
                    item["license"] = document(license_value, "license")

        firmware_files = tree.walk(FW, record)

        # A standard merged-/usr /lib link points at the directory already scanned.
        legacy = False
        try:
            st = os.stat("lib", dir_fd=tree.fd, follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                if os.readlink("lib", dir_fd=tree.fd) not in ("usr/lib", "/usr/lib"):
                    record(AuditError("symlink", "lib", "unexpected /lib symlink is refused"))
            elif stat.S_ISDIR(st.st_mode):
                try:
                    os.stat("lib/firmware", dir_fd=tree.fd, follow_symlinks=False)
                    legacy = True
                except FileNotFoundError:
                    pass
        except FileNotFoundError:
            pass
        except OSError:
            record(AuditError("io_error", "lib", "cannot inspect legacy firmware directory"))
        if legacy:
            firmware_files.extend(tree.walk("lib/firmware", record))

        license_files = tree.walk(LIC, record)

        def unlisted(path):
            item = {"path": path, "sha256": None, "size": None, "status": "needs_review"}
            try:
                info, _ = tree.read(path)
                item.update(info)
            except AuditError as exc:
                record(exc)
            except OSError:
                record(AuditError("io_error", path, "cannot read unlisted file"))
            return item

        for path in sorted(firmware_files):
            if path not in declared_fw:
                report["unlisted_firmware"].append(unlisted(path))
        for path in sorted(license_files):
            if path not in declared_docs:
                item = unlisted(path)
                if path.lower().endswith(FW_SUFFIXES):
                    report["unlisted_firmware"].append(item)
                else:
                    report["unlisted_license_files"].append(item)
        report["unlisted_firmware"].sort(key=lambda item: item["path"])
    finally:
        tree.close()

    if build_manifest is not None:
        cross_check(raw, report, build_manifest, declared_fw | declared_docs)
    if issues:
        report["result"] = "fail"
    elif report["unlisted_firmware"] or report["unlisted_license_files"]:
        report["result"] = "needs_review"
    else:
        report["result"] = "pass"
    return redact(report)


def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", help="staged root to inspect without changing it")
    parser.add_argument("--build-manifest", metavar="PATH",
                        help="cross-check the inventory against firmware records in this build manifest")
    args = parser.parse_args(argv)
    report = audit(args.root, args.build_manifest)
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    return {"pass": 0, "needs_review": 0, "fail": 1, "error": 2}[report["result"]]


if __name__ == "__main__":
    raise SystemExit(main())
