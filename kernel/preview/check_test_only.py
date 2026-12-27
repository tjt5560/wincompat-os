#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Refuse to package or publish an image that is marked as test-only.

The desktop image signs in without a password, so it must never go into a preview or release
(docs/design-notes/DN-0002-desktop-image.md). The mark is the label of its root filesystem, so renaming
the file or converting it to qcow2 doesn't remove it. Reads the image only; no root, no mount.

Usage: check_test_only.py IMAGE [...]
Exit 0 not marked, 1 marked test-only, 2 the image couldn't be read or understood (also a refusal).

A file without a GPT partition table can't boot as one of our images. It passes, with a note, so the
packaging tests can use small stand-ins.
"""
import errno
import os
import pathlib
import re
import stat
import struct
import subprocess
import sys
import tempfile

TEST_ONLY_LABEL = "WCOS-TEST-ONLY"   # build-image.sh must give the desktop image's root filesystem this label
ROOT_PARTITION = "root-x86-64"
MIB = 1 << 20


class Unreadable(Exception):
    pass


FORBIDDEN_PREFIXES = ("/dev", "/proc", "/sys")
MAX_READ_MIB = 16
MAX_START_MIB = 1 << 20  # 1 TiB upper bound on guest disk offset
MAX_GPT_ENTRIES = 1024
MIN_GPT_ENTRY_SIZE = 128
MAX_GPT_ENTRY_SIZE = 4096
USER_PATH_PII_RE = re.compile(
    r"""([/\\](?:home|Users|run[/\\]media|media|mnt)[/\\]|[A-Za-z]:[/\\]+Users[/\\]+)[^/\\\s'"\,;]+|(?:(?<=file://localhost)|(?<![A-Za-z0-9_]))[/\\]root(?:[/\\][^/\\\s'"\,;]*|(?![A-Za-z0-9_-]))""",
    re.IGNORECASE,
)
_FAT_CHMOD_ERRNOS = frozenset(
    e
    for e in (
        errno.EPERM,
        errno.EOPNOTSUPP,
        getattr(errno, "ENOTSUP", errno.EOPNOTSUPP),
        errno.ENOSYS,
        errno.EINVAL,
    )
    if e is not None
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


def _scrub_path(text):
    raw = str(text)
    cleaned = None
    if "%" in raw or "&" in raw:
        dec = _decode_pct_ascii(raw)
        if dec != raw:
            dec_out = USER_PATH_PII_RE.sub("/<user-dir>", dec)
            if dec_out != dec:
                cleaned = dec_out
    if cleaned is None:
        cleaned = USER_PATH_PII_RE.sub("/<user-dir>", raw)
    return "".join(ch if (ord(ch) >= 0x20 and ord(ch) != 0x7F) else " " for ch in cleaned)


def _best_effort_chmod(path, mode):
    try:
        os.chmod(path, mode)
    except OSError as exc:
        if exc.errno not in _FAT_CHMOD_ERRNOS:
            raise


def _assert_safe_path(path):
    raw = str(path)
    if not raw.strip() or "\x00" in raw:
        raise Unreadable("empty or NUL image path refused")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise Unreadable("control character in image path refused")
    p = pathlib.Path(raw)
    if ".." in p.parts or ".." in raw.replace("\\", "/").split("/"):
        raise Unreadable(f"path traversal refused: {_scrub_path(raw)}")
    if p.is_symlink():
        raise Unreadable(f"symlink refused: {_scrub_path(raw)}")
    try:
        lst = os.lstat(raw)
    except OSError:
        lst = None
    if lst is not None and (stat.S_ISFIFO(lst.st_mode) or stat.S_ISSOCK(lst.st_mode) or stat.S_ISCHR(lst.st_mode) or stat.S_ISBLK(lst.st_mode)):
        raise Unreadable(f"special file refused: {_scrub_path(raw)}")
    for ancestor in p.parents:
        if ancestor == pathlib.Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise Unreadable(f"symlinked ancestor refused: {_scrub_path(ancestor)}")
        if ancestor.exists() and not ancestor.is_dir():
            raise Unreadable(f"non-directory ancestor refused: {_scrub_path(ancestor)}")
    for candidate in (raw, raw.replace("\\", "/"), os.path.normpath(raw), str(p.resolve(strict=False))):
        norm = "/" + candidate.lstrip("/") if candidate.startswith("/") else candidate
        for forbidden in FORBIDDEN_PREFIXES:
            if norm == forbidden or norm.startswith(forbidden + "/"):
                raise Unreadable(f"system path refused: {_scrub_path(raw)}")


def read_mib(path, start, count):
    """`count` MiB of guest disk content from MiB `start`, for raw or qcow2 images."""
    if isinstance(start, bool) or isinstance(count, bool) or not isinstance(start, int) or not isinstance(count, int):
        raise Unreadable(f"invalid read window types: start={start!r} count={count!r}")
    if start < 0 or start > MAX_START_MIB or count <= 0 or count > MAX_READ_MIB:
        raise Unreadable(f"invalid read window: start={start} count={count}")
    _assert_safe_path(path)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Unreadable(f"not a regular file: {_scrub_path(path)}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise Unreadable(f"unreadable file permissions: {_scrub_path(path)}")
        with os.fdopen(fd, "rb") as f:
            fd = -1
            if f.read(4) != b"QFI\xfb":
                f.seek(start * MIB)
                return f.read(count * MIB)
    finally:
        if fd >= 0:
            os.close(fd)
    with tempfile.TemporaryDirectory() as t:   # qemu-img can't write to a pipe; its count includes the skipped part
        _best_effort_chmod(t, 0o700)
        out = os.path.join(t, "part.raw")
        try:
            r = subprocess.run(["qemu-img", "dd", "-f", "qcow2", "-O", "raw", f"bs={MIB}", f"skip={start}",
                                f"count={start + count}", f"if={path}", f"of={out}"],
                               capture_output=True, text=True, timeout=60)
        except FileNotFoundError:
            raise Unreadable("qemu-img is needed to read a qcow2 image") from None
        except subprocess.TimeoutExpired:
            raise Unreadable("qemu-img timed out while reading qcow2 slice") from None
        if r.returncode:
            raise Unreadable(_scrub_path(r.stderr.strip())[:512])
        out_fd = os.open(out, flags)
        try:
            if not stat.S_ISREG(os.fstat(out_fd).st_mode):
                raise Unreadable("extracted qcow2 slice is not a regular file")
            with os.fdopen(out_fd, "rb") as f:
                out_fd = -1
                return f.read(count * MIB)
        finally:
            if out_fd >= 0:
                os.close(out_fd)


def root_label(path):
    """Label of the root filesystem, or None if the image has no GPT."""
    head = read_mib(path, 0, 1)
    if head[512:520] != b"EFI PART":
        return None
    if len(head) < 512 + 92:
        raise Unreadable("truncated GPT header")
    lba, count, size = struct.unpack_from("<QII", head, 512 + 72)
    if lba < 2 or count == 0 or count > MAX_GPT_ENTRIES or size < MIN_GPT_ENTRY_SIZE or size > MAX_GPT_ENTRY_SIZE:
        raise Unreadable(f"invalid GPT table geometry: lba={lba} count={count} size={size}")
    table_off = lba * 512
    if table_off + count * size > len(head):
        raise Unreadable("GPT partition table exceeds 1 MiB header window")
    for i in range(count):
        e = head[table_off + i * size:table_off + (i + 1) * size]
        if len(e) == size and e[56:128].decode("utf-16-le", "replace").rstrip("\0") == ROOT_PARTITION:
            start_lba, end_lba = struct.unpack_from("<QQ", e, 32)
            if start_lba == 0 or start_lba > (MAX_START_MIB * MIB) // 512 or (end_lba != 0 and end_lba < start_lba):
                raise Unreadable(f"invalid root partition LBA range: start={start_lba} end={end_lba}")
            start = start_lba * 512
            block = read_mib(path, start // MIB, 2)[start % MIB + 1024:][:1024]
            if len(block) < 136 or block[56:58] != b"\x53\xef":
                raise Unreadable("the root partition doesn't hold an ext4 filesystem")
            return block[120:136].rstrip(b"\0").decode("ascii", "replace")
    raise Unreadable(f"no {ROOT_PARTITION} partition")


def main(argv):
    os.umask(0o077)
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    rc = 0
    for path in argv:
        try:
            label = root_label(path)
        except (OSError, Unreadable, struct.error) as e:
            print(f"error: can't tell whether {_scrub_path(path)} is a test-only image: {_scrub_path(e)}", file=sys.stderr)
            rc = max(rc, 2)
            continue
        if label == TEST_ONLY_LABEL:
            print(f"error: {_scrub_path(path)} is a test-only image (it signs in without a password); refusing", file=sys.stderr)
            rc = max(rc, 1)
        elif label is None:
            print(f"note: {path} has no GPT, so it isn't a bootable WCOS image")
        else:
            print(f"ok: {path} isn't marked test-only")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
