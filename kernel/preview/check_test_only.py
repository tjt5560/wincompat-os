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
import os
import struct
import subprocess
import sys
import tempfile

TEST_ONLY_LABEL = "WCOS-TEST-ONLY"   # build-image.sh must give the desktop image's root filesystem this label
ROOT_PARTITION = "root-x86-64"
MIB = 1 << 20


class Unreadable(Exception):
    pass


def read_mib(path, start, count):
    """`count` MiB of guest disk content from MiB `start`, for raw or qcow2 images."""
    with open(path, "rb") as f:
        if f.read(4) != b"QFI\xfb":
            f.seek(start * MIB)
            return f.read(count * MIB)
    with tempfile.TemporaryDirectory() as t:   # qemu-img can't write to a pipe; its count includes the skipped part
        out = os.path.join(t, "part.raw")
        try:
            r = subprocess.run(["qemu-img", "dd", "-f", "qcow2", "-O", "raw", f"bs={MIB}", f"skip={start}",
                                f"count={start + count}", f"if={path}", f"of={out}"], capture_output=True, text=True)
        except FileNotFoundError:
            raise Unreadable("qemu-img is needed to read a qcow2 image") from None
        if r.returncode:
            raise Unreadable(r.stderr.strip())
        with open(out, "rb") as f:
            return f.read(count * MIB)


def root_label(path):
    """Label of the root filesystem, or None if the image has no GPT."""
    head = read_mib(path, 0, 1)
    if head[512:520] != b"EFI PART":
        return None
    lba, count, size = struct.unpack_from("<QII", head, 512 + 72)
    for i in range(count):
        e = head[lba * 512 + i * size:lba * 512 + (i + 1) * size]
        if len(e) == size and e[56:128].decode("utf-16-le", "replace").rstrip("\0") == ROOT_PARTITION:
            start = struct.unpack_from("<Q", e, 32)[0] * 512
            block = read_mib(path, start // MIB, 2)[start % MIB + 1024:][:1024]
            if len(block) < 136 or block[56:58] != b"\x53\xef":
                raise Unreadable("the root partition doesn't hold an ext4 filesystem")
            return block[120:136].rstrip(b"\0").decode("ascii", "replace")
    raise Unreadable(f"no {ROOT_PARTITION} partition")


def main(argv):
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    rc = 0
    for path in argv:
        try:
            label = root_label(path)
        except (OSError, Unreadable, struct.error) as e:
            print(f"error: can't tell whether {path} is a test-only image: {e}", file=sys.stderr)
            rc = max(rc, 2)
            continue
        if label == TEST_ONLY_LABEL:
            print(f"error: {path} is a test-only image (it signs in without a password); refusing", file=sys.stderr)
            rc = max(rc, 1)
        elif label is None:
            print(f"note: {path} has no GPT, so it isn't a bootable WCOS image")
        else:
            print(f"ok: {path} isn't marked test-only")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
