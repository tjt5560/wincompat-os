#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""M2 fuzz target for the offline signed definition bundle unpacker/verifier."""
import io
import os
import shutil
import tarfile
import tempfile
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import definitions as defs
import defs_fixtures as fx
import fuzz_common
import offline_bundle as ob

HAVE_CRYPTO = defs._backend_name() == "cryptography"


def _make_tar_gz(entries) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for spec in entries:
            ti = tarfile.TarInfo(name=spec["name"])
            ti.type = spec.get("type", tarfile.REGTYPE)
            if "linkname" in spec:
                ti.linkname = spec["linkname"]
            body = spec.get("data", b"")
            ti.size = len(body) if ti.type == tarfile.REGTYPE else 0
            tf.addfile(ti, io.BytesIO(body) if ti.type == tarfile.REGTYPE else None)
    return buf.getvalue()


def _build_seeds(work_dir: str, keys_dir: str):
    key = fx.TestKey(use_openssl=not HAVE_CRYPTO)
    key.write_pub(keys_dir)
    src = os.path.join(work_dir, "seed_src")
    fx.make_set(src, key, sequence=1, version="2026.12.18-1", created=fx.T0 - 60, expires=fx.T0 + 86400)
    valid_path = os.path.join(work_dir, "valid.wcosdefs.tar.gz")
    ob.pack_bundle(src, valid_path, keys_dir=keys_dir)
    valid_bytes = open(valid_path, "rb").read()
    key.cleanup()
    return [
        valid_bytes,
        _make_tar_gz([{"name": "../escape.txt", "data": b"nope"}]),
        _make_tar_gz([{"name": "/etc/passwd", "data": b"nope"}]),
        _make_tar_gz([{"name": "manifest.json", "type": tarfile.SYMTYPE, "linkname": "/etc/passwd"}]),
        _make_tar_gz([{"name": "manifest.json", "type": tarfile.LNKTYPE, "linkname": "rules/a.yar"}]),
        _make_tar_gz([{"name": "rules/fifo", "type": tarfile.FIFOTYPE}]),
        _make_tar_gz([{"name": "manifest.json", "data": b"{}"}, {"name": "manifest.json", "data": b"{}"}]),
        b"\x1f\x8b\x08\x00\x00\x00\x00\x00corrupt-gzip",
        b"not-a-tarball-at-all\x00\xff",
    ]


def main() -> int:
    work = tempfile.mkdtemp(prefix="wcos-fuzz-bundle-")
    try:
        keys_dir = os.path.join(work, "keys")
        seeds = _build_seeds(work, keys_dir)
        bundle_path = os.path.join(work, "cand.tar.gz")
        dest_dir = os.path.join(work, "out")
        max_uncompressed = 256 * 1024
        max_files = 32

        def fuzz_one(data: bytes) -> None:
            # 1) Member path validator: must either return safe relative path or raise BundleError.
            raw_name = data[:128].decode("utf-8", "replace")
            try:
                norm = ob._validate_member_path(raw_name, is_dir=bool(data and (data[0] & 1)))
            except ob.BundleError:
                pass
            else:
                assert not os.path.isabs(norm), f"absolute path escaped: {norm!r}"
                assert ".." not in norm.split("/"), f"traversal escaped: {norm!r}"
                assert "\x00" not in norm and "\\" not in norm

            # 2) Safe tarball extraction: must never raise anything outside DefinitionsError/BundleError.
            if os.path.exists(dest_dir):
                shutil.rmtree(dest_dir)
            os.makedirs(dest_dir, mode=0o700)
            with open(bundle_path, "wb") as fh:
                fh.write(data)
            try:
                extracted = ob.extract_bundle_safe(
                    bundle_path,
                    dest_dir,
                    max_bundle_bytes=128 * 1024,
                    max_total_bytes=max_uncompressed,
                    max_members=max_files,
                )
            except defs.DefinitionsError:
                return

            # Post-extraction confinement invariants.
            real_dest = os.path.realpath(dest_dir)
            total_bytes = 0
            file_count = 0
            for root, dirs, files in os.walk(dest_dir, followlinks=False):
                for name in dirs + files:
                    full = os.path.join(root, name)
                    assert not os.path.islink(full), f"symlink extracted: {full}"
                    rp = os.path.realpath(full)
                    assert rp == real_dest or rp.startswith(real_dest + os.sep), f"path escaped root: {rp}"
                for fname in files:
                    file_count += 1
                    total_bytes += os.lstat(os.path.join(root, fname)).st_size
            assert file_count <= max_files, f"too many files extracted: {file_count}"
            assert total_bytes <= max_uncompressed, f"too many bytes extracted: {total_bytes}"
            assert isinstance(extracted, dict)

            # 3) Full verify_bundle on anything that extracted cleanly must never crash.
            try:
                ob.verify_bundle(bundle_path, keys_dir, now_fn=lambda: fx.T0)
            except defs.DefinitionsError:
                pass

        return fuzz_common.run(
            "fuzz_offline_bundle",
            fuzz_one,
            seeds,
            description="Fuzz offline signed definition bundle unpacker and verifier",
            default_iterations=800,
            default_max_seconds=15.0,
        )
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
