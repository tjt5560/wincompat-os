#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 5 end-to-end security chain verifier & sign-off receipt."""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROTO_DIR = os.path.dirname(TESTS_DIR)
for p in (PROTO_DIR, TESTS_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import definitions as defs
import defs_fixtures as fx
import installer_image_verify as iiv
import installer_security_gate as gate
import live_usb_trust as lut
import phase5_security_verify as p5v

NETWORK_MODULES = frozenset({
    "socket", "http", "urllib", "ftplib", "smtplib", "imaplib", "poplib",
    "xmlrpc", "ssl", "asyncio", "requests", "httpx", "aiohttp", "websocket",
})


def _open_fd_count() -> int:
    return len(os.listdir("/proc/self/fd"))


class Phase5SecurityVerifyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="wcos-p5-sec-test-")
        self.root = self.tmp.name
        self.keys_dir = os.path.join(self.root, "keys")
        os.makedirs(self.keys_dir, exist_ok=True)
        self.key = fx.TestKey(use_openssl=True)
        self.addCleanup(self.key.cleanup)
        self.key.write_pub(self.keys_dir)
        self.keys = defs.load_keys(self.keys_dir)
        self.db_cert_sha = hashlib.sha256(b"wcos-test-p5-uefi-db").hexdigest()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _build_chain_fixtures(
        self,
        *,
        name: str = "chain",
        epoch_a: int = 10,
        epoch_b: int = 11,
        tamper_root_a: bool = False,
        tamper_usb_efi: bool = False,
    ) -> dict[str, str]:
        base = os.path.join(self.root, name)
        usb_root = os.path.join(base, "usb")
        bundle_a = os.path.join(base, "bundle-a")
        bundle_b = os.path.join(base, "bundle-b")
        os.makedirs(os.path.join(usb_root, "EFI", "BOOT"), exist_ok=True)
        os.makedirs(os.path.join(usb_root, "payload"), exist_ok=True)
        os.makedirs(bundle_a, exist_ok=True)
        os.makedirs(bundle_b, exist_ok=True)

        img_a = b"WCOS-SLOT-A-IMAGE-BYTES" * 128
        img_b = b"WCOS-SLOT-B-IMAGE-BYTES" * 128

        efi_path = os.path.join(usb_root, "EFI", "BOOT", "BOOTX64.EFI")
        with open(efi_path, "wb") as f:
            f.write(p5v._make_synthetic_pe32plus())
        with open(os.path.join(usb_root, "payload", "wcos-root.img"), "wb") as f:
            f.write(img_a)

        lut.build_signed_live_usb_manifest(
            usb_root,
            release_version="0.2.0-live",
            security_epoch=epoch_a,
            key_id=self.key.key_id,
            sign_fn=self.key.sign,
            db_cert_sha256=self.db_cert_sha,
            artifacts_spec=[
                {"role": "efi_bootloader", "rel_path": "EFI/BOOT/BOOTX64.EFI", "pe_signed": True},
                {"role": "installer_image", "rel_path": "payload/wcos-root.img", "pe_signed": False},
            ],
        )
        if tamper_usb_efi:
            with open(efi_path, "r+b") as f:
                f.seek(0x1D0)
                f.write(b"TAMPERED")

        with open(os.path.join(bundle_a, "wcos-root.img"), "wb") as f:
            f.write(img_a)
        with open(os.path.join(bundle_b, "wcos-root.img"), "wb") as f:
            f.write(img_b)

        iiv.build_signed_image_manifest(
            bundle_a, "wcos-root.img",
            image_version="0.2.0", key_id=self.key.key_id, sign_fn=self.key.sign, security_epoch=epoch_a,
        )
        iiv.build_signed_image_manifest(
            bundle_b, "wcos-root.img",
            image_version="0.2.1", key_id=self.key.key_id, sign_fn=self.key.sign, security_epoch=epoch_b,
        )

        installed_root_a = os.path.join(base, "installed-slot-a.img")
        with open(installed_root_a, "wb") as f:
            f.write((b"X" + img_a[1:]) if tamper_root_a else img_a)

        policy_path = os.path.join(base, "policy.json")
        with open(policy_path, "w", encoding="utf-8") as f:
            json.dump(gate.default_installer_security_policy(), f)

        return {
            "base": base,
            "usb_root": usb_root,
            "bundle_a": bundle_a,
            "bundle_b": bundle_b,
            "installed_root_a": installed_root_a,
            "policy_path": policy_path,
        }

    def test_end_to_end_chain_deterministic_and_secret_free(self) -> None:
        fx_paths = self._build_chain_fixtures(name="good-chain", epoch_a=10, epoch_b=11)
        pol = gate.default_installer_security_policy()
        rk_dir = os.path.join(fx_paths["base"], "rk")
        os.makedirs(rk_dir, exist_ok=True)
        rk_receipt = gate.export_recovery_key(rk_dir, key_bytes=bytes(range(16)))
        out1 = os.path.join(fx_paths["base"], "signoff-1.json")
        out2 = os.path.join(fx_paths["base"], "signoff-2.json")

        fd_before = _open_fd_count()
        r1 = p5v.verify_phase5_security_chain(
            usb_root=fx_paths["usb_root"],
            bundle_a_dir=fx_paths["bundle_a"],
            bundle_b_dir=fx_paths["bundle_b"],
            keys=self.keys,
            policy=pol,
            installed_root_a_path=fx_paths["installed_root_a"],
            recovery_key_fingerprint_sha256=rk_receipt["key_fingerprint_sha256"],
            usb_log_redaction_verified=True,
            out_receipt_path=out1,
        )
        r2 = p5v.verify_phase5_security_chain(
            usb_root=fx_paths["usb_root"],
            bundle_a_dir=fx_paths["bundle_a"],
            bundle_b_dir=fx_paths["bundle_b"],
            keys=self.keys,
            policy=pol,
            installed_root_a_path=fx_paths["installed_root_a"],
            recovery_key_fingerprint_sha256=rk_receipt["key_fingerprint_sha256"],
            usb_log_redaction_verified=True,
            out_receipt_path=out2,
        )
        self.assertEqual(_open_fd_count(), fd_before)

        # Receipts must be byte-identical and secret-free.
        self.assertEqual(r1, r2)
        with open(out1, "rb") as f1, open(out2, "rb") as f2:
            raw1, raw2 = f1.read(), f2.read()
        self.assertEqual(raw1, raw2)
        self.assertEqual(gate.audit_installer_log_no_secrets(raw1.decode("utf-8")), [])

        self.assertEqual(r1["schema"], p5v.SIGNOFF_RECEIPT_SCHEMA)
        self.assertEqual(r1["status"], "PASS")
        self.assertTrue(r1["zero_network_egress"])
        ab = r1["ab_chain"]
        self.assertEqual(ab["slot_a_epoch"], 10)
        self.assertEqual(ab["slot_b_epoch"], 11)
        self.assertEqual(ab["healthy_commit_active_slot"], "b")
        self.assertEqual(ab["healthy_commit_min_epoch"], 11)
        self.assertTrue(ab["downgrade_blocked"])
        self.assertEqual(ab["early_failure_rollback_slot"], "a")
        self.assertEqual(ab["early_failure_slot_b_state"], "bad")
        self.assertEqual(ab["early_failure_min_epoch"], 10)
        self.assertEqual(ab["exhausted_counter_rollback_slot"], "a")
        self.assertEqual(ab["exhausted_counter_slot_b_state"], "bad")
        self.assertEqual(ab["exhausted_counter_min_epoch"], 10)

    def test_fail_closed_rejections_across_chain(self) -> None:
        pol = gate.default_installer_security_policy()

        # 1. Tampered live-USB EFI fails closed at live_usb_handoff.
        bad_usb = self._build_chain_fixtures(name="bad-usb", tamper_usb_efi=True)
        with self.assertRaises(p5v.Phase5SecurityVerifyError) as ctx:
            p5v.verify_phase5_security_chain(
                usb_root=bad_usb["usb_root"],
                bundle_a_dir=bad_usb["bundle_a"],
                bundle_b_dir=bad_usb["bundle_b"],
                keys=self.keys,
                policy=pol,
                installed_root_a_path=bad_usb["installed_root_a"],
            )
        self.assertEqual(ctx.exception.stage, "live_usb_handoff")

        # 2. Tampered installed Slot A root fails closed at live_usb_handoff.
        bad_root = self._build_chain_fixtures(name="bad-root", tamper_root_a=True)
        with self.assertRaises(p5v.Phase5SecurityVerifyError) as ctx:
            p5v.verify_phase5_security_chain(
                usb_root=bad_root["usb_root"],
                bundle_a_dir=bad_root["bundle_a"],
                bundle_b_dir=bad_root["bundle_b"],
                keys=self.keys,
                policy=pol,
                installed_root_a_path=bad_root["installed_root_a"],
            )
        self.assertEqual(ctx.exception.stage, "live_usb_handoff")

        # 3. Downgrade Slot B (epoch_b < epoch_a) fails closed at slot_b_stage.
        bad_epoch = self._build_chain_fixtures(name="bad-epoch", epoch_a=10, epoch_b=9)
        with self.assertRaises(p5v.Phase5SecurityVerifyError) as ctx:
            p5v.verify_phase5_security_chain(
                usb_root=bad_epoch["usb_root"],
                bundle_a_dir=bad_epoch["bundle_a"],
                bundle_b_dir=bad_epoch["bundle_b"],
                keys=self.keys,
                policy=pol,
                installed_root_a_path=bad_epoch["installed_root_a"],
            )
        self.assertEqual(ctx.exception.stage, "slot_b_stage")

        # 4. Telemetry enabled in policy fails closed at policy stage.
        good = self._build_chain_fixtures(name="bad-policy")
        bad_pol = copy.deepcopy(pol)
        bad_pol["privacy"]["telemetry_enabled"] = True
        with self.assertRaises(p5v.Phase5SecurityVerifyError) as ctx:
            p5v.verify_phase5_security_chain(
                usb_root=good["usb_root"],
                bundle_a_dir=good["bundle_a"],
                bundle_b_dir=good["bundle_b"],
                keys=self.keys,
                policy=bad_pol,
                installed_root_a_path=good["installed_root_a"],
            )
        self.assertEqual(ctx.exception.stage, "policy")

    def test_cli_self_check_verify_and_zero_network_imports(self) -> None:
        src_path = os.path.join(PROTO_DIR, "phase5_security_verify.py")
        with open(src_path, "r", encoding="utf-8") as f:
            tree = ast.parse(f.read(), filename=src_path)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & NETWORK_MODULES, set())

        # self-check CLI
        sc_out = os.path.join(self.root, "self-check-receipt.json")
        res = subprocess.run(
            [sys.executable, src_path, "self-check", "--out-receipt", sc_out],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("PHASE5-SECURITY-CHAIN: PASS", res.stdout)
        with open(sc_out, "r", encoding="utf-8") as f:
            sc_data = json.load(f)
        self.assertEqual(sc_data["schema"], p5v.SIGNOFF_RECEIPT_SCHEMA)
        self.assertTrue(sc_data["live_usb"]["usb_log_redaction_verified"])

        # verify CLI
        fx_paths = self._build_chain_fixtures(name="cli-verify", epoch_a=20, epoch_b=21)
        v_out = os.path.join(fx_paths["base"], "verify-receipt.json")
        res = subprocess.run(
            [
                sys.executable, src_path, "verify",
                "--usb-root", fx_paths["usb_root"],
                "--bundle-a", fx_paths["bundle_a"],
                "--bundle-b", fx_paths["bundle_b"],
                "--keys", self.keys_dir,
                "--policy", fx_paths["policy_path"],
                "--installed-root-a", fx_paths["installed_root_a"],
                "--out-receipt", v_out,
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("PHASE5-SECURITY-CHAIN: PASS", res.stdout)

        # Refuses /dev output path with exit 2.
        res_bad = subprocess.run(
            [sys.executable, src_path, "self-check", "--out-receipt", "/dev/null"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res_bad.returncode, 2)



def _make_mini_fat32_esp(files: dict[str, bytes], vol_label: str = "WCOS_ESP") -> bytes:
    """Build a minimal valid FAT32 ESP image in pure Python for host unit tests."""
    bps = 512
    spc = 1
    rsvd = 32
    num_fats = 2
    fatsz = 16
    total_sectors = 2048  # 1 MiB
    img = bytearray(total_sectors * bps)

    # BPB
    img[0:3] = b"\xeb\x58\x90"
    img[3:11] = b"WCOSFAT "
    struct.pack_into("<H", img, 11, bps)
    img[13] = spc
    struct.pack_into("<H", img, 14, rsvd)
    img[16] = num_fats
    struct.pack_into("<I", img, 32, total_sectors)
    struct.pack_into("<I", img, 36, fatsz)
    struct.pack_into("<I", img, 44, 2)  # root cluster = 2
    struct.pack_into("<H", img, 48, 1)
    struct.pack_into("<H", img, 50, 6)
    img[66] = 0x29
    img[71:82] = vol_label.encode("ascii").ljust(11)[:11]
    img[82:90] = b"FAT32   "
    img[510:512] = b"\x55\xaa"

    fat_off = rsvd * bps
    data_off = (rsvd + num_fats * fatsz) * bps
    next_free = 3  # cluster 2 is root dir

    def set_fat(c: int, val: int) -> None:
        for fi in range(num_fats):
            struct.pack_into("<I", img, fat_off + fi * fatsz * bps + c * 4, val)

    set_fat(0, 0x0FFFFFF8)
    set_fat(1, 0x0FFFFFFF)
    set_fat(2, 0x0FFFFFFF)

    def alloc_chain(data: bytes) -> int:
        nonlocal next_free
        if not data:
            return 0
        n = (len(data) + bps - 1) // bps
        first = next_free
        for i in range(n):
            c = first + i
            set_fat(c, (c + 1) if i + 1 < n else 0x0FFFFFFF)
            chunk = data[i * bps : (i + 1) * bps]
            off = data_off + (c - 2) * bps
            img[off : off + len(chunk)] = chunk
        next_free += n
        return first

    # Build nested directory tree from paths.
    tree: dict[str, object] = {}
    for rel, content in files.items():
        parts = rel.split("/")
        cur = tree
        for d in parts[:-1]:
            cur = cur.setdefault(d, {})  # type: ignore[assignment]
        cur[parts[-1]] = content

    def encode_dir_entries(node: dict[str, object], is_root: bool, self_c: int, parent_c: int) -> bytes:
        buf = bytearray()
        if not is_root:
            for nm, c in ((b".          ", self_c), (b"..         ", parent_c)):
                ent = bytearray(32)
                ent[0:11] = nm
                ent[11] = 0x10
                struct.pack_into("<H", ent, 20, (c >> 16) & 0xFFFF)
                struct.pack_into("<H", ent, 26, c & 0xFFFF)
                buf.extend(ent)

        idx = 1
        for name, val in sorted(node.items()):
            if isinstance(val, dict):
                # Allocate placeholder cluster for subdir, write later.
                nonlocal next_free
                sub_c = next_free
                next_free += 1
                sub_bytes = encode_dir_entries(val, False, sub_c, self_c)
                # Store subdir starting at sub_c
                n_sec = max(1, (len(sub_bytes) + bps - 1) // bps)
                if n_sec > 1:
                    extra_start = next_free
                    next_free += n_sec - 1
                    chain = [sub_c] + list(range(extra_start, extra_start + n_sec - 1))
                else:
                    chain = [sub_c]
                for ci, c in enumerate(chain):
                    set_fat(c, chain[ci + 1] if ci + 1 < len(chain) else 0x0FFFFFFF)
                    chunk = sub_bytes[ci * bps : (ci + 1) * bps]
                    off = data_off + (c - 2) * bps
                    img[off : off + len(chunk)] = chunk
                start_c, fsize, attr = sub_c, 0, 0x10
            else:
                assert isinstance(val, bytes)
                start_c, fsize, attr = alloc_chain(val), len(val), 0x20

            # Always emit LFN + 8.3 short entry so case and long names are preserved.
            short = f"F{idx:05d}  DAT".encode("ascii")
            idx += 1
            chksum = 0
            for b in short:
                chksum = (((chksum & 1) << 7) + (chksum >> 1) + b) & 0xFF
            u16 = list(name.encode("utf-16-le"))
            chars = [struct.unpack_from("<H", bytes(u16), i)[0] for i in range(0, len(u16), 2)]
            if len(chars) % 13 != 0:
                chars.append(0x0000)
                while len(chars) % 13 != 0:
                    chars.append(0xFFFF)
            n_lfn = max(1, len(chars) // 13)
            for seq in range(n_lfn, 0, -1):
                seg = chars[(seq - 1) * 13 : seq * 13]
                lfn = bytearray(32)
                lfn[0] = seq | (0x40 if seq == n_lfn else 0)
                lfn[11] = 0x0F
                lfn[13] = chksum
                for i, ch in enumerate(seg[:5]):
                    struct.pack_into("<H", lfn, 1 + i * 2, ch)
                for i, ch in enumerate(seg[5:11]):
                    struct.pack_into("<H", lfn, 14 + i * 2, ch)
                for i, ch in enumerate(seg[11:13]):
                    struct.pack_into("<H", lfn, 28 + i * 2, ch)
                buf.extend(lfn)

            ent = bytearray(32)
            ent[0:11] = short
            ent[11] = attr
            struct.pack_into("<H", ent, 20, (start_c >> 16) & 0xFFFF)
            struct.pack_into("<H", ent, 26, start_c & 0xFFFF)
            struct.pack_into("<I", ent, 28, fsize)
            buf.extend(ent)
        return bytes(buf)

    root_bytes = encode_dir_entries(tree, True, 2, 2)
    n_root = max(1, (len(root_bytes) + bps - 1) // bps)
    chain = [2]
    if n_root > 1:
        extra = next_free
        next_free += n_root - 1
        chain.extend(range(extra, extra + n_root - 1))
    for ci, c in enumerate(chain):
        set_fat(c, chain[ci + 1] if ci + 1 < len(chain) else 0x0FFFFFFF)
        chunk = root_bytes[ci * bps : (ci + 1) * bps]
        off = data_off + (c - 2) * bps
        img[off : off + len(chunk)] = chunk
    return bytes(img)


def _make_mini_live_iso(iso_files: dict[str, bytes], vol_id: str = "WCOS_LIVE") -> bytes:
    """Build a minimal valid hybrid UEFI GPT + ISO9660 + El Torito ISO in pure Python."""
    sec = 2048
    # Build nested directory tree
    tree: dict[str, object] = {}
    for rel, content in iso_files.items():
        parts = rel.split("/")
        cur = tree
        for d in parts[:-1]:
            cur = cur.setdefault(d, {})  # type: ignore[assignment]
        cur[parts[-1]] = content

    # Layout:
    # 0..15: system area (MBR at 0..511, GPT header at 512..1023)
    # 16: PVD
    # 17: El Torito BRVD
    # 18: Volume Descriptor Set Terminator
    # 19+: directory and file extents
    next_lba = 19
    extents: list[tuple[int, bytes]] = []

    def alloc_extent(data: bytes) -> tuple[int, int]:
        nonlocal next_lba
        lba = next_lba
        n_sec = max(1, (len(data) + sec - 1) // sec)
        padded = data + b"\x00" * (n_sec * sec - len(data))
        extents.append((lba, padded))
        next_lba += n_sec
        return lba, len(data)

    def make_dir_rec(name: str, lba: int, length: int, is_dir: bool, special: bytes | None = None) -> bytes:
        if special is not None:
            raw_nm = special
            su = b""
        else:
            raw_nm = (name.upper()[:8] + ("" if is_dir else ";1")).encode("ascii", "replace")
            nm_bytes = name.encode("utf-8")
            su = b"NM" + bytes([5 + len(nm_bytes), 1, 0]) + nm_bytes
        pad = 1 if len(raw_nm) % 2 == 0 else 0
        rec_len = 33 + len(raw_nm) + pad + len(su)
        if rec_len % 2 == 1:
            su += b"\x00"
            rec_len += 1
        rec = bytearray(rec_len)
        rec[0] = rec_len
        struct.pack_into("<I", rec, 2, lba)
        struct.pack_into(">I", rec, 6, lba)
        struct.pack_into("<I", rec, 10, length)
        struct.pack_into(">I", rec, 14, length)
        rec[25] = 2 if is_dir else 0
        struct.pack_into("<H", rec, 28, 1)
        struct.pack_into(">H", rec, 30, 1)
        rec[32] = len(raw_nm)
        rec[33 : 33 + len(raw_nm)] = raw_nm
        rec[33 + len(raw_nm) + pad :] = su
        return bytes(rec)

    def build_dir(node: dict[str, object]) -> tuple[int, int]:
        child_meta: list[tuple[str, int, int, bool]] = []
        for name, val in sorted(node.items()):
            if isinstance(val, dict):
                clba, clen = build_dir(val)
                child_meta.append((name, clba, clen, True))
            else:
                assert isinstance(val, bytes)
                flba, flen = alloc_extent(val)
                child_meta.append((name, flba, flen, False))
        # Reserve one sector for this directory
        nonlocal next_lba
        dir_lba = next_lba
        next_lba += 1
        buf = bytearray()
        buf.extend(make_dir_rec(".", dir_lba, sec, True, special=b"\x00"))
        buf.extend(make_dir_rec("..", dir_lba, sec, True, special=b"\x01"))
        for nm, clba, clen, is_d in child_meta:
            rec = make_dir_rec(nm, clba, clen, is_d)
            if (len(buf) % sec) + len(rec) > sec:
                buf.extend(b"\x00" * (sec - (len(buf) % sec)))
            buf.extend(rec)
        if len(buf) > sec:
            raise AssertionError("mini test ISO dir exceeded 1 sector")
        buf.extend(b"\x00" * (sec - len(buf)))
        extents.append((dir_lba, bytes(buf)))
        return dir_lba, sec

    root_lba, root_len = build_dir(tree)
    total_bytes = next_lba * sec
    iso = bytearray(total_bytes)

    # Protective MBR + GPT header
    iso[510:512] = b"\x55\xaa"
    iso[512:520] = b"EFI PART"

    # PVD at sector 16
    pvd = bytearray(sec)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    pvd[40:72] = vol_id.encode("ascii").ljust(32)[:32]
    struct.pack_into("<I", pvd, 80, next_lba)
    struct.pack_into(">I", pvd, 84, next_lba)
    struct.pack_into("<H", pvd, 128, sec)
    struct.pack_into(">H", pvd, 130, sec)
    root_rec = make_dir_rec(".", root_lba, root_len, True, special=b"\x00")
    pvd[156 : 156 + len(root_rec)] = root_rec
    iso[16 * sec : 17 * sec] = pvd

    # El Torito BRVD at sector 17
    brvd = bytearray(sec)
    brvd[0] = 0
    brvd[1:6] = b"CD001"
    brvd[6] = 1
    brvd[7 : 7 + 23] = b"EL TORITO SPECIFICATION"
    iso[17 * sec : 18 * sec] = brvd

    # Terminator at sector 18
    term = bytearray(sec)
    term[0] = 255
    term[1:6] = b"CD001"
    term[6] = 1
    iso[18 * sec : 19 * sec] = term

    for lba, data in extents:
        iso[lba * sec : lba * sec + len(data)] = data
    return bytes(iso)


class Phase5LiveIsoVerifyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="wcos-p5-iso-test-")
        self.root = self.tmp.name
        self.keys_dir = os.path.join(self.root, "keys")
        os.makedirs(self.keys_dir, exist_ok=True)
        self.key = fx.TestKey(use_openssl=True)
        self.addCleanup(self.key.cleanup)
        self.key.write_pub(self.keys_dir)
        self.keys = defs.load_keys(self.keys_dir)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _build_synthetic_live_iso(
        self,
        name: str = "valid",
        *,
        signed_efi: bool = True,
        tamper_esp_efi: bool = False,
        add_rogue_efi: bool = False,
        editor_no: bool = True,
        offline_opt: str = "wcos.offline=1",
        inject_secret_in_loader: bool = False,
        inject_secret_in_bundle: bool = False,
    ) -> tuple[str, str]:
        out_dir = os.path.join(self.root, name)
        os.makedirs(out_dir, exist_ok=True)
        iso_name = "wcos-live-x86_64.iso"
        iso_path = os.path.join(out_dir, iso_name)
        sha_path = iso_path + ".sha256"

        if signed_efi:
            efi_bytes = p5v._make_synthetic_pe32plus()
        else:
            # Valid PE32+ without Authenticode Security Directory
            buf = bytearray(p5v._make_synthetic_pe32plus())
            pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
            struct.pack_into("<II", buf, pe_off + 24 + 112 + (4 * 8), 0, 0)
            efi_bytes = bytes(buf)

        kernel_bytes = b"WCOS-KERNEL-TEST-IMAGE" * 64
        initrd_bytes = b"WCOS-INITRD-TEST-IMAGE" * 32

        loader_conf = (
            "default wcos-try.conf\n"
            "timeout 1\n"
            f"editor {'no' if editor_no else 'yes'}\n"
        )
        if inject_secret_in_loader:
            loader_conf += "# wifi_password=TopSecretWifi99\n"

        try_opts = f"console=tty0 wcos.live=1 wcos.mode=try {offline_opt} quiet"
        inst_opts = "console=tty0 wcos.live=1 wcos.mode=install wcos.offline=1 quiet"
        try_conf = f"title Try WCOS\nlinux /EFI/wcos/bzImage-wcos\noptions {try_opts}\n"
        inst_conf = f"title Install WCOS\nlinux /EFI/wcos/bzImage-wcos\noptions {inst_opts}\n"

        esp_efi_bytes = efi_bytes
        if tamper_esp_efi:
            tampered = bytearray(efi_bytes)
            tampered[0x1D0:0x1D4] = b"EVIL"
            esp_efi_bytes = bytes(tampered)

        esp_files = {
            "EFI/BOOT/BOOTX64.EFI": esp_efi_bytes,
            "EFI/systemd/systemd-bootx64.efi": esp_efi_bytes,
            "EFI/wcos/bzImage-wcos": kernel_bytes,
            "EFI/wcos/initramfs.cpio.gz": initrd_bytes,
            "loader/loader.conf": loader_conf.encode("utf-8"),
            "loader/entries/wcos-try.conf": try_conf.encode("utf-8"),
            "loader/entries/wcos-install.conf": inst_conf.encode("utf-8"),
        }
        if add_rogue_efi:
            esp_files["EFI/BOOT/ROGUE.EFI"] = efi_bytes

        esp_img = _make_mini_fat32_esp(esp_files)

        manifest_doc = {
            "schema": "wcos-live-iso-manifest-v1",
            "version": "0.1.0-live",
            "volume_id": "WCOS_LIVE",
            "iso_name": iso_name,
            "offline_only": True,
            "hybrid_gpt_uefi": True,
            "esp_size_mib": 1,
            "boot_menu_timeout_sec": 1,
            "boot_entries": [
                {"id": "wcos-try.conf", "title": "Try WCOS without installing", "default": True, "options": try_opts},
                {"id": "wcos-install.conf", "title": "Install WCOS", "default": False, "options": inst_opts},
            ],
            "artifacts": {
                "efi_loader": {
                    "rel_path": "EFI/BOOT/BOOTX64.EFI",
                    "sha256": hashlib.sha256(efi_bytes).hexdigest(),
                    "size_bytes": len(efi_bytes),
                },
                "kernel": {
                    "rel_path": "EFI/wcos/bzImage-wcos",
                    "sha256": hashlib.sha256(kernel_bytes).hexdigest(),
                    "size_bytes": len(kernel_bytes),
                },
                "initramfs": {
                    "rel_path": "EFI/wcos/initramfs.cpio.gz",
                    "sha256": hashlib.sha256(initrd_bytes).hexdigest(),
                    "size_bytes": len(initrd_bytes),
                },
            },
            "tester_bundle_embedded": True,
        }
        manifest_bytes = (json.dumps(manifest_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")

        bundle_center = json.dumps(
            {
                "apps": [{"id": "notepadpp-x64-8.9.9.1", "version": "8.9.9.1"}],
                "note": "contact=leak@example.com" if inject_secret_in_bundle else "clean",
            },
            indent=2,
            sort_keys=True,
        ).encode("utf-8")
        tb_manifest = (
            f"{hashlib.sha256(bundle_center).hexdigest()}  compat_center.json\n"
        ).encode("utf-8")

        iso_files = {
            "EFI/wcos/efiboot.img": esp_img,
            "live/WCOS_LIVE_MANIFEST.json": manifest_bytes,
            "live/tester-bundle/compat_center.json": bundle_center,
            "live/tester-bundle/MANIFEST.sha256": tb_manifest,
        }
        sums_lines = [
            f"{hashlib.sha256(iso_files[k]).hexdigest()}  {k}"
            for k in sorted(iso_files)
        ]
        iso_files["live/SHA256SUMS"] = ("\n".join(sums_lines) + "\n").encode("utf-8")

        iso_bytes = _make_mini_live_iso(iso_files)
        with open(iso_path, "wb") as f:
            f.write(iso_bytes)
        with open(sha_path, "w", encoding="utf-8") as f:
            f.write(f"{hashlib.sha256(iso_bytes).hexdigest()}  {iso_name}\n")
        return iso_path, sha_path

    def test_live_iso_verify_and_ed25519_signature_pinning(self) -> None:
        fds_before = _open_fd_count()
        iso_path, sha_path = self._build_synthetic_live_iso("signed-ok", signed_efi=True)
        sig_path = iso_path + ".sig"
        p5v.sign_live_iso_artifact(
            iso_path,
            key_id=self.key.key_id,
            sign_fn=self.key.sign,
            sha256_path=sha_path,
            out_sig_path=sig_path,
            require_authenticode=True,
        )

        rec_out_1 = os.path.join(self.root, "iso-receipt-1.json")
        rec_out_2 = os.path.join(self.root, "iso-receipt-2.json")
        r1 = p5v.verify_live_iso_artifact(
            iso_path,
            sha256_path=sha_path,
            sig_path=sig_path,
            keys=self.keys,
            require_signature=True,
            require_authenticode=True,
            out_receipt_path=rec_out_1,
        )
        r2 = p5v.verify_live_iso_artifact(
            iso_path,
            sha256_path=sha_path,
            sig_path=sig_path,
            keys=self.keys,
            require_signature=True,
            require_authenticode=True,
            out_receipt_path=rec_out_2,
        )
        self.assertEqual(r1, r2)
        self.assertEqual(r1["schema"], p5v.LIVE_ISO_RECEIPT_SCHEMA)
        self.assertTrue(r1["signature_verified"])
        self.assertTrue(r1["all_efi_authenticode_present"])
        self.assertTrue(r1["offline_boot_verified"])
        self.assertTrue(r1["editor_disabled"])
        self.assertTrue(r1["zero_secret_leakage_verified"])
        self.assertEqual(os.stat(rec_out_1).st_mode & 0o777, 0o600)
        with open(rec_out_1, "rb") as f1, open(rec_out_2, "rb") as f2:
            self.assertEqual(f1.read(), f2.read())
        self.assertEqual(_open_fd_count(), fds_before)

        # CLI verify-iso check
        src_path = os.path.join(PROTO_DIR, "phase5_security_verify.py")
        cli_out = os.path.join(self.root, "cli-iso-receipt.json")
        res = subprocess.run(
            [
                sys.executable, src_path, "verify-iso",
                "--iso", iso_path,
                "--sha256", sha_path,
                "--sig", sig_path,
                "--keys", self.keys_dir,
                "--require-signature",
                "--require-authenticode",
                "--out-receipt", cli_out,
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("PHASE5-LIVE-ISO-SECURITY: PASS", res.stdout)

    def test_live_iso_fail_closed_rejections_and_secret_audit(self) -> None:
        # Regression check: audit_installer_log_no_secrets handles LiveUsbTrustError cleanly.
        leaks = gate.audit_installer_log_no_secrets("client_ip=192.168.1.50")
        self.assertIn("redaction_leak", leaks)

        # 1. Sidecar SHA-256 mismatch
        iso_path, sha_path = self._build_synthetic_live_iso("bad-sidecar")
        with open(sha_path, "w", encoding="utf-8") as f:
            f.write(("0" * 64) + "  wcos-live-x86_64.iso\n")
        with self.assertRaises(p5v.Phase5SecurityVerifyError) as ctx:
            p5v.verify_live_iso_artifact(iso_path, sha256_path=sha_path)
        self.assertEqual(ctx.exception.stage, "iso_sha256")

        # 2. Tampered EFI binary inside FAT32 ESP
        iso_tamper, _ = self._build_synthetic_live_iso("tamper-efi", tamper_esp_efi=True)
        with self.assertRaises(p5v.Phase5SecurityVerifyError) as ctx:
            p5v.verify_live_iso_artifact(iso_tamper)
        self.assertEqual(ctx.exception.stage, "esp_artifact")

        # 3. Unlisted rogue .efi binary inside FAT32 ESP
        iso_rogue, _ = self._build_synthetic_live_iso("rogue-efi", add_rogue_efi=True)
        with self.assertRaises(p5v.Phase5SecurityVerifyError) as ctx:
            p5v.verify_live_iso_artifact(iso_rogue)
        self.assertEqual(ctx.exception.stage, "unlisted_efi_binary")

        # 4. Unsigned PE32+ EFI passes without require_authenticode, fails closed with it
        iso_unsig, _ = self._build_synthetic_live_iso("unsigned-efi", signed_efi=False)
        r_dev = p5v.verify_live_iso_artifact(iso_unsig, require_authenticode=False)
        self.assertFalse(r_dev["all_efi_authenticode_present"])
        with self.assertRaises(p5v.Phase5SecurityVerifyError) as ctx:
            p5v.verify_live_iso_artifact(iso_unsig, require_authenticode=True)
        self.assertEqual(ctx.exception.stage, "efi_authenticode_missing")

        # 5. Missing 'editor no' in loader.conf
        iso_ed, _ = self._build_synthetic_live_iso("editor-yes", editor_no=False)
        with self.assertRaises(p5v.Phase5SecurityVerifyError) as ctx:
            p5v.verify_live_iso_artifact(iso_ed)
        self.assertEqual(ctx.exception.stage, "esp_loader_conf")

        # 6. Forbidden network boot flag in boot entry options
        iso_net, _ = self._build_synthetic_live_iso("netboot", offline_opt="wcos.offline=1 ip=dhcp")
        with self.assertRaises(p5v.Phase5SecurityVerifyError) as ctx:
            p5v.verify_live_iso_artifact(iso_net)
        self.assertEqual(ctx.exception.stage, "iso_offline")

        # 7. Secret leakage in loader.conf and PII leakage in tester-bundle
        iso_sec, _ = self._build_synthetic_live_iso("secret-loader", inject_secret_in_loader=True)
        with self.assertRaises(p5v.Phase5SecurityVerifyError) as ctx:
            p5v.verify_live_iso_artifact(iso_sec)
        self.assertEqual(ctx.exception.stage, "secret_leakage")

        iso_pii, _ = self._build_synthetic_live_iso("pii-bundle", inject_secret_in_bundle=True)
        with self.assertRaises(p5v.Phase5SecurityVerifyError) as ctx:
            p5v.verify_live_iso_artifact(iso_pii)
        self.assertEqual(ctx.exception.stage, "secret_leakage")

        # 8. Signature required / tampered signature
        iso_ok, _ = self._build_synthetic_live_iso("sig-fail")
        with self.assertRaises(p5v.Phase5SecurityVerifyError) as ctx:
            p5v.verify_live_iso_artifact(iso_ok, require_signature=True)
        self.assertEqual(ctx.exception.stage, "signature_required")

        sig_bad = iso_ok + ".sig"
        sig_doc = p5v.sign_live_iso_artifact(
            iso_ok, key_id=self.key.key_id, sign_fn=self.key.sign, out_sig_path=sig_bad
        )
        sig_doc["sig_b64"] = "A" * 86 + "=="
        with open(sig_bad, "w", encoding="utf-8") as f:
            json.dump(sig_doc, f)
        with self.assertRaises(p5v.Phase5SecurityVerifyError) as ctx:
            p5v.verify_live_iso_artifact(iso_ok, sig_path=sig_bad, keys=self.keys, require_signature=True)
        self.assertEqual(ctx.exception.stage, "iso_signature")

        # 9. Symlink and /dev path rejection
        sym_iso = os.path.join(self.root, "link.iso")
        os.symlink(iso_ok, sym_iso)
        with open(sym_iso + ".sha256", "w", encoding="utf-8") as f:
            with open(iso_ok + ".sha256", "r", encoding="utf-8") as src_f:
                f.write(src_f.read().replace("wcos-live-x86_64.iso", "link.iso"))
        with self.assertRaises(p5v.Phase5SecurityVerifyError) as ctx:
            p5v.verify_live_iso_artifact(sym_iso)
        self.assertEqual(ctx.exception.stage, "iso_open")

        with self.assertRaises(p5v.Phase5SecurityVerifyError) as ctx:
            p5v.verify_live_iso_artifact("/dev/null")
        self.assertEqual(ctx.exception.stage, "iso_path")

    def test_live_iso_cli_sign_verify_roundtrip(self) -> None:
        """End-to-end CLI round-trip: openssl Ed25519 key -> sign-iso -> verify-iso -> tamper fail."""
        iso_path, sha_path = self._build_synthetic_live_iso("cli-roundtrip", signed_efi=True)
        priv_pem = os.path.join(self.root, "release-ed25519.pem")
        pub_der = os.path.join(self.root, "release-ed25519.pub.der")
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "ED25519", "-out", priv_pem],
            check=True, capture_output=True,
        )
        os.chmod(priv_pem, 0o600)
        subprocess.run(
            ["openssl", "pkey", "-in", priv_pem, "-pubout", "-outform", "DER", "-out", pub_der],
            check=True, capture_output=True,
        )
        with open(pub_der, "rb") as f:
            spki = f.read()
        pub_raw = spki[len(p5v._ED25519_SPKI_PREFIX) :]
        key_id = hashlib.sha256(pub_raw).hexdigest()[:16]

        rt_keys_dir = os.path.join(self.root, "rt-keys")
        os.makedirs(rt_keys_dir, exist_ok=True)
        import base64
        with open(os.path.join(rt_keys_dir, f"{key_id}.pub"), "w", encoding="utf-8") as kf:
            kf.write("ed25519 " + base64.b64encode(pub_raw).decode("ascii") + "\n")

        src_path = os.path.join(PROTO_DIR, "phase5_security_verify.py")
        sig_out = iso_path + ".sig"
        rec_out = os.path.join(self.root, "rt-receipt.json")

        # 1. CLI sign-iso
        res_sign = subprocess.run(
            [
                sys.executable, src_path, "sign-iso",
                "--iso", iso_path,
                "--sha256", sha_path,
                "--privkey-pem", priv_pem,
                "--out-sig", sig_out,
                "--require-authenticode",
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res_sign.returncode, 0, res_sign.stderr)
        self.assertIn("PHASE5-LIVE-ISO-SIGNED: OK", res_sign.stdout)
        self.assertIn(f"key_id={key_id}", res_sign.stdout)

        # 2. CLI verify-iso with --require-signature --require-authenticode
        res_ver = subprocess.run(
            [
                sys.executable, src_path, "verify-iso",
                "--iso", iso_path,
                "--sha256", sha_path,
                "--sig", sig_out,
                "--keys", rt_keys_dir,
                "--require-signature",
                "--require-authenticode",
                "--out-receipt", rec_out,
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res_ver.returncode, 0, res_ver.stderr)
        self.assertIn("PHASE5-LIVE-ISO-SECURITY: PASS", res_ver.stdout)
        self.assertIn("sig=True", res_ver.stdout)
        with open(rec_out, "r", encoding="utf-8") as rf:
            rec = json.load(rf)
        self.assertTrue(rec["signature_verified"])
        self.assertEqual(rec["signing_key_id"], key_id)

        # 3. Mutate 1 character in signed payload -> verify-iso must fail closed with exit 2
        with open(sig_out, "r", encoding="utf-8") as sf:
            sig_doc = json.load(sf)
        sig_doc["payload"]["iso_size_bytes"] += 1
        with open(sig_out, "w", encoding="utf-8") as sf:
            json.dump(sig_doc, sf)
        res_bad = subprocess.run(
            [
                sys.executable, src_path, "verify-iso",
                "--iso", iso_path,
                "--sha256", sha_path,
                "--sig", sig_out,
                "--keys", rt_keys_dir,
                "--require-signature",
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res_bad.returncode, 2)

        # 4. sign-iso refuses symlink private key and /dev/null output
        sym_pem = os.path.join(self.root, "sym.pem")
        os.symlink(priv_pem, sym_pem)
        res_sym = subprocess.run(
            [
                sys.executable, src_path, "sign-iso",
                "--iso", iso_path,
                "--privkey-pem", sym_pem,
                "--out-sig", os.path.join(self.root, "sym.sig"),
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res_sym.returncode, 2)

        res_dev = subprocess.run(
            [
                sys.executable, src_path, "sign-iso",
                "--iso", iso_path,
                "--privkey-pem", priv_pem,
                "--out-sig", "/dev/null",
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res_dev.returncode, 2)

    def test_security_first_party_spdx_headers(self) -> None:
        """Phase 6 Exit 3: every first-party code file under security/ (excl. vendor/) has an SPDX header."""
        repo_root = os.path.dirname(os.path.dirname(PROTO_DIR))
        sec_root = os.path.join(repo_root, "security")
        code_exts = {".py", ".sh", ".c", ".h", ".rs", ".yar", ".yara", ".service"}
        missing: list[str] = []
        for dirpath, dirnames, filenames in os.walk(sec_root):
            dirnames[:] = [
                d for d in dirnames
                if d not in ("vendor", "__pycache__", "target", ".git")
            ]
            for fn in sorted(filenames):
                _, ext = os.path.splitext(fn)
                if ext not in code_exts:
                    continue
                full = os.path.join(dirpath, fn)
                with open(full, "r", encoding="utf-8", errors="replace") as f:
                    head = [f.readline() for _ in range(5)]
                if not any("SPDX-License-Identifier:" in ln for ln in head):
                    missing.append(os.path.relpath(full, repo_root))
        self.assertEqual(missing, [], f"First-party security/ files missing SPDX headers: {missing}")

if __name__ == "__main__":
    unittest.main()
