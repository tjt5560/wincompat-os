#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract: ``pe_prerun_gate.py check --with-imports`` gates the DLLs an exe imports.

DLLs named in the import and delay-import tables that sit next to the exe get the full gate
(overlays included, transitively through their own imports); any block blocks the verdict.
System DLLs provided by the loader or Wine are skipped unless a same-named file sits next to
the exe. All fixtures are PE32+ images built at test time; EICAR is assembled in memory.
"""
from __future__ import annotations

import ast
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
PROTO = HERE.parent
ROOT = PROTO.parents[1]
GATE = PROTO / "pe_prerun_gate.py"
SEVENZA = ROOT / "kernel/boot/work/apps/7za.exe"
sys.path[:0] = [str(PROTO), str(HERE)]
import archive_fixtures as fx  # noqa: E402
import pe_prerun_gate as gate  # noqa: E402


def build_pe(imports=(), delay=(), payload=b"\xc3", dll=False, old_delay=False, bad_rva=False) -> bytes:
    """PE32+ with one .text section holding ``payload`` and the import/delay-import tables."""
    e_lfanew, opt_size, falign, salign, sva, base = 0x80, 240, 0x200, 0x1000, 0x1000, 0x140000000
    body = bytearray(payload)
    body += b"\0" * (-len(body) % 8)
    names = {}
    for n in list(imports) + list(delay):
        names[n] = len(body)
        body += n.encode("ascii") + b"\0"
    body += b"\0" * (-len(body) % 8)
    hint = len(body)
    body += b"\0\0Fn\0\0"
    body += b"\0" * (-len(body) % 8)
    imp_dir = (0, 0)
    if imports:
        thunks = []
        for _ in imports:
            thunks.append(len(body))
            body += struct.pack("<QQ", sva + hint, 0)
        imp_dir = (sva + len(body), 20 * (len(imports) + 1))
        for n, t in zip(imports, thunks):
            body += struct.pack("<IIIII", sva + t, 0, 0, sva + names[n] + (0x10000000 if bad_rva else 0), sva + t)
        body += b"\0" * 20
    dly_dir = (0, 0)
    if delay:
        slots = []
        for _ in delay:
            slots.append(len(body))
            body += struct.pack("<QQ", sva + hint, 0)
        dly_dir = (sva + len(body), 32 * (len(delay) + 1))
        for n, t in zip(delay, slots):
            ref = sva + names[n] + (base if old_delay else 0)
            body += struct.pack("<IIIIIIII", 0 if old_delay else 1, ref & 0xFFFFFFFF, 0, sva + t, sva + t, 0, 0, 0)
        body += b"\0" * 32
    dos = bytearray(e_lfanew)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, opt_size, 0x2022 if dll else 0x0022)
    hdr = -(-(e_lfanew + 4 + 20 + opt_size + 40) // falign) * falign
    raw = -(-len(body) // falign) * falign
    opt = bytearray(opt_size)
    struct.pack_into("<HBBIIIII", opt, 0, 0x20B, 14, 0, raw, 0, 0, sva, sva)
    struct.pack_into("<Q", opt, 24, base)
    struct.pack_into("<IIHHHHHHIIIIHH", opt, 32, salign, falign, 6, 0, 0, 0, 6, 0, 0,
                     sva + -(-len(body) // salign) * salign, hdr, 0, 3, 0x8160)
    struct.pack_into("<QQQQII", opt, 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    struct.pack_into("<II", opt, 112 + 8 * 1, *imp_dir)
    struct.pack_into("<II", opt, 112 + 8 * 13, *dly_dir)
    sect = struct.pack("<8sIIIIIIHHI", b".text", len(body), sva, raw, hdr, 0, 0, 0, 0, 0x60000020)
    img = bytes(dos) + b"PE\0\0" + coff + bytes(opt) + sect
    img += b"\0" * (hdr - len(img))
    return img + bytes(body) + b"\0" * (raw - len(body))


class PePrerunGateImportsContract(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-pe-imports-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.private_tmp = self.tmp / "tmpdir"
        self.private_tmp.mkdir()
        self.app = self.tmp / "app"
        self.app.mkdir()
        self.env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        self.env.update({"HOME": "/nonexistent", "TMPDIR": str(self.private_tmp),
                         "PYTHONDONTWRITEBYTECODE": "1"})

    def put(self, name: str, data: bytes) -> Path:
        p = self.app / name
        p.write_bytes(data)
        return p

    def gate(self, exe: Path, *extra: str) -> tuple[int, dict]:
        before = {p.name: p.read_bytes() for p in self.app.iterdir() if p.is_file() and not p.is_symlink()}
        res = subprocess.run([sys.executable, "-B", str(GATE), "check", *extra, str(exe)], env=self.env,
                             capture_output=True, text=True, timeout=300)
        self.assertNotIn("Traceback", res.stderr)
        doc = json.loads(res.stdout)
        for key in ("dlls_scanned", "dlls_blocked", "dlls_not_found", "overlay_members_scanned"):
            self.assertIs(type(doc[key]), int)
        self.assertNotIn(str(self.tmp), res.stdout)
        self.assertEqual(list(self.private_tmp.iterdir()), [], "gate left a snapshot behind")
        after = {p.name: p.read_bytes() for p in self.app.iterdir() if p.is_file() and not p.is_symlink()}
        self.assertEqual(before, after, "gate must not modify, move or quarantine any file")
        return res.returncode, doc

    def test_parser_reads_import_and_delay_tables(self) -> None:
        img = build_pe(imports=["KERNEL32.dll", "helper.dll"], delay=["Lazy.DLL"])
        self.assertEqual(gate.imported_dlls(img), ["kernel32.dll", "helper.dll", "lazy.dll"])
        with self.assertRaises(ValueError):  # old VA-style delay descriptor cannot hold a PE32+ VA
            gate.imported_dlls(build_pe(delay=["old.dll"], old_delay=True))
        with self.assertRaises(ValueError):
            gate.imported_dlls(build_pe(imports=["x.dll"], bad_rva=True))
        if SEVENZA.is_file():
            self.assertIn("kernel32.dll", gate.imported_dlls(SEVENZA.read_bytes()))

    def test_clean_exe_with_clean_sibling_dll_is_allowed(self) -> None:
        exe = self.put("app.exe", build_pe(imports=["kernel32.dll", "helper.dll"]))
        self.put("Helper.DLL", build_pe(imports=["user32.dll", "deep.dll"], dll=True))
        self.put("deep.dll", build_pe(imports=["kernel32.dll"], dll=True))
        rc, doc = self.gate(exe, "--with-imports")
        self.assertEqual((rc, doc["decision"], doc["reason"]), (0, "allow", "clean"))
        self.assertEqual((doc["dlls_scanned"], doc["dlls_blocked"]), (2, 0))
        rc, doc = self.gate(exe)  # without the flag, DLLs are not looked at
        self.assertEqual((rc, doc["dlls_scanned"]), (0, 0))

    def test_eicar_sibling_dll_blocks_the_exe(self) -> None:
        exe = self.put("app.exe", build_pe(imports=["kernel32.dll", "bad.dll", "good.dll"]))
        self.put("bad.dll", build_pe(payload=b"\xc3" + fx.eicar(), dll=True))
        self.put("good.dll", build_pe(dll=True))
        rc, doc = self.gate(exe, "--with-imports")
        self.assertEqual((rc, doc["decision"], doc["reason"]), (1, "block", "malicious"))
        self.assertIn("WCOS_EICAR_Test_File", doc["detections"])
        self.assertEqual((doc["dlls_scanned"], doc["dlls_blocked"]), (2, 1))
        self.assertIn("bad.dll", doc["detail"])

    def test_delay_load_dll_is_gated(self) -> None:
        exe = self.put("app.exe", build_pe(imports=["kernel32.dll"], delay=["lazy.dll"]))
        self.put("lazy.dll", build_pe(dll=True) + fx.make_7z([("x.txt", b"x")], method="aes"))
        rc, doc = self.gate(exe, "--with-imports")
        self.assertEqual((rc, doc["reason"], doc["dlls_blocked"]), (3, "unscannable", 1))
        self.put("lazy.dll", build_pe(dll=True))
        rc, doc = self.gate(exe, "--with-imports")
        self.assertEqual((rc, doc["reason"], doc["dlls_scanned"]), (0, "clean", 1))

    def test_symlinked_and_non_pe_dlls_block(self) -> None:
        exe = self.put("app.exe", build_pe(imports=["linked.dll"]))
        real = self.tmp / "elsewhere.dll"
        real.write_bytes(build_pe(dll=True))
        (self.app / "linked.dll").symlink_to(real)
        rc, doc = self.gate(exe, "--with-imports")
        self.assertEqual((rc, doc["decision"], doc["reason"], doc["dlls_blocked"]), (2, "block", "symlink", 1))
        exe2 = self.put("app2.exe", build_pe(imports=["fake.dll"]))
        self.put("fake.dll", b"this is not a portable executable\n" * 4)
        rc, doc = self.gate(exe2, "--with-imports")
        self.assertEqual((rc, doc["reason"], doc["dlls_blocked"]), (2, "not_pe", 1))

    def test_system_names_missing_names_and_shadowed_system_dlls(self) -> None:
        exe = self.put("app.exe", build_pe(imports=["kernel32.dll", "api-ms-win-crt-runtime-l1-1-0.dll",
                                                   "absent.dll"]))
        rc, doc = self.gate(exe, "--with-imports")
        self.assertEqual((rc, doc["dlls_scanned"], doc["dlls_not_found"]), (0, 0, 1))
        self.put("KERNEL32.DLL", build_pe(payload=b"\xc3" + fx.eicar(), dll=True))
        rc, doc = self.gate(exe, "--with-imports")
        self.assertEqual((rc, doc["reason"], doc["dlls_blocked"]), (1, "malicious", 1))

    def test_ambiguous_and_malformed_imports_fail_closed(self) -> None:
        exe = self.put("app.exe", build_pe(imports=["twin.dll"]))
        self.put("twin.dll", build_pe(dll=True))
        self.put("TWIN.dll", build_pe(dll=True))
        rc, doc = self.gate(exe, "--with-imports")
        self.assertEqual((rc, doc["reason"]), (2, "ambiguous_dll_name"))
        bad = self.put("bad.exe", build_pe(imports=["x.dll"], bad_rva=True))
        rc, doc = self.gate(bad, "--with-imports")
        self.assertEqual((rc, doc["reason"]), (2, "bad_import_table"))
        for name in ("..\\up.dll", "sub/x.dll"):
            with self.subTest(name), self.assertRaises(ValueError):
                gate.imported_dlls(build_pe(imports=[name]))

    def test_pinned_7za_allowed_with_imports(self) -> None:
        if not SEVENZA.is_file():
            self.skipTest("pinned 7za.exe is not staged on this host")
        rc, doc = self.gate(SEVENZA, "--with-imports")
        self.assertEqual((rc, doc["reason"], doc["dlls_blocked"]), (0, "clean", 0))

    def test_interface_note_and_offline(self) -> None:
        note = (ROOT / "docs/security/PE_PRERUN_GATE.md").read_text(encoding="utf-8")
        for needle in ("--with-imports", "`dlls_scanned`", "`dlls_blocked`", "`dlls_not_found`",
                       "## Imported DLLs", "`ambiguous_dll_name`", "`bad_import_table`", "`too_many_dlls`"):
            self.assertIn(needle, note)
        tree = ast.parse(GATE.read_text(encoding="utf-8"))
        mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        self.assertFalse(mods & {"socket", "http", "urllib", "ssl", "requests"})
        self.assertNotIn(fx.eicar(), Path(__file__).read_bytes())


if __name__ == "__main__":
    unittest.main()
