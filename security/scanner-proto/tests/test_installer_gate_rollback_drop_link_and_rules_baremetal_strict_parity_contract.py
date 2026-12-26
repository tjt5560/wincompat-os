#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for:
- security/scanner-proto/crash_rollback.py
- security/scanner-proto/installer_image_verify.py
- security/scanner-proto/installer_security_gate.py
- security/scanner-proto/nearby_drop.py
- security/scanner-proto/phase5_security_verify.py
- security/scanner-proto/phone_link.py
- security/scanner-proto/precompiled_rules.py
"""

from __future__ import annotations

import errno
import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
PROTO = REPO / "security" / "scanner-proto"
if str(PROTO) not in sys.path:
    sys.path.insert(0, str(PROTO))


def _load(name: str, filename: str):
    path = PROTO / filename
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


CR = _load("wcos_bm2_crash_rollback", "crash_rollback.py")
IIV = _load("wcos_bm2_installer_image_verify", "installer_image_verify.py")
GATE = _load("wcos_bm2_installer_security_gate", "installer_security_gate.py")
DROP = _load("wcos_bm2_nearby_drop", "nearby_drop.py")
P5 = _load("wcos_bm2_phase5_security_verify", "phase5_security_verify.py")
LINK = _load("wcos_bm2_phone_link", "phone_link.py")
PRUL = _load("wcos_bm2_precompiled_rules", "precompiled_rules.py")

ALL_MODS = (CR, IIV, GATE, DROP, P5, LINK, PRUL)
ALL_FILES = (
    "crash_rollback.py",
    "installer_image_verify.py",
    "installer_security_gate.py",
    "nearby_drop.py",
    "phase5_security_verify.py",
    "phone_link.py",
    "precompiled_rules.py",
)


class BaremetalInstallerGateRollbackDropLinkRulesParityTests(unittest.TestCase):
    def test_spdx_mpl2_and_json_rs_untouched(self) -> None:
        for fn in ALL_FILES:
            head = "\n".join((PROTO / fn).read_text(encoding="utf-8").splitlines()[:3])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, fn)
        self.assertEqual(
            (REPO / "security" / "rust-verifier" / "src" / "json.rs").read_bytes(),
            (REPO / "shell" / "native" / "src" / "json.rs").read_bytes(),
        )

    def test_all_seven_scrub_posix_mnt_and_windows_user_paths(self) -> None:
        win1 = "C:" + "\\Users\\" + "alice_demo" + "\\AppData\\x.exe"
        win2 = "d:" + "\\\\Users\\\\" + "bob_demo" + "\\\\y.exe"
        sample = (
            "/home/carol_demo/a /Users/dave_demo/b /run/media/erin_demo/usb "
            f"/media/frank_demo/iso /mnt/grace_demo/d {win1} {win2}"
        )
        for mod in ALL_MODS:
            out = mod._scrub_user_path(sample)
            for tok in ("alice_demo", "bob_demo", "carol_demo", "dave_demo", "erin_demo", "frank_demo", "grace_demo"):
                self.assertNotIn(tok, out, f"{mod.__name__} leaked {tok}")

    def test_all_seven_refuse_0555_and_st_rdonly_with_zero_residue(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ro_dir = root / "ro_live"
            ro_dir.mkdir(mode=0o755)
            os.chmod(ro_dir, 0o555)
            try:
                with self.assertRaises(OSError):
                    CR._write_json_atomic(str(ro_dir / "cr" / "state.json"), {"ok": True})
                with self.assertRaises(IIV.InstallerTrustError):
                    IIV._atomic_write_nofollow(str(ro_dir), "manifest.json", b"{}")
                with self.assertRaises(GATE.InstallerSecurityGateError):
                    GATE._atomic_write_nofollow(str(ro_dir), "policy.json", b"{}")
                with self.assertRaises(PermissionError):
                    DROP.save_state_atomic(ro_dir / "nd" / "state.json", DROP.default_state())
                with self.assertRaises(P5.Phase5SecurityVerifyError):
                    P5._assert_writable_dir(str(ro_dir / "p5"), "receipt")
                with self.assertRaises(PermissionError):
                    LINK.save_state_atomic(ro_dir / "pl" / "state.json", LINK.default_state())
                with self.assertRaises(PRUL.PrecompiledRulesError):
                    PRUL._atomic_write_file(str(ro_dir), "pack.json", b"{}")
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o755)

            rw_dir = root / "rw_live"
            rw_dir.mkdir(mode=0o755)
            fake_stv = SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch.object(os, "statvfs", return_value=fake_stv):
                with self.assertRaises(OSError):
                    CR._write_json_atomic(str(rw_dir / "cr" / "state.json"), {"ok": True})
                with self.assertRaises(IIV.InstallerTrustError):
                    IIV._atomic_write_nofollow(str(rw_dir), "manifest.json", b"{}")
                with self.assertRaises(GATE.InstallerSecurityGateError):
                    GATE._atomic_write_nofollow(str(rw_dir), "policy.json", b"{}")
                with self.assertRaises(PermissionError):
                    DROP.save_state_atomic(rw_dir / "nd" / "state.json", DROP.default_state())
                with self.assertRaises(P5.Phase5SecurityVerifyError):
                    P5._assert_writable_dir(str(rw_dir / "p5"), "receipt")
                with self.assertRaises(PermissionError):
                    LINK.save_state_atomic(rw_dir / "pl" / "state.json", LINK.default_state())
                with self.assertRaises(PRUL.PrecompiledRulesError):
                    PRUL._atomic_write_file(str(rw_dir), "pack.json", b"{}")
            self.assertEqual(list(rw_dir.iterdir()), [])

    def test_all_seven_refuse_000_fifo_and_backslash_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f000 = root / "locked.json"
            f000.write_text("{}", encoding="utf-8")
            os.chmod(f000, 0o000)
            try:
                self.assertIsNone(CR._read_json_nofollow(str(f000)))
                dfd = os.open(str(root), os.O_RDONLY | os.O_DIRECTORY)
                try:
                    with self.assertRaises(IIV.InstallerTrustError):
                        IIV._read_regular_at(dfd, "locked.json", 4096)
                    with self.assertRaises(PRUL.PrecompiledRulesError):
                        PRUL._read_regular_at(dfd, "locked.json", 4096)
                finally:
                    os.close(dfd)
                with self.assertRaises(GATE.InstallerSecurityGateError):
                    GATE._read_regular_file_nofollow(str(f000), 4096)
                with self.assertRaises(PermissionError):
                    DROP.load_state(f000)
                with self.assertRaises(P5.Phase5SecurityVerifyError):
                    P5._open_regular_nofollow(str(f000), "iso_open")
                with self.assertRaises(PermissionError):
                    LINK.load_state(f000)
            finally:
                os.chmod(f000, 0o600)

            fifo = root / "pipe"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                CR._check_safe_path(str(fifo))
            with self.assertRaises(IIV.InstallerTrustError):
                IIV._check_safe_path(str(fifo))
            with self.assertRaises(GATE.InstallerSecurityGateError):
                GATE._assert_safe_path(str(fifo))
            with self.assertRaises(ValueError):
                DROP._assert_safe_path(fifo)
            with self.assertRaises(P5.Phase5SecurityVerifyError):
                P5._reject_unsafe_path(str(fifo), "iso_path")
            with self.assertRaises(ValueError):
                LINK._assert_safe_path(fifo)
            with self.assertRaises(PRUL.PrecompiledRulesError):
                PRUL._check_safe_path(str(fifo))

            trav = "foo\\..\\bar.json"
            with self.assertRaises(ValueError):
                CR._check_safe_path(trav)
            with self.assertRaises(IIV.InstallerTrustError):
                IIV._check_safe_path(trav)
            with self.assertRaises(GATE.InstallerSecurityGateError):
                GATE._assert_safe_path(trav)
            with self.assertRaises(ValueError):
                DROP._assert_safe_path(Path(trav))
            with self.assertRaises(P5.Phase5SecurityVerifyError):
                P5._reject_unsafe_path(trav, "iso_path")
            with self.assertRaises(ValueError):
                LINK._assert_safe_path(Path(trav))
            with self.assertRaises(PRUL.PrecompiledRulesError):
                PRUL._check_safe_path(trav)

    def test_fat32_tolerant_fchmod_on_drop_link_and_precompiled_rules(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            err = OSError(errno.EOPNOTSUPP, "Operation not supported")
            with mock.patch.object(os, "fchmod", side_effect=err):
                DROP.save_state_atomic(root / "drop.json", DROP.default_state())
                LINK.save_state_atomic(root / "link.json", LINK.default_state())
                PRUL._atomic_write_file(str(root), "pack.json", b'{"ok":true}\n')
            self.assertTrue((root / "drop.json").is_file())
            self.assertTrue((root / "link.json").is_file())
            self.assertTrue((root / "pack.json").is_file())


if __name__ == "__main__":
    unittest.main()
