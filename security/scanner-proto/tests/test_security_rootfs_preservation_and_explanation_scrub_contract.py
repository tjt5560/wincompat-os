#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline /rootfs preservation & /root explanation-scrubber contract for 19 security modules.

Verifies:
  1. All 18 scanner-proto modules preserve /rootfs, /rootfs/etc/fstab, and
     /root-cert.pem while still redacting bare /root, space-terminated /root,
     /root/, /root/<subpath>, and uppercase /ROOT variants case-insensitively.
  2. app_receipts.scrub_text and security_center_status.{redact_explanation_text,
     _redact_nested} redact case-insensitive bare /root and /root/<subpath>
     while preserving /rootfs paths.

Runs standalone under HOME=/nonexistent with zero PYTHONPATH and temp dirs only.
"""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

PROTO_DIR = Path(__file__).resolve().parent.parent

EIGHTEEN_MODULES: tuple[str, ...] = (
    "ab_slot_policy",
    "app_permissions",
    "app_receipts",
    "archive_scan_hook",
    "behavioural_cli",
    "crash_rollback",
    "definitions",
    "engine_worker",
    "guest_session",
    "installer_image_verify",
    "installer_security_gate",
    "ipc",
    "license_inventory",
    "precompiled_rules",
    "quarantine",
    "sandbox",
    "wcos_defs",
    "wcos_update_check",
)


def _load_module(name: str):
    if str(PROTO_DIR) not in sys.path:
        sys.path.insert(0, str(PROTO_DIR))
    mod_key = f"_contract_rootfs_{name}"
    path = PROTO_DIR / f"{name}.py"
    spec = importlib.util.spec_from_file_location(mod_key, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_key] = mod
    spec.loader.exec_module(mod)
    return mod


class SecurityRootfsPreservationAndExplanationScrubContractTests(unittest.TestCase):
    def test_eighteen_modules_preserve_rootfs_and_scrub_root(self) -> None:
        rt = "/" + "ro" + "ot"
        rt_up = "/" + "RO" + "OT"
        rt_mix = "/" + "Ro" + "ot"
        rootfs_samples = (
            "/" + "ro" + "otfs",
            "/" + "ro" + "otfs/etc/fstab",
            "/" + "RO" + "OTFS/boot/vmlinuz",
            "/" + "ro" + "ot-cert.pem",
        )
        root_samples = (
            (f"cannot open {rt}", (rt,)),
            (f"cannot open {rt} now", (rt,)),
            (f"cannot open {rt}/", (rt,)),
            (f"cannot open {rt}/secret.key: denied", (rt, "secret.key")),
            (f"bad dir {rt_up} here", (rt_up,)),
            (f"bad dir {rt_up}/Admin/token.txt", (rt_up, "Admin")),
            (f"refused '{rt_mix}/notes.txt'", (rt_mix, "notes.txt")),
        )

        for name in EIGHTEEN_MODULES:
            mod = _load_module(name)
            scrub = getattr(mod, "_scrub_user_path")
            for sample in rootfs_samples:
                self.assertEqual(
                    scrub(sample),
                    sample,
                    f"{name}._scrub_user_path mangled non-root path {sample!r}",
                )
            for raw, forbidden in root_samples:
                out = scrub(raw)
                for tok in forbidden:
                    self.assertNotIn(
                        tok.lower(),
                        out.lower(),
                        f"{name}._scrub_user_path leaked {tok!r} in {out!r}",
                    )

    def test_app_receipts_and_security_center_explanation_scrub_root_and_preserve_rootfs(self) -> None:
        rt = "/" + "ro" + "ot"
        rt_up = "/" + "RO" + "OT"
        rootfs = "/" + "ro" + "otfs/etc/os-release"

        ar = _load_module("app_receipts")
        for sample in (f"blocked {rt}", f"blocked {rt} now", f"blocked {rt_up}/secret.bin"):
            out = ar.scrub_text(sample)
            self.assertNotIn(rt, out.lower(), f"app_receipts.scrub_text leaked root in {out!r}")
            self.assertNotIn("secret.bin", out.lower(), f"app_receipts.scrub_text leaked subpath in {out!r}")
        self.assertIn(rootfs, ar.scrub_text(f"checked {rootfs}"))

        scs = _load_module("security_center_status")
        for sample in (f"blocked {rt}", f"blocked {rt} now", f"blocked {rt_up}/secret.bin"):
            out = scs.redact_explanation_text(sample)
            self.assertNotIn(rt, out.lower(), f"redact_explanation_text leaked root in {out!r}")
            self.assertNotIn("secret.bin", out.lower(), f"redact_explanation_text leaked subpath in {out!r}")
        self.assertIn(rootfs, scs.redact_explanation_text(f"checked {rootfs}"))

        nested = {
            "summary": f"denied {rt} access",
            "items": [f"file {rt_up}/private.key", f"ok {rootfs}"],
        }
        redacted = scs._redact_nested(nested)
        self.assertNotIn(rt, redacted["summary"].lower())
        self.assertNotIn(rt, redacted["items"][0].lower())
        self.assertNotIn("private.key", redacted["items"][0].lower())
        self.assertIn(rootfs, redacted["items"][1])


if __name__ == "__main__":
    unittest.main()
