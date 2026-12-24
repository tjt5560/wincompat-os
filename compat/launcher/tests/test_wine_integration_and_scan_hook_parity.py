#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 parity tests for Wine integration, launcher isolation, and scan-hook contracts.

Verifies parity across:
  - docs/compat/SCAN_HOOK.md <-> compat/launcher/wcos_scan.py, wcos-scan-step, wcos-gate
    (D-Bus bus/interface/object path, 30s timeout / 500ms Busy retry, verdict schema,
    fail-closed exit 126, O_NOFOLLOW + re-stat tamper check, scope cgroup verification,
    and refusal of test env vars outside test mode).
  - docs/compat/LAUNCHER.md <-> compat/launcher/wcos-run, wcos-run-helper
    (recursion guard, allow-listed env & DN-0003 display/D3D var stripping, prefix isolation,
    and Section 4 exe path/header validation reject codes).
  - docs/compat/WINE_INTEGRATION.md <-> kernel/config/wcos.config & THIRD_PARTY_REDISTRIBUTION.md
    (LGPL-2.1-or-later, CONFIG_NTSYNC=y, CONFIG_BINFMT_MISC=y).
  - docs/compat/WINE_KNOWN_GAPS.md <-> compat/launcher/installer_preflight.py
    (GAP-001, GAP-003..GAP-007 recovery guidance parity and zero broken relative doc links).
  - Static AST zero-network import verification.
"""

from __future__ import annotations

import ast
import contextlib
import importlib.machinery
import importlib.util
import io
import os
from pathlib import Path
import pwd
import re
import tempfile
import types
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
LAUNCHER_DIR = REPO_ROOT / "compat" / "launcher"
DOCS_COMPAT_DIR = REPO_ROOT / "docs" / "compat"

DOC_LAUNCHER = DOCS_COMPAT_DIR / "LAUNCHER.md"
DOC_SCAN_HOOK = DOCS_COMPAT_DIR / "SCAN_HOOK.md"
DOC_WINE_INTEGRATION = DOCS_COMPAT_DIR / "WINE_INTEGRATION.md"
DOC_WINE_KNOWN_GAPS = DOCS_COMPAT_DIR / "WINE_KNOWN_GAPS.md"
DOC_THIRD_PARTY = REPO_ROOT / "docs" / "security" / "THIRD_PARTY_REDISTRIBUTION.md"
KERNEL_CONFIG = REPO_ROOT / "kernel" / "config" / "wcos.config"

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#\s]+)(?:#[^)]*)?\)")

NETWORK_IMPORTS = frozenset({
    "urllib",
    "urllib3",
    "requests",
    "http",
    "httplib",
    "socket",
    "ftplib",
    "smtplib",
    "ssl",
    "aiohttp",
    "httpx",
})

HTTP_NETWORK_IMPORTS = NETWORK_IMPORTS - {"socket"}


def _load_py(name: str, path: Path) -> types.ModuleType:
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class WineIntegrationAndScanHookParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.wcos_scan = _load_py("wcos_scan_parity", LAUNCHER_DIR / "wcos_scan.py")
        cls.scan_step = _load_py("wcos_scan_step_parity", LAUNCHER_DIR / "wcos-scan-step")
        cls.wcos_run = _load_py("wcos_run_parity", LAUNCHER_DIR / "wcos-run")
        cls.helper = _load_py("wcos_run_helper_parity", LAUNCHER_DIR / "wcos-run-helper")
        cls.preflight = _load_py("installer_preflight_parity", LAUNCHER_DIR / "installer_preflight.py")

    def test_scan_hook_doc_matches_wcos_scan_and_scan_step_contract(self) -> None:
        """SCAN_HOOK.md matches wcos_scan.py, wcos-scan-step, and wcos-gate fail-closed rules."""
        doc = DOC_SCAN_HOOK.read_text(encoding="utf-8")
        S = self.wcos_scan
        step = self.scan_step

        # Section 2: D-Bus interface, object path, purpose, and required verdict schema.
        self.assertEqual(S.NAME, "org.wcos.Security1")
        self.assertEqual(S.IFACE, "org.wcos.Security1")
        self.assertEqual(S.OBJ_PATH, "/org/wcos/Security1")
        self.assertEqual(S.SYSTEM_BUS, "unix:path=/run/dbus/system_bus_socket")
        self.assertEqual(S.PURPOSE, "wine-preexec")
        self.assertEqual(S.CONTEXT_KEYS, ("exe_path", "purpose"))
        self.assertNotIn("app_id", S.CONTEXT_KEYS)
        self.assertEqual(
            S.REQUIRED,
            {"verdict": "s", "sha256": "s", "detections": "as", "defs_version": "s", "reason_code": "s"},
        )
        self.assertEqual(S.VERDICTS, ("clean", "malicious", "unscannable", "skipped", "error"))

        for token in (
            "org.wcos.Security1",
            "/org/wcos/Security1",
            "wine-preexec",
            "30 s",
            "500 ms",
            "exit code **126**",
            "wcos-run: blocked: <file>: <reason>",
        ):
            self.assertIn(token, doc)

        # Section 5: 30 s timeout and 500 ms single Busy retry.
        self.assertEqual(S.SCAN_TIMEOUT, 30.0)
        self.assertEqual(S.BUSY_DELAY, 0.5)

        # Production bus_settings refuses test variables fail-closed.
        self.assertEqual(S.bus_settings(False, {}), (S.SYSTEM_BUS, 30.0))
        for tv in S.TEST_VARS:
            with self.assertRaises(S.NotAllowed):
                S.bus_settings(False, {tv: "1"})

        # O_NOFOLLOW open_exe and re-stat tamper detection fail closed.
        with tempfile.TemporaryDirectory(prefix="wcos-scanhook-parity-") as td:
            root = Path(td)
            real_exe = root / "app.exe"
            real_exe.write_bytes(b"MZ" + b"\x00" * 128)

            sym_exe = root / "link.exe"
            os.symlink(str(real_exe), str(sym_exe))
            with self.assertRaises(S.Blocked) as cm_sym:
                S.open_exe(str(sym_exe))
            self.assertEqual(cm_sym.exception.reason, "scan failed")

            with self.assertRaises(S.Blocked) as cm_dir:
                S.open_exe(str(root))
            self.assertEqual(cm_dir.exception.reason, "scan failed")

            fd, ident = S.open_exe(str(real_exe))
            try:
                # Mutating the target file after scan must trigger "file changed before start".
                real_exe.write_bytes(b"MZ" + b"\xff" * 256)
                with self.assertRaises(S.Blocked) as cm_chg:
                    S.recheck(str(real_exe), fd, ident)
                self.assertEqual(cm_chg.exception.reason, "file changed before start")
            finally:
                os.close(fd)

            # wcos-scan-step: scope verification and refusal of test vars (exit 126, no execv).
            cg_ok = root / "cgroup.ok"
            cg_ok.write_text("0::/wcos.slice/app-demo-12345678.scope\n", encoding="utf-8")
            cg_bad = root / "cgroup.bad"
            cg_bad.write_text("0::/user.slice/user-1000.slice\n", encoding="utf-8")

            self.assertTrue(step.own_scope_ok("demo-12345678", str(cg_ok)))
            self.assertFalse(step.own_scope_ok("demo-12345678", str(cg_bad)))
            self.assertFalse(step.own_scope_ok("other-12345678", str(cg_ok)))

            exec_called: list[object] = []
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc_outside = step.run(
                    ["demo-12345678", str(real_exe), "--", "/usr/bin/wine", str(real_exe)],
                    execv=lambda *a: exec_called.append(a),
                    cgroup_file=str(cg_bad),
                    environ={},
                    S=S,
                )
            self.assertEqual(rc_outside, 126)
            self.assertEqual(exec_called, [])
            self.assertIn("wcos-run: blocked:", err_buf.getvalue())

            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc_tvar = step.run(
                    ["demo-12345678", str(real_exe), "--", "/usr/bin/wine", str(real_exe)],
                    execv=lambda *a: exec_called.append(a),
                    cgroup_file=str(cg_ok),
                    environ={"WCOS_SECURITY_BUS_ADDRESS": "unix:path=/tmp/fake"},
                    S=S,
                )
            self.assertEqual(rc_tvar, 126)
            self.assertEqual(exec_called, [])
            self.assertIn("WCOS_SECURITY_BUS_ADDRESS not allowed", err_buf.getvalue())

        # wcos-gate fail-closed FIFO release script.
        gate = LAUNCHER_DIR / "wcos-gate"
        self.assertTrue(gate.is_file())
        gate_text = gate.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", gate_text)
        self.assertIn('[ "$_go" = "go" ] || exit 126', gate_text)
        self.assertIn('exec "$@"', gate_text)

    def test_launcher_doc_matches_scope_env_and_display_isolation(self) -> None:
        """LAUNCHER.md matches wcos-run recursion guard, helper env allow-list, and exe validation."""
        doc = DOC_LAUNCHER.read_text(encoding="utf-8")
        wr = self.wcos_run
        hlp = self.helper

        # Client allow-list, recursion guard, and DN-0003 X11 scrub on Wayland child-exec.
        self.assertEqual(wr.ALLOW, ("WINEPREFIX", "LANG", "WINEDEBUG"))
        self.assertEqual(wr.SCAN_TEST_VARS, self.wcos_scan.TEST_VARS)
        scrubbed = wr.scrub_child_env({
            "WAYLAND_DISPLAY": "/run/wcos-app-display/wayland-0",
            "DISPLAY": ":0",
            "XAUTHORITY": "/tmp/xauth",
            "LANG": "C.UTF-8",
        })
        self.assertNotIn("DISPLAY", scrubbed)
        self.assertNotIn("XAUTHORITY", scrubbed)
        self.assertEqual(scrubbed["WAYLAND_DISPLAY"], "/run/wcos-app-display/wayland-0")

        with tempfile.TemporaryDirectory(prefix="wcos-launcher-parity-") as td:
            root = Path(td)
            cg_in = root / "cg.in"
            cg_in.write_text("0::/wcos.slice/app-notepad-b0a4e258.scope\n", encoding="utf-8")
            cg_out = root / "cg.out"
            cg_out.write_text("0::/user.slice/session-1.scope\n", encoding="utf-8")
            self.assertTrue(wr.in_app_scope(str(cg_in)))
            self.assertFalse(wr.in_app_scope(str(cg_out)))

        # Helper env allow-list, DN-0003 display/D3D drop, and prefix isolation.
        self.assertEqual(hlp.DISPLAY_REASON, "desktop unavailable")
        self.assertIn("desktop unavailable", doc)
        for v in ("DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET", "XDG_RUNTIME_DIR"):
            self.assertIn(v, hlp.DISPLAY_VARS)
        for v in ("WINEDLLOVERRIDES", "WCOS_D3D_BACKEND", "WCOS_GPU_TIER", "DXVK_HUD"):
            self.assertIn(v, hlp.D3D_VARS)

        pw = pwd.getpwuid(os.getuid())
        conf = {"allow_winedebug": False}
        prefix = "/home/wcos-app/.wcos/prefix"
        kept, dropped = hlp.filter_env(
            [
                "LANG=en_CA.UTF-8",
                "LC_TIME=C.UTF-8",
                f"WINEPREFIX={prefix}",
                "WINEDEBUG=+relay",
                "LD_PRELOAD=/tmp/evil.so",
                "WINESERVER=/tmp/evil",
                "BASH_ENV=/tmp/evil",
                "PATH=/tmp/evil",
                "HOME=/tmp/evil",
                "DISPLAY=:0",
                "WAYLAND_DISPLAY=wayland-9",
                "XDG_RUNTIME_DIR=/run/user/1000",
                "WINEDLLOVERRIDES=ntdll=n",
                "DXVK_HUD=full",
                "DXVK_CUSTOM=1",
            ],
            conf,
            pw,
            prefix,
        )
        self.assertEqual(kept, {"LANG": "en_CA.UTF-8", "LC_TIME": "C.UTF-8", "WINEPREFIX": prefix})
        for name in (
            "WINEDEBUG", "LD_PRELOAD", "WINESERVER", "BASH_ENV", "PATH", "HOME",
            "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "WINEDLLOVERRIDES", "DXVK_HUD", "DXVK_CUSTOM",
        ):
            self.assertIn(name, dropped)

        with self.assertRaises(hlp.Reject) as cm_pref:
            hlp.filter_env(["WINEPREFIX=/tmp/other"], conf, pw, prefix)
        self.assertEqual(cm_pref.exception.code, "prefix-not-allowed")
        self.assertIn("prefix-not-allowed", doc)

        with self.assertRaises(hlp.Reject) as cm_env:
            hlp.filter_env(["LANG=$(id)"], conf, pw, prefix)
        self.assertEqual(cm_env.exception.code, "bad-env")
        self.assertIn("bad-env", doc)

        # Section 4: exe validation reject codes.
        vconf = {"allow_world_writable_dirs": True}
        with self.assertRaises(hlp.Reject) as cm_rel:
            hlp.validate_exe("relative/app.exe", vconf, pw.pw_uid)
        self.assertEqual(cm_rel.exception.code, "not-absolute")

        with self.assertRaises(hlp.Reject) as cm_can:
            hlp.validate_exe("/tmp/../tmp/app.exe", vconf, pw.pw_uid)
        self.assertEqual(cm_can.exception.code, "not-canonical")

        with tempfile.TemporaryDirectory(prefix="wcos-valexe-") as td:
            root = Path(td).resolve()
            os.chmod(root, 0o755)

            tiny = root / "tiny.exe"
            tiny.write_bytes(b"MZ" + b"\x00" * 10)
            os.chmod(tiny, 0o644)
            with self.assertRaises(hlp.Reject) as cm_small:
                hlp.validate_exe(str(tiny), vconf, pw.pw_uid)
            self.assertEqual(cm_small.exception.code, "too-small")

            not_mz = root / "notmz.exe"
            not_mz.write_bytes(b"PK" + b"\x00" * 128)
            os.chmod(not_mz, 0o644)
            with self.assertRaises(hlp.Reject) as cm_mz:
                hlp.validate_exe(str(not_mz), vconf, pw.pw_uid)
            self.assertEqual(cm_mz.exception.code, "not-mz")

            sym = root / "sym.exe"
            os.symlink(str(not_mz), str(sym))
            with self.assertRaises(hlp.Reject) as cm_sym:
                hlp.validate_exe(str(sym), vconf, pw.pw_uid)
            self.assertEqual(cm_sym.exception.code, "symlink-in-path")

        for code in ("not-absolute", "not-canonical", "symlink-in-path", "too-small", "not-mz"):
            self.assertIn(f"`{code}`", doc)

    def test_wine_integration_doc_matches_kernel_and_license_contracts(self) -> None:
        """WINE_INTEGRATION.md matches wcos.config (ntsync, binfmt_misc) and LGPL-2.1-or-later policy."""
        wine_doc = DOC_WINE_INTEGRATION.read_text(encoding="utf-8")
        kcfg = KERNEL_CONFIG.read_text(encoding="utf-8")
        tp_doc = DOC_THIRD_PARTY.read_text(encoding="utf-8")

        for token in ("LGPL-2.1-or-later", "ntsync", "/dev/ntsync", "binfmt_misc", "WoW64", "wineserver", "winewayland.drv"):
            self.assertIn(token, wine_doc)

        self.assertIn("CONFIG_NTSYNC=y", kcfg)
        self.assertIn("CONFIG_BINFMT_MISC=y", kcfg)
        self.assertIn("LGPL-2.1-or-later", tp_doc)
        self.assertIn("Wine", tp_doc)

    def test_wine_known_gaps_doc_matches_installer_preflight_catalog(self) -> None:
        """WINE_KNOWN_GAPS.md matches installer_preflight recovery guidance and has zero broken links."""
        gaps_doc = DOC_WINE_KNOWN_GAPS.read_text(encoding="utf-8")
        self.assertIn("GAP-002", gaps_doc)

        for gap_id in ("GAP-001", "GAP-003", "GAP-004", "GAP-005", "GAP-006", "GAP-007"):
            self.assertIn(gap_id, gaps_doc, f"{gap_id} missing from WINE_KNOWN_GAPS.md")
            guidance = self.preflight.build_recovery_guidance(gap_id)
            self.assertIsInstance(guidance, dict)
            self.assertEqual(guidance.get("schema"), "wcos-launcher-recovery-v1")
            self.assertEqual(guidance.get("code"), gap_id)
            self.assertTrue(str(guidance.get("headline", "")).strip())
            self.assertTrue(str(guidance.get("explanation", "")).strip())
            self.assertTrue(str(guidance.get("action_step", "")).strip())
            self.assertIs(guidance.get("offline_only"), True)

        # Check relative Markdown links across the three compat docs touched by this parity suite.
        for doc_path in (DOC_LAUNCHER, DOC_SCAN_HOOK, DOC_WINE_INTEGRATION, DOC_WINE_KNOWN_GAPS):
            text = doc_path.read_text(encoding="utf-8")
            for target in MD_LINK_RE.findall(text):
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (doc_path.parent / target).resolve()
                self.assertTrue(resolved.exists(), f"broken relative link in {doc_path.name}: {target}")

    def test_zero_network_imports_across_launcher_and_scan_modules(self) -> None:
        """Static AST check confirms zero network imports in this test and launcher/scan modules."""
        strict_targets = (
            Path(__file__).resolve(),
            LAUNCHER_DIR / "wcos-run",
            LAUNCHER_DIR / "wcos-scan-step",
            LAUNCHER_DIR / "wcos_scan.py",
            LAUNCHER_DIR / "installer_preflight.py",
        )
        for path in strict_targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            found: list[str] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.split(".")[0] in NETWORK_IMPORTS:
                            found.append(alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module.split(".")[0] in NETWORK_IMPORTS:
                        found.append(node.module)
            self.assertEqual(found, [], f"unexpected network imports in {path.name}: {found}")

        # wcos-run-helper uses AF_UNIX socket only to probe the local Wayland display socket;
        # confirm it has zero HTTP/URL/TLS network client imports.
        helper_path = LAUNCHER_DIR / "wcos-run-helper"
        tree = ast.parse(helper_path.read_text(encoding="utf-8"), filename=str(helper_path))
        found_http: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in HTTP_NETWORK_IMPORTS:
                        found_http.append(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.split(".")[0] in HTTP_NETWORK_IMPORTS:
                    found_http.append(node.module)
        self.assertEqual(found_http, [], f"unexpected HTTP network imports in wcos-run-helper: {found_http}")


if __name__ == "__main__":
    unittest.main()
