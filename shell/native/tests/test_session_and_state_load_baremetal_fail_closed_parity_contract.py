#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract verifying bare-metal Live USB / clean non-.git / 0o000 / 0o555 /
backslash-traversal / PII-scrubbing fail-closed parity across `shell/session/wcos-desktop-session`
and the remaining `shell/native/src/` state-load modules.
"""

from __future__ import annotations

import ast
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SESSION_SCRIPT = REPO / "shell" / "session" / "wcos-desktop-session"
NATIVE_SRC = REPO / "shell" / "native" / "src"


def _norm(path: pathlib.Path) -> str:
    raw = path.read_text(encoding="utf-8")
    return (
        " ".join(raw.split())
        .replace("( ", "(")
        .replace(" )", ")")
        .replace(" .", ".")
    )


class TestSessionAndStateLoadBaremetalFailClosedParity(unittest.TestCase):
    def test_wcos_desktop_session_posix_sh_syntax_and_static_guards(self) -> None:
        res = subprocess.run(
            ["sh", "-n", str(SESSION_SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        raw = SESSION_SCRIPT.read_text(encoding="utf-8")
        for marker in (
            "scrub_user_path()",
            "0444",
            "/dev|/dev/*|/proc|/proc/*|/sys|/sys/*",
            "must not contain parent traversal",
        ):
            self.assertIn(marker, raw, f"wcos-desktop-session missing {marker}")

    def test_wcos_desktop_session_live_fail_closed_in_clean_non_git_dir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sess-parity-") as td:
            root = pathlib.Path(td)
            script = root / "wcos-desktop-session"
            shutil.copy2(SESSION_SCRIPT, script)
            os.chmod(script, 0o755)

            base_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": "/nonexistent",
                "WAYLAND_DISPLAY": "wayland-9",
                "XDG_RUNTIME_DIR": str(root),
            }

            # 1. Backslash '..' traversal in WAYLAND_DISPLAY refused fail-closed.
            r1 = subprocess.run(
                [str(script)],
                cwd=str(root),
                env={**base_env, "WAYLAND_DISPLAY": r"foo\..\bar"},
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r1.returncode, 2)
            self.assertIn("parent traversal", r1.stderr)

            # 2. Repeated leading slash virtual-fs path refused fail-closed.
            r2 = subprocess.run(
                [str(script)],
                cwd=str(root),
                env={**base_env, "WCOS_SHELL_CMD": "///proc/self/exe"},
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r2.returncode, 2)
            self.assertIn("virtual filesystem", r2.stderr)

            # 3. 0o000 unreadable WCOS_SHELL_CMD refused fail-closed.
            unreadable = root / "unreadable-shell"
            unreadable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                r3 = subprocess.run(
                    [str(script)],
                    cwd=str(root),
                    env={**base_env, "WCOS_SHELL_CMD": str(unreadable)},
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(r3.returncode, 2)
                self.assertIn("unreadable", r3.stderr)
            finally:
                os.chmod(unreadable, 0o600)

            # 4. 0o000 unreadable XDG_RUNTIME_DIR refused fail-closed.
            ro_runtime = root / "no-read-runtime"
            ro_runtime.mkdir()
            os.chmod(ro_runtime, 0o000)
            try:
                r4 = subprocess.run(
                    [str(script)],
                    cwd=str(root),
                    env={**base_env, "XDG_RUNTIME_DIR": str(ro_runtime)},
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(r4.returncode, 2)
                self.assertIn("unreadable", r4.stderr)
            finally:
                os.chmod(ro_runtime, 0o700)

            # 5. Symlink traversal error scrubs /home/<user> PII out of stderr.
            fake_home = root / "home" / "alice-secret-user"
            fake_home.mkdir(parents=True)
            real_target = fake_home / "real-shell"
            real_target.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(real_target, 0o755)
            sym = fake_home / "link-shell"
            sym.symlink_to(real_target)
            r5 = subprocess.run(
                [str(script)],
                cwd=str(root),
                env={**base_env, "WCOS_SHELL_CMD": str(sym)},
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r5.returncode, 2)
            self.assertNotIn("alice-secret-user", r5.stderr)
            self.assertIn("/<user-dir>", r5.stderr)

    def test_all_state_load_rust_modules_enforce_0o444_read_bit_and_json_identity(self) -> None:
        for name in (
            "events.rs",
            "hwcheck.rs",
            "phone_link_ui.rs",
            "privacy_tray.rs",
            "registry.rs",
            "security_panel.rs",
            "snippets_cheatsheet.rs",
            "start.rs",
        ):
            src = _norm(NATIVE_SRC / name)
            self.assertIn("0o444", src, f"{name} missing 0o444 unreadable-file check")

        self.assertEqual(
            (NATIVE_SRC / "json.rs").read_bytes(),
            (REPO / "security" / "rust-verifier" / "src" / "json.rs").read_bytes(),
        )

    def test_contract_suite_is_strictly_offline(self) -> None:
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        forbidden = {"urllib", "http", "socket", "requests", "ftplib", "smtplib"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden)


if __name__ == "__main__":
    unittest.main()
