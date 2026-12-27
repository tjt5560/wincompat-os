#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone contract for the read-only archive extraction receipts preflight."""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
PROTO = Path(__file__).resolve().parents[1]
REPO = PROTO.parents[1]
CHECK = PROTO / "archive_receipts_preflight.py"
HOOK = "/usr/libexec/wcos/archive_scan_hook.py"
MODULE = "/usr/lib/wcos/security/app_receipts.py"


class ArchiveReceiptsPreflight(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-receipts-preflight-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.root = self.base / "root"
        self.root.mkdir()
        self.cwd = self.base / "cwd"
        self.cwd.mkdir()
        self.write("/etc/group", "root:x:0:\nwcos-users:x:1001:wcos-user\nwcos-app:x:1002:\n")
        self.write("/etc/passwd", "root:x:0:0:root:/root:/bin/sh\n"
                   "wcos-user:x:1001:1001::/home/wcos-user:/bin/sh\n"
                   "wcos-app:x:1002:1002::/nonexistent:/bin/false\n")
        self.copy(PROTO / "systemd/wcos-security-broker.service",
                  "/usr/lib/systemd/system/wcos-security-broker.service")
        self.copy(PROTO / "dbus/broker.guest.json", "/etc/wcos/security/broker.json")
        r = subprocess.run(
            [sys.executable, "-B", str(REPO / "kernel/systemd-image/desktop/stage_security_status.py"),
             str(self.root)],
            cwd=self.cwd, env=self.env(), capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

        r = subprocess.run(
            [sys.executable, "-B", str(REPO / "kernel/systemd-image/desktop/stage_archive_hook.py"),
             str(self.root)],
            cwd=self.cwd, env=self.env(), capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def env(self):
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env.update({"HOME": "/nonexistent", "PYTHONDONTWRITEBYTECODE": "1"})
        return env

    def path(self, guest):
        return self.root / guest.lstrip("/")

    def write(self, guest, content):
        p = self.path(guest)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return p

    def copy(self, source, guest):
        p = self.path(guest)
        p.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, p)
        return p

    def snapshot(self):
        out = {}
        for base, dirs, files in os.walk(self.root, followlinks=False):
            for name in dirs + files:
                p = Path(base) / name
                st = p.lstat()
                if stat.S_ISLNK(st.st_mode):
                    data = os.readlink(p)
                elif stat.S_ISREG(st.st_mode):
                    data = p.read_bytes()
                else:
                    data = None
                out[str(p.relative_to(self.root))] = (st.st_mode, st.st_mtime_ns, data)
        return out

    def run_check(self, expected=0, root=None, extra=()):
        before = self.snapshot()
        r = subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", str(CHECK),
             str(self.root if root is None else root), *extra],
            cwd=self.cwd, env=self.env(), capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(r.returncode, expected, (r.stdout, r.stderr))
        self.assertEqual(self.snapshot(), before, "preflight changed the staged root")
        self.assertEqual(list(self.cwd.iterdir()), [])
        doc = json.loads(r.stdout)
        self.assertTrue(doc["host_only"])
        return doc

    def codes(self, doc):
        return [i["code"] for i in doc["issues"]]

    def replace(self, guest, old, new):
        p = self.path(guest)
        text = p.read_text(encoding="utf-8")
        self.assertIn(old, text)
        p.write_text(text.replace(old, new, 1), encoding="utf-8")

    def test_staged_desktop_passes_with_receipts_disabled(self):
        doc = self.run_check()
        self.assertEqual(doc["result"], "pass")
        self.assertEqual(doc["archive_hook"], HOOK)
        self.assertEqual(doc["receipts_module"], MODULE)
        self.assertTrue(doc["receipts_module_present"])
        self.assertIs(doc["receipts_enabled"], False)
        self.assertEqual(doc["enabling_callers"], [])
        self.assertEqual(doc["issues"], [])

    def test_missing_misplaced_or_invalid_receipts_module(self):
        module = self.path(MODULE)
        misplaced = self.path("/usr/libexec/wcos/app_receipts.py")
        module.rename(misplaced)
        doc = self.run_check(1)
        self.assertEqual(self.codes(doc), ["missing_file"])
        self.assertEqual(doc["issues"][0]["path"], MODULE)
        self.assertFalse(doc["receipts_module_present"])
        self.assertIs(doc["receipts_enabled"], False)
        for content in ("def unrelated():\n    pass\n", "def broken(:\n"):
            module.write_text(content, encoding="utf-8")
            self.assertEqual(self.codes(self.run_check(1)), ["invalid_module"])

    def test_location_follows_staged_hook(self):
        self.replace(HOOK, 'INSTALLED_SCANNER = Path("/usr/lib/wcos/security/wcos_scan.py")',
                     'INSTALLED_SCANNER = Path("/usr/lib/wcos/other/wcos_scan.py")')
        doc = self.run_check(1)
        self.assertEqual(doc["receipts_module"], "/usr/lib/wcos/other/app_receipts.py")
        self.assertEqual(self.codes(doc), ["missing_file"])
        self.copy(PROTO / "app_receipts.py", "/usr/lib/wcos/other/app_receipts.py")
        self.run_check()

        alternate = "/opt/archive/archive_scan_hook.py"
        self.copy(PROTO / "archive_scan_hook.py", alternate)
        doc = self.run_check(1, extra=("--hook", alternate))
        self.assertEqual(doc["receipts_module"], "/opt/archive/app_receipts.py")
        self.copy(PROTO / "app_receipts.py", "/opt/archive/app_receipts.py")
        self.run_check(extra=("--hook", alternate))

    def test_changed_defaults_are_reported_without_changes(self):
        hook = self.path(HOOK)
        original = hook.read_text(encoding="utf-8")
        self.replace(HOOK, '"--receipts-store", metavar="PATH", default=None',
                     '"--receipts-store", metavar="PATH", default="/var/lib/receipts.jsonl"')
        doc = self.run_check(1)
        self.assertIs(doc["receipts_enabled"], True)
        self.assertEqual(self.codes(doc), ["receipts_enabled"])
        hook.write_text(original, encoding="utf-8")

        self.replace(HOOK, "receipts_store: str | Path | None = None",
                     'receipts_store: str | Path | None = "/var/lib/receipts.jsonl"')
        doc = self.run_check(1)
        self.assertIs(doc["receipts_enabled"], True)
        hook.write_text(original, encoding="utf-8")

        self.replace(HOOK, 'store = getattr(args, "receipts_store", None)',
                     'store = getattr(args, "receipts_store", None) or "/var/lib/receipts.jsonl"')
        doc = self.run_check(1)
        self.assertIsNone(doc["receipts_enabled"])
        self.assertEqual(self.codes(doc), ["unsupported_hook"])

    def test_staged_callers_that_enable_receipts(self):
        wrapper = self.write("/usr/local/bin/extract-archive",
                             "#!/bin/sh\nexec python3 /usr/libexec/wcos/archive_scan_hook.py "
                             "extract --receipts-store=/tmp/receipts.jsonl \"$@\"\n")
        doc = self.run_check(1)
        self.assertIs(doc["receipts_enabled"], True)
        self.assertEqual(doc["enabling_callers"], ["/usr/local/bin/extract-archive"])
        wrapper.unlink()

        binary = self.path("/usr/bin/wcos-explorer")
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_bytes(b"\x7fELF\x00/usr/libexec/wcos/archive_scan_hook.py\x00--staging-root\x00")
        self.run_check()
        with binary.open("ab") as f:
            f.write(b"--receipts-store\x00")
        self.assertIs(self.run_check(1)["receipts_enabled"], True)
        binary.unlink()

        caller = self.write("/usr/libexec/wcos/caller.py",
                            "import archive_scan_hook\n"
                            "archive_scan_hook.extract_and_scan_member(a, m, staging_root=s, "
                            "scanner_fn=f, receipts_store='/tmp/r.jsonl')\n")
        self.assertIs(self.run_check(1)["receipts_enabled"], True)
        caller.unlink()

        self.write("/etc/systemd/system/extract.service",
                   "[Service]\nExecStart=/usr/bin/python3 /usr/libexec/wcos/archive_scan_hook.py extract\n")
        self.run_check()
        drop = self.write("/etc/systemd/system/extract.service.d/receipts.conf",
                          "[Service]\nExecStart=\nExecStart=/usr/bin/python3 "
                          "/usr/libexec/wcos/archive_scan_hook.py extract --receipts-store /tmp/r\n")
        self.assertIs(self.run_check(1)["receipts_enabled"], True)
        drop.write_text("[Service]\nEnvironment=ARGS=--receipts-store=/tmp/r\n", encoding="utf-8")
        self.assertIs(self.run_check(1)["receipts_enabled"], True)

    def test_unrelated_receipts_and_comments_do_not_enable_archive_receipts(self):
        self.write("/etc/wcos/security/broker.json",
                   '{"receipts_store": "/var/lib/wcos-security/receipts/receipts.jsonl"}')
        self.write("/usr/local/bin/archive-comment",
                   "#!/bin/sh\n# archive_scan_hook.py extract --receipts-store /tmp/r\n"
                   "exec python3 /usr/libexec/wcos/archive_scan_hook.py extract \"$@\"\n")
        self.path("/lib").symlink_to("usr/lib", target_is_directory=True)
        self.path("/bin").symlink_to("/usr/bin", target_is_directory=True)
        doc = self.run_check()
        self.assertIs(doc["receipts_enabled"], False)

    def test_missing_old_or_symlinked_components(self):
        hook = self.path(HOOK)
        original = hook.read_bytes()
        hook.write_text("def inspect_archive_readonly(path):\n    pass\n", encoding="utf-8")
        doc = self.run_check(1)
        self.assertIn("unsupported_loader", self.codes(doc))
        self.assertIsNone(doc["receipts_enabled"])
        hook.unlink()
        self.assertIn("missing_file", self.codes(self.run_check(1)))
        hook.write_bytes(original)

        for guest, source in ((MODULE, PROTO / "app_receipts.py"),
                              (HOOK, PROTO / "archive_scan_hook.py")):
            p = self.path(guest)
            saved = p.read_bytes()
            p.unlink()
            p.symlink_to(source)
            self.assertIn("unsafe_path", self.codes(self.run_check(1)))
            p.unlink()
            p.write_bytes(saved)

    def test_preflight_does_not_execute_staged_code(self):
        marker = self.base / "executed"
        for guest in (HOOK, MODULE):
            with self.path(guest).open("a", encoding="utf-8") as f:
                f.write(f"\nopen({str(marker)!r}, 'w').close()\n")
        self.run_check()
        self.assertFalse(marker.exists())

    def test_refused_roots(self):
        self.assertEqual(self.run_check(2, root="/")["result"], "error")
        self.assertEqual(self.run_check(2, root="/usr")["result"], "error")
        self.assertEqual(self.run_check(2, root=self.base / "missing")["result"], "error")
        link = self.base / "link"
        link.symlink_to(self.root, target_is_directory=True)
        self.assertEqual(self.run_check(2, root=link)["result"], "error")
        self.assertEqual(self.run_check(2, extra=("--hook", "/../archive_scan_hook.py"))["result"], "error")


if __name__ == "__main__":
    unittest.main()
