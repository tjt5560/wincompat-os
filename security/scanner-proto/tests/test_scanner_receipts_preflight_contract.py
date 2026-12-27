#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone contract for the read-only scanner command-line receipts preflight."""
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
CHECK = PROTO / "scanner_receipts_preflight.py"
SCANNER = "/usr/lib/wcos/security/wcos_scan.py"
BROKER = "/usr/lib/wcos/security/wcos_broker.py"


class ScannerReceiptsPreflight(unittest.TestCase):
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
    def assert_enabled(self, guest):
        doc = self.run_check(1)
        self.assertEqual(doc["result"], "fail")
        self.assertIs(doc["receipts_enabled"], True)
        self.assertIn(guest, doc["enabling_callers"])

    def test_staged_desktop_passes_with_receipts_disabled(self):
        self.copy(REPO / "compat/launcher/wcos_scan.py", "/usr/libexec/wcos/wcos_scan.py")
        self.write("/usr/lib/systemd/system/wcos-scan.service",
                   f"[Service]\nExecStart=/usr/bin/python3 {SCANNER} scan --quarantine /srv\n")
        self.write("/usr/local/bin/broker-start",
                   f"#!/bin/sh\nexec python3 {BROKER} serve --socket /run/broker.sock\n")
        self.path("/lib").symlink_to("usr/lib", target_is_directory=True)
        self.path("/bin").symlink_to("/usr/bin", target_is_directory=True)
        doc = self.run_check()
        self.assertEqual(doc["result"], "pass")
        self.assertIs(doc["receipts_enabled"], False)
        self.assertEqual(doc["enabling_callers"], [])
        self.assertEqual(doc["issues"], [])

    def test_services_launchers_and_configs_fail(self):
        cases = [
            ("/etc/systemd/system/scan.service",
             f"[Service]\nExecStart=/usr/bin/python3 {SCANNER} scan --quarantine /srv "
             "--receipts-store /var/lib/private-receipts.jsonl\n"),
            ("/usr/lib/systemd/system/broker.service",
             f"[Service]\nExecStart=/usr/bin/python3 {BROKER} serve --socket /run/b \\\n"
             "  --receipts-store=/var/lib/private-receipts.jsonl\n"),
            ("/usr/local/bin/restore",
             f"#!/bin/sh\nexec python3 {SCANNER} quarantine restore \"$@\" --receipts=/var/lib/private-receipts.jsonl\n"),
            ("/usr/share/applications/scan.desktop",
             f"[Desktop Entry]\nExec=python3 -m wcos_scan scan --quarantine %f --receipts-store /var/lib/private-receipts.jsonl\n"),
            ("/etc/wcos/security/scan.json",
             json.dumps({"command": [BROKER, "scan", "--quarantine", "/srv",
                                     "--receipts-store", "/var/lib/private-receipts.jsonl"]}, indent=2)),
            ("/etc/wcos/security/escaped.json",
             '{"command":"wcos_scan.py","args":["\\u002d\\u002dreceipts-store=/var/lib/private-receipts.jsonl"]}'),
            ("/usr/libexec/wcos/launch.py",
             f"import subprocess\nsubprocess.run(['python3', '{SCANNER}', 'scan', "
             "'--receipts-' + 'store', '/var/lib/private-receipts.jsonl'])\n"),
        ]
        for guest, content in cases:
            with self.subTest(guest=guest):
                p = self.write(guest, content)
                try:
                    self.assert_enabled(guest)
                finally:
                    p.unlink()
        binary = self.path("/usr/bin/scan-launcher")
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_bytes(b"\x7fELF\x00" + BROKER.encode() + b"\x00--receipts-store\x00")
        self.assert_enabled("/usr/bin/scan-launcher")

    def test_indirect_launchers_dropins_and_environment_files(self):
        self.path("/usr/bin").mkdir(parents=True, exist_ok=True)
        self.path("/usr/bin/check-files").symlink_to(SCANNER)
        service = self.write("/etc/systemd/system/check.service",
                             "[Service]\nExecStart=/usr/bin/check-files scan --quarantine /srv "
                             "--receipts-store /var/lib/r.jsonl\n")
        self.assert_enabled("/etc/systemd/system/check.service")
        service.unlink()

        self.write("/usr/local/bin/forward-scan", f'#!/bin/sh\nexec python3 {BROKER} "$@"\n')
        service = self.write("/etc/systemd/system/forward.service",
                             "[Service]\nExecStart=/usr/local/bin/forward-scan serve --socket /run/b\n")
        self.run_check()
        drop = self.write("/etc/systemd/system/forward.service.d/args.conf",
                          "[Service]\nEnvironment=ARGS=--receipts-store=/var/lib/r.jsonl\n")
        self.assert_enabled("/etc/systemd/system/forward.service.d/args.conf")
        drop.unlink()

        service.write_text(
            "[Service]\nEnvironmentFile=-/etc/default/forward\n"
            "ExecStart=/usr/local/bin/forward-scan serve --socket /run/b $ARGS\n",
            encoding="utf-8")
        self.write("/etc/default/forward", "ARGS=--receipts-store=/var/lib/r.jsonl\n")
        self.assert_enabled("/etc/default/forward")

    def test_unrelated_receipts_and_comments_pass(self):
        self.write("/etc/systemd/system/status.service",
                   "[Service]\nExecStart=/usr/bin/python3 /usr/lib/wcos/security/security_center_status.py "
                   "--receipts-store /var/lib/r.jsonl\n")
        self.write("/usr/local/bin/mixed",
                   f"#!/bin/sh\n# {SCANNER} scan --receipts-store /var/lib/r.jsonl\n"
                   f"python3 {SCANNER} scan --quarantine /srv\n"
                   "python3 /usr/lib/wcos/security/security_center_status.py --receipts-store /var/lib/r.jsonl\n")
        self.run_check()

    def test_changed_defaults_fail(self):
        for guest in (SCANNER, BROKER):
            with self.subTest(guest=guest):
                p = self.path(guest)
                original = p.read_text(encoding="utf-8")
                old = '"--receipts-store", metavar="PATH", default=None'
                self.assertIn(old, original)
                p.write_text(original.replace(old, '"--receipts-store", metavar="PATH", default="/var/lib/r.jsonl"'),
                             encoding="utf-8")
                try:
                    self.assert_enabled(guest)
                finally:
                    p.write_text(original, encoding="utf-8")

    def test_links_stay_inside_staged_root_and_code_is_not_executed(self):
        outside = self.base / "outside"
        outside.write_text(f"#!/bin/sh\n{SCANNER} scan --receipts-store /var/lib/r\n", encoding="utf-8")
        self.path("/opt").mkdir(exist_ok=True)
        self.path("/opt/outside").symlink_to(outside)
        self.run_check()

        target = self.write("/opt/launcher",
                            f"#!/bin/sh\n{BROKER} serve --socket /run/b --receipts-store /var/lib/r\n")
        self.path("/etc/launcher").symlink_to("/opt/launcher")
        self.assert_enabled("/opt/launcher")
        target.unlink()

        marker = self.base / "executed"
        self.write("/usr/local/bin/no-exec",
                   f"#!/usr/bin/env python3\nopen({str(marker)!r}, 'w').close()\n")
        self.run_check()
        self.assertFalse(marker.exists())

        fifo = self.path("/etc/scan-fifo")
        os.mkfifo(fifo)
        doc = self.run_check(1)
        self.assertIn("unsafe_path", self.codes(doc))
        self.assertIsNone(doc["receipts_enabled"])

    def test_refused_roots(self):
        self.assertEqual(self.run_check(2, root="/")["result"], "error")
        self.assertEqual(self.run_check(2, root="/usr")["result"], "error")
        self.assertEqual(self.run_check(2, root=self.base / "missing")["result"], "error")
        link = self.base / "link"
        link.symlink_to(self.root, target_is_directory=True)
        self.assertEqual(self.run_check(2, root=link)["result"], "error")


if __name__ == "__main__":
    unittest.main()
