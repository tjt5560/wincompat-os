#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone contract for the read-only combined default receipts preflight."""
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
CHECK = PROTO / "receipts_default_preflight.py"
SCANNER = "/usr/lib/wcos/security/wcos_scan.py"
BROKER = "/usr/lib/wcos/security/wcos_broker.py"


class ReceiptsDefaultPreflight(unittest.TestCase):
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
    def results(self, doc):
        return {name: entry["result"] for name, entry in doc["checks"].items()}

    def test_default_staged_root_passes(self):
        doc = self.run_check()
        self.assertEqual(doc["result"], "pass")
        self.assertIs(doc["receipts_enabled"], False)
        self.assertEqual(self.results(doc), {"archive": "pass", "broker": "pass", "scanner": "pass"})
        self.assertEqual(doc["issues"], [])
        self.assertEqual([n["code"] for n in doc["notices"]], ["missing_write_permission"])
        self.assertEqual(doc["checks"]["broker"]["report"]["result"], "fail")

        self.write("/etc/systemd/system/wcos-security-broker.service.d/10-receipts.conf",
                   "[Service]\nReadWritePaths=/var/lib/wcos-security/receipts\n")
        self.write("/etc/tmpfiles.d/wcos-broker-receipts.conf",
                   "d /var/lib/wcos-security 0700 root root -\n"
                   "d /var/lib/wcos-security/receipts 0700 root root -\n")
        doc = self.run_check()
        self.assertEqual(doc["notices"], [])
        self.assertEqual(doc["checks"]["broker"]["report"]["result"], "pass")

    def test_each_enabled_receipt_path_fails(self):
        config = self.path("/etc/wcos/security/broker.json")
        original = config.read_bytes()

        archive = self.path("/usr/libexec/wcos/archive_scan_hook.py")
        archive_original = archive.read_text(encoding="utf-8")
        old = '"--receipts-store", metavar="PATH", default=None'
        self.assertIn(old, archive_original)
        archive.write_text(archive_original.replace(
            old, '"--receipts-store", metavar="PATH", default="/var/lib/r.jsonl"'), encoding="utf-8")
        doc = self.run_check(1)
        self.assertEqual(self.results(doc), {"archive": "fail", "broker": "pass", "scanner": "pass"})
        self.assertIs(doc["receipts_enabled"], True)
        archive.write_text(archive_original, encoding="utf-8")

        cfg = json.loads(original)
        cfg["receipts_store"] = "/var/lib/wcos-security/receipts/receipts.jsonl"
        config.write_text(json.dumps(cfg), encoding="utf-8")
        doc = self.run_check(1)
        self.assertEqual(self.results(doc), {"archive": "pass", "broker": "fail", "scanner": "pass"})
        self.assertIs(doc["receipts_enabled"], True)
        config.write_bytes(original)

        for target in (SCANNER, BROKER):
            with self.subTest(target=target):
                launcher = self.write("/usr/local/bin/scan-with-receipts",
                                      f"#!/bin/sh\nexec python3 {target} scan --quarantine /srv "
                                      "--receipts-store /var/lib/r.jsonl\n")
                try:
                    doc = self.run_check(1)
                    self.assertEqual(self.results(doc),
                                     {"archive": "pass", "broker": "pass", "scanner": "fail"})
                    self.assertIs(doc["receipts_enabled"], True)
                finally:
                    launcher.unlink()
        self.run_check()

    def test_each_uncheckable_path_fails_and_all_checks_run(self):
        cases = (
            ("archive", "/usr/libexec/wcos/archive_scan_hook.py"),
            ("broker", "/usr/lib/systemd/system/wcos-security-broker.service"),
            ("scanner", SCANNER),
        )
        for name, guest in cases:
            with self.subTest(name=name):
                p = self.path(guest)
                original = p.read_bytes()
                if name == "scanner":
                    p.unlink()
                    p = self.path("/etc/scan-fifo")
                    os.mkfifo(p)
                else:
                    p.unlink()
                try:
                    doc = self.run_check(1)
                    self.assertEqual(doc["checks"][name]["result"], "fail")
                    self.assertEqual(set(doc["checks"]), {"archive", "broker", "scanner"})
                    self.assertIsNone(doc["receipts_enabled"])
                    self.assertTrue(any(i["preflight"] == name for i in doc["issues"]))
                finally:
                    if p.exists() or p.is_symlink():
                        p.unlink()
                    self.path(guest).write_bytes(original)

        config = self.path("/etc/wcos/security/broker.json")
        config.write_text("{invalid", encoding="utf-8")
        self.path("/usr/libexec/wcos/archive_scan_hook.py").unlink()
        self.write("/usr/local/bin/scan-with-receipts",
                   f"#!/bin/sh\nexec python3 {SCANNER} scan --quarantine /srv "
                   "--receipts-store /var/lib/r.jsonl\n")
        doc = self.run_check(1)
        self.assertEqual(self.results(doc), {"archive": "fail", "broker": "fail", "scanner": "fail"})
        self.assertIs(doc["receipts_enabled"], True)

    def test_unsafe_broker_receipts_directory_fails(self):
        directory = self.path("/var/lib/wcos-security/receipts")
        directory.mkdir(parents=True)
        directory.chmod(0o777)
        doc = self.run_check(1)
        self.assertEqual(doc["checks"]["broker"]["result"], "fail")
        self.assertIn("directory_not_private", self.codes(doc))

    def test_missing_or_invalid_preflight_tools_fail(self):
        tools = self.base / "tools"
        tools.mkdir()
        names = (
            "receipts_default_preflight.py", "archive_receipts_preflight.py",
            "broker_receipts_preflight.py", "scanner_receipts_preflight.py",
        )
        for name in names:
            shutil.copyfile(PROTO / name, tools / name)
        scanner = tools / "scanner_receipts_preflight.py"

        def run():
            before = self.snapshot()
            r = subprocess.run(
                [sys.executable, "-B", "-W", "error::ResourceWarning",
                 str(tools / "receipts_default_preflight.py"), str(self.root)],
                cwd=self.cwd, env=self.env(), capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(self.snapshot(), before)
            self.assertEqual(r.returncode, 1, (r.stdout, r.stderr))
            doc = json.loads(r.stdout)
            self.assertIn(doc["checks"]["scanner"]["result"], ("fail", "error"))
            self.assertEqual(doc["checks"]["archive"]["result"], "pass")
            self.assertEqual(doc["checks"]["broker"]["result"], "pass")
            self.assertIsNot(doc["receipts_enabled"], False)

        scanner.unlink()
        run()
        good = {"result": "pass", "host_only": True, "receipts_enabled": False, "issues": []}
        outputs = [
            "print('not json')",
            "raise SystemExit(0)",
            f"print({json.dumps(good)!r})\nraise SystemExit(1)",
            f"print({json.dumps(dict(good, receipts_enabled=None))!r})",
            f"print({json.dumps(dict(good, receipts_enabled=True))!r})",
        ]
        for output in outputs:
            with self.subTest(output=output):
                scanner.write_text(output + "\n", encoding="utf-8")
                run()

    def test_refused_roots(self):
        link = self.base / "link"
        link.symlink_to(self.root, target_is_directory=True)
        for root in ("/", "/usr", self.base / "missing", link):
            with self.subTest(root=str(root)):
                doc = self.run_check(2, root=root)
                self.assertEqual(doc["result"], "error")
                self.assertEqual(self.results(doc),
                                 {"archive": "error", "broker": "error", "scanner": "error"})


if __name__ == "__main__":
    unittest.main()
