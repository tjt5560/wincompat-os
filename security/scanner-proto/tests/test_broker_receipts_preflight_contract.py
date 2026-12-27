#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone contract for the read-only broker receipts preflight."""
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
CHECK = PROTO / "broker_receipts_preflight.py"
RECEIPTS = "/var/lib/wcos-security/receipts"


class BrokerReceiptsPreflight(unittest.TestCase):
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

    def run_check(self, expected=0, root=None):
        before = self.snapshot()
        r = subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", str(CHECK),
             str(self.root if root is None else root)],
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

    def dropin(self, body, name="10-receipts.conf", directory="/etc/systemd/system"):
        return self.write(f"{directory}/wcos-security-broker.service.d/{name}", "[Service]\n" + body)

    def grant(self):
        self.dropin(f"ReadWritePaths={RECEIPTS}\n")
        self.write("/etc/tmpfiles.d/wcos-broker-receipts.conf",
                   "d /var/lib/wcos-security 0700 root root -\n"
                   f"d {RECEIPTS} 0700 root root -\n")

    def test_default_staged_image_reports_missing_write_permission(self):
        doc = self.run_check(1)
        self.assertEqual(doc["result"], "fail")
        self.assertIs(doc["receipts_enabled"], False)
        self.assertEqual(self.codes(doc), ["missing_write_permission"])
        self.assertFalse(doc["write_access"]["writable"])
        self.assertEqual(doc["write_access"]["directory"], RECEIPTS)
        self.assertFalse(self.path(RECEIPTS).exists())

    def test_optional_dropin_and_tmpfiles_make_preflight_pass(self):
        self.grant()
        doc = self.run_check()
        self.assertEqual(doc["result"], "pass")
        self.assertIs(doc["receipts_enabled"], False)
        self.assertTrue(doc["write_access"]["writable"])
        self.assertEqual(doc["write_access"]["directory_state"], "created_at_boot")
        self.assertEqual(doc["write_access"]["tmpfiles"], "/etc/tmpfiles.d/wcos-broker-receipts.conf")

        self.path(RECEIPTS).mkdir(parents=True, mode=0o700)
        self.path(RECEIPTS).chmod(0o700)
        self.path("/etc/tmpfiles.d/wcos-broker-receipts.conf").unlink()
        doc = self.run_check()
        self.assertEqual(doc["write_access"]["directory_state"], "present")

    def test_missing_or_misplaced_receipts_module(self):
        self.grant()
        module = self.path("/usr/lib/wcos/security/app_receipts.py")
        elsewhere = self.path("/usr/lib/wcos/app_receipts.py")
        module.rename(elsewhere)
        doc = self.run_check(1)
        self.assertEqual(self.codes(doc), ["missing_file"])
        self.assertEqual(doc["issues"][0]["path"], "/usr/lib/wcos/security/app_receipts.py")
        module.write_text("def unrelated():\n    pass\n", encoding="utf-8")
        self.assertEqual(self.codes(self.run_check(1)), ["invalid_module"])
        module.write_text("def broken(:\n", encoding="utf-8")
        self.assertEqual(self.codes(self.run_check(1)), ["invalid_module"])

    def test_missing_directory_or_uninstalled_dropin_does_not_grant_access(self):
        self.write("/opt/optional/10-receipts.conf", f"[Service]\nReadWritePaths={RECEIPTS}\n")
        self.assertIn("missing_write_permission", self.codes(self.run_check(1)))

        self.dropin(f"ReadWritePaths={RECEIPTS}\n")
        codes = self.codes(self.run_check(1))
        self.assertIn("missing_service_path", codes)
        self.assertIn("missing_write_permission", codes)

        self.dropin(f"ReadWritePaths=-{RECEIPTS}\n")
        codes = self.codes(self.run_check(1))
        self.assertNotIn("missing_service_path", codes)
        self.assertIn("missing_write_permission", codes)

    def test_dropin_order_resets_and_restrictions(self):
        self.grant()
        self.dropin("ReadWritePaths=\n", name="20-reset.conf")
        self.assertIn("missing_write_permission", self.codes(self.run_check(1)))
        self.path("/etc/systemd/system/wcos-security-broker.service.d/20-reset.conf").unlink()

        for restriction in ("ReadOnlyPaths", "InaccessiblePaths"):
            with self.subTest(restriction=restriction):
                p = self.dropin(f"{restriction}={RECEIPTS}\n", name="30-restrict.conf")
                doc = self.run_check(1)
                self.assertFalse(doc["write_access"]["writable"])
                p.unlink()

        self.dropin("ReadWritePaths=/var/lib/wcos-security/other\n",
                    directory="/usr/lib/systemd/system")
        self.assertEqual(self.run_check()["result"], "pass")

        self.dropin("ReadWritePaths=\nReadWritePaths=/var/lib/wcos-security/receipts-other\n",
                    name="40-similar.conf")
        self.assertIn("missing_write_permission", self.codes(self.run_check(1)))

    def test_unsafe_directories_and_symlinks(self):
        self.grant()
        directory = self.path(RECEIPTS)
        directory.mkdir(parents=True)
        directory.chmod(0o555)
        self.path("/etc/tmpfiles.d/wcos-broker-receipts.conf").unlink()
        self.dropin(f"ReadWritePaths=-{RECEIPTS}\n")
        self.assertIn("directory_not_writable", self.codes(self.run_check(1)))
        directory.chmod(0o777)
        self.assertIn("directory_not_private", self.codes(self.run_check(1)))
        directory.chmod(0o700)
        directory.rmdir()

        outside = self.base / "outside"
        outside.mkdir()
        directory.symlink_to(outside, target_is_directory=True)
        self.assertIn("unsafe_path", self.codes(self.run_check(1)))
        directory.unlink()

        module = self.path("/usr/lib/wcos/security/app_receipts.py")
        module.unlink()
        module.symlink_to(PROTO / "app_receipts.py")
        self.assertIn("unsafe_path", self.codes(self.run_check(1)))

    def test_enabled_or_invalid_configuration_is_reported_without_changes(self):
        self.grant()
        config = self.path("/etc/wcos/security/broker.json")
        cfg = json.loads(config.read_text(encoding="utf-8"))
        cfg["receipts_store"] = RECEIPTS + "/receipts.jsonl"
        config.write_text(json.dumps(cfg), encoding="utf-8")
        doc = self.run_check(1)
        self.assertIs(doc["receipts_enabled"], True)
        self.assertEqual(self.codes(doc), ["receipts_enabled"])

        config.write_text('{"receipts_store": "", "receipts_store": ""}', encoding="utf-8")
        self.assertEqual(self.codes(self.run_check(1)), ["invalid_config"])

    def test_missing_service_and_refused_roots(self):
        self.path("/usr/lib/systemd/system/wcos-security-broker.service").unlink()
        self.assertIn("missing_service", self.codes(self.run_check(1)))
        self.assertEqual(self.run_check(2, root="/")["result"], "error")
        self.assertEqual(self.run_check(2, root="/usr")["result"], "error")
        link = self.base / "link"
        link.symlink_to(self.root, target_is_directory=True)
        self.assertEqual(self.run_check(2, root=link)["result"], "error")


if __name__ == "__main__":
    unittest.main()
