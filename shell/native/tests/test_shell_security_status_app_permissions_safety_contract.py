#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: Security Status shows read-only per-app permissions as plain
text and hides every permission when the supplied data is degraded or invalid."""

from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"
PANEL = SRC / "security_panel.rs"
PROTO = REPO / "security/scanner-proto"

HARNESS = r"""
fn hex(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let result = if args[1] == "--env" {
        app_permissions::from_env()
    } else {
        app_permissions::load(std::path::Path::new(&args[1]))
    };
    match result {
        None => println!("legacy"),
        Some(app_permissions::Section::Error(e)) => println!("error\t{}", hex(e)),
        Some(app_permissions::Section::Apps(apps)) => {
            println!("apps");
            for a in apps {
                println!("{}\t{}\t{}\t{}", hex(&a.title), hex(&a.allowed), hex(&a.denied),
                         hex(a.ask.as_deref().unwrap_or("")));
            }
        }
    }
}
"""


def load_module(name: str):
    spec = importlib.util.spec_from_file_location(name, PROTO / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SecurityStatusAppPermissionsContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="wcos-sec-permissions-", dir="/tmp")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.base = Path(cls._tmp.name).resolve()
        previous = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        try:
            cls.ap = load_module("app_permissions")
            cls.sc = load_module("security_center_status")
        finally:
            sys.dont_write_bytecode = previous

        store = cls.ap.empty_store(100)
        cls.ap.register_app(store, "org.example.notes", display_name="Notes & Lists",
                            origin="linux", timestamp_unix=100)
        cls.ap.register_app(store, "org.example.recorder", display_name="<b>Recorder</b>",
                            origin="wine", timestamp_unix=100)
        cls.ap.set_capability(store, "org.example.notes", "documents", "allow", timestamp_unix=100)
        cls.ap.set_capability(store, "org.example.recorder", "microphone", "allow", timestamp_unix=100)
        cls.ap.set_capability(store, "org.example.recorder", "network", "ask", timestamp_unix=100)
        cls.store = cls.base / "store.json"
        cls.store.write_text(json.dumps(store), encoding="utf-8")
        cls.report = cls.sc.build_status(permissions_store_path=cls.store, now_fn=lambda: 100)
        cls.legacy = cls.sc.build_status(now_fn=lambda: 100)

        src = PANEL.read_text(encoding="utf-8")
        start = src.index("// BEGIN app permissions reader")
        end = src.index("// END app permissions reader")
        modules = [
            f"#[path = {json.dumps(str(SRC / (name + '.rs')))}]\nmod {name};"
            for name in ("json", "text")
        ]
        harness = cls.base / "harness.rs"
        harness.write_text(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n"
            + "\n".join(modules) + "\n" + src[start:end] + "\n" + HARNESS,
            encoding="utf-8",
        )
        if shutil.which("rustc") is None:
            raise AssertionError("rustc is required to compile the permissions reader")
        cls.binary = cls.base / "harness"
        cmd = ["rustc", "--edition=2021", "-o", str(cls.binary), str(harness)]
        if shutil.which("nice"):
            cmd = ["nice", "-n", "19"] + cmd
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise AssertionError(result.stderr)

    def setUp(self):
        self.path = self.base / "status.json"
        if self.path.is_symlink() or self.path.exists():
            self.path.unlink()

    def run_path(self, path):
        result = subprocess.run([str(self.binary), str(path)], capture_output=True,
                                text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        if lines[0] == "legacy":
            return ("legacy", [])
        rows = [
            [bytes.fromhex(part).decode("utf-8") for part in line.split("\t")]
            for line in lines[1:]
        ]
        return (lines[0], rows) if lines[0] == "apps" else (
            "error", [bytes.fromhex(lines[0].split("\t", 1)[1]).decode("utf-8")]
        )

    def read(self, data):
        if isinstance(data, bytes):
            self.path.write_bytes(data)
        elif isinstance(data, str):
            self.path.write_text(data, encoding="utf-8")
        else:
            self.path.write_text(json.dumps(data), encoding="utf-8")
        return self.run_path(self.path)

    def assert_error(self, data, contains=None):
        kind, rows = self.read(data)
        self.assertEqual(kind, "error", rows)
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0].startswith("Error:"), rows)
        self.assertIn("No permissions are shown.", rows[0])
        if contains:
            self.assertIn(contains, rows[0])

    def test_01_generated_report_shows_each_app_and_capabilities(self):
        before = self.store.read_bytes()
        kind, rows = self.read(self.report)
        self.assertEqual(kind, "apps")
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0][0], "Notes & Lists (org.example.notes)")
        self.assertEqual(rows[0][1], "Allowed: Documents")
        self.assertEqual(
            rows[0][2],
            "Denied: Microphone, Camera, Screen capture, Network, Downloads, Pictures, "
            "Removable drives, USB input devices, Start automatically",
        )
        self.assertEqual(rows[0][3], "")
        self.assertEqual(rows[1][0], "<b>Recorder</b> (org.example.recorder)")
        self.assertEqual(rows[1][1], "Allowed: Microphone")
        self.assertNotIn("Network", rows[1][1])
        self.assertEqual(rows[1][3], "Ask first: Network")
        self.assertEqual(self.store.read_bytes(), before)
        # Unrelated degraded services don't invalidate valid permissions data.
        self.assertEqual(self.report["overall"], "degraded")

    def test_02_older_reports_remain_supported(self):
        self.assertNotIn("app_permissions", self.legacy)
        self.assertEqual(self.read(self.legacy), ("legacy", []))
        self.assertEqual(self.read({"engine": "ready"}), ("legacy", []))

    def test_03_degraded_security_data_shows_error(self):
        corrupt = self.base / "corrupt.json"
        corrupt.write_text("{broken", encoding="utf-8")
        link = self.base / "store-link.json"
        if not link.is_symlink():
            link.symlink_to(self.store)
        for source in (self.base / "absent.json", corrupt, link):
            with self.subTest(source=source.name):
                data = self.sc.build_status(permissions_store_path=source, now_fn=lambda: 100)
                self.assertEqual(data["app_permissions"]["status"], "degraded")
                self.assert_error(data, "degraded")

        data = copy.deepcopy(self.report)
        data["app_permissions"]["status"] = "degraded"
        self.assert_error(data, "degraded")
        data = copy.deepcopy(self.report)
        data["reasons"].append("app_permissions_invalid")
        self.assert_error(data, "degraded")
        del data["app_permissions"]
        self.assert_error(data, "degraded")

    def test_04_malformed_permissions_hide_all_apps(self):
        def p(d):
            return d["app_permissions"]

        def app(d):
            return p(d)["summary"]["apps"][1]

        mutations = [
            lambda d: d.update(app_permissions=None),
            lambda d: d.update(app_permissions=[]),
            lambda d: d.update(schema="unknown"),
            lambda d: d.update(schema_version=2),
            lambda d: d.update(overall="unknown"),
            lambda d: d.update(reasons="bad"),
            lambda d: d.pop("reasons"),
            lambda d: d.update(network_io=True),
            lambda d: p(d).update(status="unknown"),
            lambda d: p(d).update(read_only=False),
            lambda d: p(d).update(fail_closed=True),
            lambda d: p(d).update(reason="unexpected"),
            lambda d: p(d).update(granted_count=99),
            lambda d: p(d).update(granted_count=True),
            lambda d: p(d).update(granted_permissions=[]),
            lambda d: p(d)["granted_permissions"].append(
                {"app_id": "org.example.notes", "capability": "camera"}),
            lambda d: p(d).pop("summary"),
            lambda d: p(d)["summary"].update(schema="unknown"),
            lambda d: p(d)["summary"].update(schema_version=2),
            lambda d: p(d)["summary"].update(default_policy="allow"),
            lambda d: p(d)["summary"].update(telemetry_enabled=True),
            lambda d: p(d)["summary"].update(apps={}),
            lambda d: p(d)["summary"]["capabilities"].pop(),
            lambda d: p(d)["summary"]["apps"].append(copy.deepcopy(app(d))),
            lambda d: app(d).update(app_id="../bad"),
            lambda d: app(d).update(display_name=None),
            lambda d: app(d).update(display_name="bad\nname"),
            lambda d: app(d).update(origin="unknown"),
            lambda d: app(d).update(updated_unix=-1),
            lambda d: app(d)["capabilities"].update(camera=True),
            lambda d: app(d)["capabilities"].update(camera="granted"),
            lambda d: app(d)["capabilities"].update(unknown="allow"),
            lambda d: app(d)["capabilities"].pop("camera"),
        ]
        for i, mutate in enumerate(mutations):
            with self.subTest(mutation=i):
                data = copy.deepcopy(self.report)
                mutate(data)
                self.assert_error(data)
        raw = json.dumps(self.report)
        self.assert_error(raw[:-1] + ', "app_permissions": null}')
        for bad in ("{broken", "", "[]", b"\xff\xfe", raw + "\0"):
            with self.subTest(bad=repr(bad)[:30]):
                self.assert_error(bad)

    def test_05_empty_permissions_and_display_cleaning(self):
        empty = self.base / "empty-store.json"
        empty.write_text(json.dumps(self.ap.empty_store(100)), encoding="utf-8")
        data = self.sc.build_status(permissions_store_path=empty, now_fn=lambda: 100)
        self.assertEqual(self.read(data), ("apps", []))
        data = copy.deepcopy(self.report)
        data["app_permissions"]["summary"]["apps"][0]["display_name"] = "Notes\u202e & Lists"
        kind, rows = self.read(data)
        self.assertEqual(kind, "apps")
        self.assertEqual(rows[0][0], "Notes & Lists (org.example.notes)")

    def test_06_unsafe_or_missing_files_fail_closed(self):
        self.read(self.report)
        link = self.base / "status-link.json"
        if not link.is_symlink():
            link.symlink_to(self.path)
        fifo = self.base / "fifo"
        if not fifo.exists():
            os.mkfifo(fifo)
        for path in (link, fifo, self.base, self.base / "missing.json",
                     Path("/dev/null"), self.base / ".." / self.base.name / "status.json"):
            with self.subTest(path=str(path)):
                kind, rows = self.run_path(path)
                self.assertEqual(kind, "error")
                self.assertIn("No permissions are shown.", rows[0])
        self.assert_error(json.dumps(self.report) + " " * (64 * 1024))

    def test_07_environment_input_and_plain_text_read_only_window(self):
        env = dict(os.environ)
        env.pop("WCOS_SECURITY_STATUS_FILE", None)

        def run():
            result = subprocess.run([str(self.binary), "--env"], env=env,
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout.splitlines()[0]

        self.assertEqual(run(), "legacy")
        self.read(self.report)
        env["WCOS_SECURITY_STATUS_FILE"] = str(self.path)
        self.assertEqual(run(), "apps")

        src = PANEL.read_text(encoding="utf-8")
        render = src.split("fn render(&self, state: &ClientState)", 1)[1]
        render = render.split("const MAX_SNAPSHOT_BYTES", 1)[0]
        section = render.split("app_permissions::from_env()", 1)[1]
        self.assertIn("App permissions (read-only)", section)
        self.assertIn("plain_label(", section)
        for forbidden in ("gtk::Button", "gtk::Switch", "gtk::CheckButton", "set_markup"):
            self.assertNotIn(forbidden, section)
        label = src.split("fn plain_label", 1)[1].split("pub struct SecurityPanel", 1)[0]
        self.assertIn("l.set_use_markup(false);", label)
        self.assertIn("l.set_text(text);", label)

        reader = src.split("// BEGIN app permissions reader", 1)[1].split(
            "// END app permissions reader", 1)[0]
        for pattern in (r"\bunsafe\b", r"\.unwrap\s*\(", r"\.expect\s*\(", r"\bstd::net\b",
                        r"https?://", r"\.write\s*\(", r"fs::write", r"Command::"):
            self.assertIsNone(re.search(pattern, reader), pattern)
        for path in (PANEL, Path(__file__)):
            self.assertIn("SPDX-License-Identifier: MPL-2.0",
                          "\n".join(path.read_text(encoding="utf-8").splitlines()[:3]))


if __name__ == "__main__":
    unittest.main()
