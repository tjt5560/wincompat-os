#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: launcher-written Wine mappings to alerts and receipts."""
from __future__ import annotations

import contextlib
import errno
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]


def load(name, relative):
    loader = importlib.machinery.SourceFileLoader(name, str(ROOT / relative))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    loader.exec_module(mod)
    return mod


L = load("wcos_launcher_mapping_integration_fixture",
         "compat/launcher/tests/test_launcher_wine_mapping_contract.py")
W = load("wcos_launcher_mapping_integration_events",
         "testing/contracts/test_wine_attribution_alerts_integration_contract.py")


class LauncherWineMappingAlertsIntegrationContract(unittest.TestCase):
    def setUp(self):
        self.l = L.WineMappingContract("test_disabled_by_default")
        self.l.setUp()
        self.addCleanup(self.cleanup_launcher)
        self.w = W.WineAttributionAlertsIntegrationContract("test_attribution_is_disabled_by_default")
        self.w.setUp()
        self.addCleanup(self.w.doCleanups)
        # Consume the launcher's own file directly; never construct a mapping here.
        self.w.mapping = self.l.mapping
        self.w.set_boot(Path("/proc/sys/kernel/random/boot_id").read_text().strip())
        self.stderr = io.StringIO()
        redirect = contextlib.redirect_stderr(self.stderr)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)

    def cleanup_launcher(self):
        try:
            self.l.tearDown()
        finally:
            self.l.doCleanups()

    def start(self, *names):
        for name in names:
            self.l.launch(name)
        for name in names:
            self.l.wait(lambda name=name: (self.l.t / (name + ".scanning")).exists())
        for name in names:
            self.l.allow(name)

    def mapped(self, *names):
        expected = set()

        def ready():
            pids = set()
            for name in names:
                for role in ("root", "child"):
                    pid = self.l.pid(name, role)
                    if not pid:
                        return False
                    pids.add(pid)
            expected.clear()
            expected.update(pids)
            return expected == {e["pid"] for e in self.l.active()}

        self.l.wait(ready)
        return expected

    def snapshot(self, pid):
        start, uid = L.identity(pid)
        self.w.set_process(pid, start=start, uid=uid)

    def events(self, pids, burst=False):
        actions = []
        now = time.time()
        for pid in pids:
            if burst:
                for i in range(12):
                    actions.append(("write", pid, f"HiddenDocuments/hidden-document-{pid}-{i}.txt", now))
            else:
                actions.append(("write", pid, ".config/autostart/hidden-launch.desktop", now))
        return self.w.produce(actions)

    def consume(self, events, expected, mapped=True):
        if not mapped and not self.l.mapping.exists():
            folder = self.w.new_dir()
            alerts = folder / "alerts.jsonl"
            store = folder / "receipts" / "receipts.jsonl"
            cli = self.w.cli(
                "event_consumer.py", events, "--strict",
                "--alerts-out", alerts, "--receipts-store", store,
            )
            self.assertEqual(cli.returncode, 1, cli.stdout + cli.stderr)
            self.assertEqual(cli.stderr, "")
            result = {"alerts": W.rows(alerts), "receipts": W.rows(store), "store": store}
            self.assertFalse(self.l.mapping.exists())
        else:
            result = self.w.consume(events, mapped=mapped)
        actual = [(a["rule_id"], a["pid"], a["app_id"]) for a in result["alerts"]]
        self.assertEqual(actual, expected)
        self.assertEqual(len(result["receipts"]), len(expected))
        for alert, receipt in zip(result["alerts"], result["receipts"]):
            self.assertEqual(receipt["app_id"], alert["app_id"].replace("wine:", "wine.", 1))
            self.assertEqual(receipt["event_type"], "file_touch_summary")
            self.assertIn(alert["rule_id"], receipt["summary"])
            self.assertFalse(receipt["telemetry_enabled"])
        if result["receipts"]:
            args = ["--receipts-store", result["store"]]
            for flag in ("broker-status", "defs-dir", "keys-dir", "quarantine-dir",
                         "alerts-log", "exclusions-file"):
                args += ["--" + flag, self.w.base / ("unused-" + flag)]
            status = self.w.cli("security_center_status.py", *args)
            self.assertEqual(status.returncode, 0, status.stdout + status.stderr)
            center = json.loads(status.stdout)["app_receipts"]
            self.assertEqual(center["status"], "ok")
            self.assertEqual(
                sorted((r["app_id"], r["summary"]) for r in center["receipts"]),
                sorted((r["app_id"], r["summary"]) for r in result["receipts"]),
            )
            for text in (result["store"].read_text(encoding="utf-8"), json.dumps(center)):
                self.assertNotIn(str(self.l.t), text)
                self.assertNotIn(W.USER, text)
        else:
            self.assertFalse(result["store"].exists())
        return result

    def startup(self, pid, app=W.LINUX_APP):
        return ("WCOS-BEH-002", pid, app)

    def block(self, name):
        self.l.launch(name)
        self.l.wait(lambda: (self.l.t / (name + ".scanning")).exists())
        (self.l.t / (name + ".verdict")).write_text("blocked")
        self.l.wait(lambda: name in self.l.results)
        self.assertEqual(self.l.results[name], 126)
        self.assertIsNone(self.l.pid(name))
        self.assertIsNone(self.l.pid(name, "child"))

    def test_concurrent_launches_produce_distinct_alerts_and_receipts(self):
        l = self.l
        conf = l.t / "launcher.conf"
        conf.write_text("wine_mapping = %s\n" % json.dumps(str(l.mapping)), encoding="utf-8")
        l.conf["wine_mapping"] = L.H.load_conf(str(conf), True)["wine_mapping"]

        for name in ("alpha", "beta"):
            l.launch(name)
        for name in ("alpha", "beta"):
            l.wait(lambda name=name: (l.t / (name + ".scanning")).exists())
        self.assertFalse(l.mapping.exists())
        for name in ("beta", "alpha"):
            l.allow(name)
        self.mapped("alpha", "beta")

        alpha = l.pid("alpha")
        alpha_child = l.pid("alpha", "child")
        beta = l.pid("beta")
        beta_child = l.pid("beta", "child")
        for pid in (alpha, alpha_child, beta, beta_child):
            self.snapshot(pid)
        unknown = l.server.pid
        self.snapshot(unknown)

        events = self.events([alpha, alpha_child, beta, beta_child, unknown])
        recorded = W.rows(events)
        for event in recorded:
            start, uid = L.identity(event["pid"])
            self.assertEqual((event["process_start_time"], event["uid"]), (start, uid))
        self.consume(events, [
            self.startup(alpha, "wine:alpha.exe"),
            self.startup(alpha_child, "wine:alpha.exe"),
            self.startup(beta, "wine:beta.exe"),
            self.startup(beta_child, "wine:beta.exe"),
            self.startup(unknown),
        ])
        self.consume(events, [
            self.startup(pid) for pid in (alpha, alpha_child, beta, beta_child, unknown)
        ], mapped=False)
        self.consume(self.events([beta_child], burst=True), [
            ("WCOS-BEH-001", beta_child, "wine:beta.exe"),
        ])

        self.assertEqual(l.stop_app("alpha"), 7)
        self.assertEqual({e["pid"] for e in l.active()}, {beta, beta_child})
        self.consume(self.events([beta]), [self.startup(beta, "wine:beta.exe")])
        self.assertEqual(l.stop_app("beta"), 7)

    def test_exit_preserves_earlier_events_and_ends_later_attribution(self):
        l = self.l
        self.start("alpha")
        self.mapped("alpha")
        root, child = l.pid("alpha"), l.pid("alpha", "child")
        self.snapshot(root)
        self.snapshot(child)
        before = self.events([root, child])

        (l.t / "alpha.child.command").write_text("exit")
        l.wait(lambda: {e["pid"] for e in l.active()} == {root})
        after_child = self.events([root, child])
        self.consume(after_child, [
            self.startup(root, "wine:alpha.exe"),
            self.startup(child),
        ])

        self.assertEqual(l.stop_app("alpha"), 7)
        self.assertEqual(l.active(), [])
        self.assertTrue(all("valid_until" in e for e in l.entries()))
        after = self.events([root, child])
        self.consume(after, [self.startup(root), self.startup(child)])

        # A later launch must not remove the history needed for delayed consumption.
        self.start("beta")
        self.mapped("beta")
        beta = l.pid("beta")
        self.snapshot(beta)
        self.consume(before, [
            self.startup(root, "wine:alpha.exe"),
            self.startup(child, "wine:alpha.exe"),
        ])

        # Simulate reuse of the exited process ID by a different process.
        start, uid = L.identity(beta)
        old = next(e for e in l.entries() if e["pid"] == root)
        self.w.set_process(root, start=old["process_start_time"] + 1, uid=uid)
        self.consume(self.events([root, beta]), [
            self.startup(root),
            self.startup(beta, "wine:beta.exe"),
        ])
        self.assertEqual(l.stop_app("beta"), 7)

    @contextlib.contextmanager
    def failing_mapping_writes(self):
        real_replace = os.replace
        failures = []

        def replace(src, dst, *args, **kwargs):
            if os.fspath(dst) == self.l.mapping.name and kwargs.get("dst_dir_fd") is not None:
                failures.append(dst)
                raise OSError(errno.ENOSPC, "synthetic mapping write failure")
            return real_replace(src, dst, *args, **kwargs)

        with mock.patch.object(L.H.os, "replace", side_effect=replace):
            yield failures

    def test_initial_write_failure_keeps_blocked_apps_from_launching(self):
        l = self.l
        with self.failing_mapping_writes() as failures:
            self.block("denied")
            self.assertFalse(l.mapping.exists())

            self.start("alpha")
            l.wait(lambda: l.pid("alpha", "child"))
            l.wait(lambda: failures and "wine mapping unavailable" in self.stderr.getvalue())
            self.assertFalse(l.mapping.exists())

            self.block("blocked")
            l.preblocked = True
            l.launch("preblocked", conf=dict(l.conf, use_gate=False))
            l.wait(lambda: "preblocked" in l.results)
            self.assertEqual(l.results["preblocked"], 126)
            self.assertIsNone(l.pid("preblocked"))

            alpha = l.pid("alpha")
            self.snapshot(alpha)
            events = self.events([alpha])
            folder = self.w.new_dir()
            result = self.w.cli(
                "event_consumer.py", events, "--strict",
                "--wine-map", l.mapping,
                "--alerts-out", folder / "alerts.jsonl",
                "--receipts-store", folder / "receipts" / "receipts.jsonl",
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertFalse((folder / "alerts.jsonl").exists())
            self.assertFalse((folder / "receipts" / "receipts.jsonl").exists())
            self.consume(events, [self.startup(alpha)], mapped=False)
            self.assertEqual(l.stop_app("alpha"), 7)
            self.assertFalse(l.mapping.exists())
            self.assertEqual(list(l.private.iterdir()), [])

        self.start("recovered")
        self.mapped("recovered")
        recovered = l.pid("recovered")
        self.snapshot(recovered)
        self.consume(self.events([recovered]), [
            self.startup(recovered, "wine:recovered.exe"),
        ])
        self.assertEqual(l.stop_app("recovered"), 7)

    def test_failed_update_preserves_previous_mapping_and_scan_blocking(self):
        l = self.l
        self.start("alpha")
        self.mapped("alpha")
        alpha = l.pid("alpha")
        self.snapshot(alpha)
        before = l.mapping.read_bytes()

        with self.failing_mapping_writes() as failures:
            self.start("beta")
            l.wait(lambda: l.pid("beta", "child"))
            l.wait(lambda: failures and "wine mapping unavailable" in self.stderr.getvalue())
            self.block("blocked")
            self.assertEqual(l.mapping.read_bytes(), before)
            beta = l.pid("beta")
            self.snapshot(beta)
            self.consume(self.events([alpha, beta]), [
                self.startup(alpha, "wine:alpha.exe"),
                self.startup(beta),
            ])

        self.mapped("alpha", "beta")
        self.consume(self.events([alpha, beta]), [
            self.startup(alpha, "wine:alpha.exe"),
            self.startup(beta, "wine:beta.exe"),
        ])
        self.assertEqual(l.stop_app("beta"), 7)
        self.assertEqual(l.stop_app("alpha"), 7)

    def test_disabled_writer_leaves_alerts_and_receipts_unattributed(self):
        l = self.l
        self.assertEqual(L.H.DEFAULTS["wine_mapping"], "")
        l.launch("alpha", conf=dict(l.conf, wine_mapping=L.H.DEFAULTS["wine_mapping"]))
        l.allow("alpha")
        l.wait(lambda: l.pid("alpha", "child"))
        alpha = l.pid("alpha")
        self.snapshot(alpha)
        self.consume(self.events([alpha]), [self.startup(alpha)], mapped=False)
        self.assertEqual(l.stop_app("alpha"), 7)
        self.assertFalse(l.mapping.exists())


if __name__ == "__main__":
    unittest.main()
