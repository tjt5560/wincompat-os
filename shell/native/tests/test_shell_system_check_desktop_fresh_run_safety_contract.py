#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: the System Check desktop icon opens the GTK window and
Run System Check loads the report that the local checker just saved."""

from __future__ import annotations

import configparser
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
WINDOW = SRC / "system_check_window.rs"
DESKTOP = REPO / "shell/session/applications/org.wcos.SystemCheck.desktop"


def generate(repo: Path, base: Path) -> dict:
    for name in ("out", "sys", "proc", "dev", "fw"):
        (base / name).mkdir(exist_ok=True)
    for slot, cls, driver in (
        ("0000:00:02.0", "0x020000", True),
        ("0000:00:03.0", "0x040300", False),
        ("0000:00:04.0", "0x010802", True),
    ):
        dev = base / "sys/bus/pci/devices" / slot
        dev.mkdir(parents=True, exist_ok=True)
        (dev / "class").write_text(cls)
        (dev / "vendor").write_text("0x1234")
        (dev / "device").write_text("0x5678")
        if driver:
            (dev / "driver").mkdir(exist_ok=True)
    thermal = base / "sys/class/thermal/thermal_zone0"
    thermal.mkdir(parents=True, exist_ok=True)
    (thermal / "type").write_text("acpitz")
    (thermal / "temp").write_text("45500")
    dmesg = base / "dmesg"
    dmesg.write_text("")
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    cmd = [
        sys.executable, "-B", str(repo / "kernel/systemd-image/wcos_system_check.py"),
        "--json", "--out-dir", str(base / "out"),
        "--sysfs-root", str(base / "sys"), "--proc-root", str(base / "proc"),
        "--dev-root", str(base / "dev"), "--firmware-root", str(base / "fw"),
        "--dmesg-file", str(dmesg), "--no-live-dmesg",
        "--timestamp", "20261227T090000Z",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=60)
    if result.returncode != 0:
        raise RuntimeError(result.stderr or result.stdout)
    return json.loads(result.stdout)


HARNESS = r"""
use std::path::PathBuf;
use system_check::SystemCheckConsentStage;
use system_check_view::{SystemCheckViewEvent as E, SystemCheckViewModel};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let raw = std::fs::read_to_string(&args[1]).unwrap();
    let candidates: Vec<PathBuf> = args[2..].iter().map(PathBuf::from).collect();
    let mut view = SystemCheckViewModel::default();
    match system_check::read_fresh_report(&raw, &candidates) {
        Ok((path, summary)) => {
            view.load_summary(SystemCheckConsentStage::Confirmed, &summary).unwrap();
            let initial = view.snapshot().export_action.enabled;
            assert!(view.dispatch(E::Export).is_err());
            view.dispatch(E::DeclineTrustNotice).unwrap();
            let declined = view.snapshot().export_action.enabled;
            assert!(view.dispatch(E::Export).is_err());
            view.dispatch(E::AcknowledgeTrustNotice).unwrap();
            let acknowledged = view.snapshot().export_action.enabled;
            assert!(view.dispatch(E::Export).unwrap().is_some());
            view.dispatch(E::DeclineTrustNotice).unwrap();
            let declined_again = view.snapshot().export_action.enabled;
            assert!(view.snapshot().exported_summary.is_none());
            view.dispatch(E::AcknowledgeTrustNotice).unwrap();
            view.load_summary(SystemCheckConsentStage::Confirmed, &summary).unwrap();
            let reloaded = view.snapshot().export_action.enabled;
            println!("ok");
            println!("{}", path.display());
            println!("{} {} {} {} {}", initial, declined, acknowledged, declined_again, reloaded);
        }
        Err(_) => println!("error"),
    }
}
"""


def production(path: Path) -> str:
    return path.read_text(encoding="utf-8").split("#[cfg(test)]", 1)[0]


def function_body(src: str, signature: str) -> str:
    start = src.index(signature)
    brace = src.index("{", start)
    depth = 0
    for i in range(brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[brace : i + 1]
    raise AssertionError(f"unterminated function: {signature}")


class SystemCheckDesktopFreshRunSafetyContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="wcos-sc-desktop-", dir="/tmp")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.base = Path(cls._tmp.name)
        cls.report = generate(REPO, cls.base)
        cls.saved = cls.base / "out" / f"wcos-system-check-{cls.report['timestamp_utc']}" / "report.json"
        cls.raw = cls.saved.read_text(encoding="utf-8")
        if shutil.which("rustc") is None:
            raise AssertionError("rustc is required to compile the System Check adapter")
        modules = []
        for name in ("geometry", "json", "system_check", "system_check_view", "text", "theme", "wallpaper"):
            path = json.dumps(str(SRC / f"{name}.rs"))
            modules.append(f"#[path = {path}]\nmod {name};")
        harness = cls.base / "harness.rs"
        harness.write_text(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n" + "\n".join(modules) + "\n" + HARNESS,
            encoding="utf-8",
        )
        cls.binary = cls.base / "harness"
        cmd = ["rustc", "--edition=2021", "-o", str(cls.binary), str(harness)]
        if shutil.which("nice"):
            cmd = ["nice", "-n", "19"] + cmd
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise AssertionError(result.stderr)

    def setUp(self) -> None:
        self.saved.parent.mkdir(exist_ok=True)
        if self.saved.is_symlink() or self.saved.exists():
            self.saved.unlink()
        self.saved.write_text(self.raw, encoding="utf-8")

    def load(self, raw=None, candidates=None):
        inp = self.base / "printed.json"
        inp.write_text(self.raw if raw is None else raw, encoding="utf-8")
        args = [str(self.binary), str(inp)]
        args.extend(str(c) for c in (candidates or []))
        result = subprocess.run(args, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.splitlines()

    def desktop(self):
        cp = configparser.ConfigParser(interpolation=None, strict=True)
        cp.optionxform = str
        cp.read_string(DESKTOP.read_text(encoding="utf-8"))
        return cp

    def test_01_desktop_icon_opens_same_window_as_start(self) -> None:
        cp = self.desktop()
        de = cp["Desktop Entry"]
        self.assertEqual(de["Exec"], "/usr/libexec/wcos/wcos-shell --show-system-check")
        self.assertEqual(de["Terminal"], "false")
        self.assertEqual(de["X-WCOS-Live-Desktop"], "true")
        installer = (REPO / "kernel/systemd-image/desktop/install-desktop.sh").read_text(encoding="utf-8")
        self.assertIn('/usr/libexec/wcos/wcos-shell', installer)
        win = production(WINDOW)
        self.assertIn('pub const SHOW_SYSTEM_CHECK_FLAG: &str = "--show-system-check";', win)
        self.assertIn(".arg(SHOW_SYSTEM_CHECK_FLAG)", function_body(win, "pub fn open_from_start("))
        main = (SRC / "main.rs").read_text(encoding="utf-8")
        self.assertIn("system_check_window::launch_mode(&pre_args)", main)
        self.assertIn("return system_check_window::run(requested_run);", main)

    def test_02_desktop_run_action_still_requires_privacy_confirmation(self) -> None:
        cp = self.desktop()
        self.assertEqual(cp["Desktop Entry"]["Actions"], "RunSystemCheck;")
        action = cp["Desktop Action RunSystemCheck"]
        self.assertEqual(action["Name"], "Run System Check")
        self.assertEqual(action["Exec"], "/usr/libexec/wcos/wcos-shell --run-system-check")
        win = production(WINDOW)
        self.assertIn('pub const RUN_SYSTEM_CHECK_FLAG: &str = "--run-system-check";', win)
        build = function_body(win, "fn build_window(")
        self.assertEqual(build.count("me.start_check()"), 2)
        self.assertIn("cancel.grab_focus();", build)
        run = function_body(win, "pub fn run(")
        self.assertIn("build_window(app, requested_run)", run)
        self.assertNotIn("start_check", run)
        self.assertNotIn("run_launcher", run)

    def test_03_run_action_executes_existing_checker_and_reads_saved_report(self) -> None:
        win = production(WINDOW)
        default = function_body(win, "fn start_check(")
        self.assertIn("self.start_check_with_hardware(false)", default)
        shared = function_body(win, "fn start_check_with_hardware(")
        self.assertIn("run_launcher_with_hardware(consent, include_hardware)", shared)
        launcher = function_body(win, "fn run_launcher_with_hardware(")
        order = [
            "crate::system_check::authorized_hardware_diagnostics_argv(",
            "execute_launcher(&argv)",
            "crate::system_check::fresh_report_location(&raw)",
            "crate::system_check::read_fresh_report(&raw, &candidates)",
        ]
        positions = [launcher.index(item) for item in order]
        self.assertEqual(positions, sorted(positions))
        self.assertIn('let run = button("Run System Check");', win)
        self.assertLess(win.index("results.append(&run);"), win.index("results.append(&headline);"))
        self.assertIn("state.view.load_summary(consent, &summary)", win)
        checker = (REPO / "kernel/systemd-image/wcos_system_check.py").read_text(encoding="utf-8")
        for path in ("/run/wcos/usb-reports", "/mnt/wcos-persist", "/run/media", "/media", "/tmp"):
            self.assertIn(f'"{path}"', checker)
            self.assertIn(f'"{path}"', win)
        self.assertIn('bundle_dir / "report.json"', checker)

    def test_04_fresh_saved_report_loads_with_export_gated(self) -> None:
        out = self.load()
        self.assertEqual(out[0], "ok", out)
        self.assertEqual(out[1], str(self.saved))
        # Initial, declined, acknowledged, declined again, reloaded.
        self.assertEqual(out[2], "false false true false false")

    def test_05_scrubbed_location_resolves_to_matching_saved_report(self) -> None:
        data = json.loads(self.raw)
        data["bundle_dir"] = "/scrubbed/" + self.saved.parent.name
        data["persistence"] = "desktop"
        raw = json.dumps(data, indent=2, sort_keys=True) + "\n"
        self.saved.write_text(raw, encoding="utf-8")
        self.assertEqual(self.load(raw), ["error"])
        out = self.load(raw, [self.base / "missing", self.base / "out"])
        self.assertEqual(out[:2], ["ok", str(self.saved)])

    def test_06_missing_changed_or_symlinked_report_is_rejected(self) -> None:
        self.saved.unlink()
        self.assertEqual(self.load(candidates=[self.base / "out"]), ["error"])
        changed = json.loads(self.raw)
        changed["remediation_hints"] = []
        self.saved.write_text(json.dumps(changed), encoding="utf-8")
        self.assertEqual(self.load(candidates=[self.base / "out"]), ["error"])
        self.saved.unlink()
        target = self.base / "other.json"
        target.write_text(self.raw, encoding="utf-8")
        self.saved.symlink_to(target)
        self.assertEqual(self.load(candidates=[self.base / "out"]), ["error"])
        self.saved.unlink()

    def test_07_invalid_checker_output_is_rejected(self) -> None:
        for key, value in (
            ("timestamp_utc", "../../etc/passwd"),
            ("pii_scrubbed", False),
            ("telemetry_enabled", True),
            ("schema", "unknown"),
        ):
            with self.subTest(key=key):
                data = json.loads(self.raw)
                data[key] = value
                raw = json.dumps(data)
                self.saved.write_text(raw, encoding="utf-8")
                self.assertEqual(self.load(raw, [self.base / "out"]), ["error"])
        self.assertEqual(self.load("not json"), ["error"])

    def test_08_new_run_does_not_load_previous_report(self) -> None:
        data = json.loads(self.raw)
        data["timestamp_utc"] = "20261227T090100Z"
        data["bundle_dir"] = str(self.base / "out" / "wcos-system-check-20261227T090100Z")
        self.assertEqual(
            self.load(json.dumps(data), [self.base / "out"]),
            ["error"],
        )

    def test_09_window_and_loader_are_offline_and_safe(self) -> None:
        for rel in ("shell/native/src/system_check_window.rs", "shell/native/src/system_check.rs"):
            code = "\n".join(
                line for line in production(REPO / rel).splitlines()
                if not line.lstrip().startswith("//")
            )
            for pattern in (r"\bunsafe\b", r"\.unwrap\s*\(", r"\.expect\s*\(", r"\bstd::net\b", r"https?://"):
                self.assertIsNone(re.search(pattern, code), (rel, pattern))
        for path in (DESKTOP, Path(__file__)):
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(path.read_text(encoding="utf-8").splitlines()[:3]))


if __name__ == "__main__":
    unittest.main()
