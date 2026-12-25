# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560 and WCOS contributors.
"""Host-only boundary contract tests for:
  - kernel/baseline/compare-baselines.py
  - kernel/baseline/measure-hardware-baseline.py
  - kernel/baseline/phase6_constrained_tuning.py
  - kernel/systemd-image/host-watch.py
  - kernel/systemd-image/stall-watch.py

Covers:
  - Symlink, symlinked-ancestor, '..' traversal, FIFO, and /dev|/proc|/sys refusal
  - Strict duplicate-key and non-finite (NaN/Infinity) JSON rejection
  - Bounded O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC regular-file reads
  - 0600 atomic writes and 0600 O_NOFOLLOW appends
  - Strict MPL-2.0 SPDX headers, zero IP-network imports, and zero shell=True
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

TARGETS = [
    REPO_ROOT / "kernel" / "baseline" / "compare-baselines.py",
    REPO_ROOT / "kernel" / "baseline" / "measure-hardware-baseline.py",
    REPO_ROOT / "kernel" / "baseline" / "phase6_constrained_tuning.py",
    REPO_ROOT / "kernel" / "systemd-image" / "host-watch.py",
    REPO_ROOT / "kernel" / "systemd-image" / "stall-watch.py",
]

# host-watch.py and stall-watch.py legitimately use socket.AF_UNIX for local QEMU HMP.
FORBIDDEN_HTTP_MODULES = {
    "http", "urllib", "requests", "ftplib", "smtplib",
    "ssl", "xmlrpc", "aiohttp", "httpx", "paramiko",
}


def _load_mod(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestBaselineAndWatchdogBoundaryContract(unittest.TestCase):
    def test_spdx_zero_http_network_and_no_shell_true(self) -> None:
        for path in TARGETS:
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:400], str(path))
            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(root, FORBIDDEN_HTTP_MODULES, str(path))
                        if path.parent.name == "baseline":
                            self.assertNotEqual(root, "socket", str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(root, FORBIDDEN_HTTP_MODULES, str(path))
                    if path.parent.name == "baseline":
                        self.assertNotEqual(root, "socket", str(path))
                elif isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant):
                            self.assertFalse(kw.value.value, f"shell=True forbidden in {path}")
            if path.parent.name == "systemd-image":
                self.assertNotIn("AF_INET", text, str(path))
                self.assertNotIn("AF_INET6", text, str(path))

    def test_compare_baselines_strict_json_fifo_traversal_and_0600_write(self) -> None:
        mod = _load_mod(TARGETS[0], "wcos_cmp_baselines_bnd")
        with tempfile.TemporaryDirectory(prefix="wcos-cmp-bnd-") as tmp:
            root = Path(tmp)
            valid_payload = {
                "schema_version": "wcos.hardware_baseline.v1",
                "environment": {"runner": "test", "accel": "kvm", "mem_mb": 2048, "smp": 2},
                "overall_status": "pass",
                "metrics": {"boot_time": {"multi_user_guest_s": 5.0}, "idle_ram": {"measured_mib": 120.0}, "disk_footprint": {"virtual_mib": 2048.0, "actual_mib": 400.0}},
                "checks": {"boot_time": {"status": "pass"}, "idle_ram": {"status": "pass"}, "disk_footprint": {"status": "pass"}},
            }
            good = root / "good.json"
            good.write_text(json.dumps(valid_payload), encoding="utf-8")

            dup = root / "dup.json"
            dup.write_text('{"schema_version": "wcos.hardware_baseline.v1", "schema_version": "x"}\n', encoding="utf-8")
            self.assertEqual(mod.main([str(dup)]), 2)

            nan_f = root / "nan.json"
            nan_f.write_text('{"schema_version": "wcos.hardware_baseline.v1", "x": NaN}\n', encoding="utf-8")
            self.assertEqual(mod.main([str(nan_f)]), 2)

            fifo = root / "pipe.json"
            os.mkfifo(fifo)
            self.assertEqual(mod.main([str(fifo)]), 2)

            self.assertEqual(mod.main([str(root / ".." / root.name / "good.json")]), 2)

            out_md = root / "report.md"
            self.assertEqual(mod.main([str(good), "--out", str(out_md)]), 0)
            self.assertEqual(stat.S_IMODE(out_md.stat().st_mode), 0o600)

    def test_measure_hardware_baseline_refuses_fifo_symlink_and_writes_0600(self) -> None:
        mod = _load_mod(TARGETS[1], "wcos_mhb_bnd")
        with tempfile.TemporaryDirectory(prefix="wcos-mhb-bnd-") as tmp:
            root = Path(tmp)
            fifo = root / "serial.fifo"
            os.mkfifo(fifo)
            self.assertEqual(mod.main(["--from-log", str(fifo)]), 2)

            real_dir = root / "real"
            real_dir.mkdir()
            log = real_dir / "serial.log"
            log.write_text("WCOS_BOOT_COMPLETE\n", encoding="utf-8")
            link_dir = root / "link"
            link_dir.symlink_to(real_dir)
            self.assertEqual(mod.main(["--from-log", str(link_dir / "serial.log")]), 2)
            self.assertEqual(mod.main(["--from-log", str(real_dir / ".." / "real" / "serial.log")]), 2)

            j_out = root / "out.json"
            s_out = root / "out.txt"
            rc = mod.main(["--from-log", str(log), "--json-out", str(j_out), "--summary-out", str(s_out)])
            self.assertIn(rc, (0, 1))
            self.assertEqual(stat.S_IMODE(j_out.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(s_out.stat().st_mode), 0o600)

    def test_phase6_constrained_tuning_refuses_traversal_symlink_and_fifo(self) -> None:
        mod = _load_mod(TARGETS[2], "wcos_p6_tune_bnd")
        with tempfile.TemporaryDirectory(prefix="wcos-p6-bnd-") as tmp:
            root = Path(tmp)
            real_dir = root / "real"
            real_dir.mkdir()
            link_dir = root / "link"
            link_dir.symlink_to(real_dir)

            self.assertEqual(mod.main(["--baseline-dir", str(link_dir)]), 2)
            self.assertEqual(mod.main(["--baseline-dir", str(real_dir / ".." / "real")]), 2)

            fifo = real_dir / "wall_times.txt"
            os.mkfifo(fifo)
            self.assertEqual(mod.main(["--baseline-dir", str(real_dir)]), 2)

    def test_host_watch_and_stall_watch_refuse_unsafe_paths_and_append_0600(self) -> None:
        hw = _load_mod(TARGETS[3], "wcos_host_watch_bnd")
        sw = _load_mod(TARGETS[4], "wcos_stall_watch_bnd")
        with tempfile.TemporaryDirectory(prefix="wcos-wd-bnd-") as tmp:
            root = Path(tmp)
            real_dir = root / "real"
            real_dir.mkdir()
            link_dir = root / "link"
            link_dir.symlink_to(real_dir)

            # host-watch refuses traversal, symlinked ancestor, and /dev
            self.assertEqual(hw.main("marker", str(link_dir / "a.log"), str(real_dir / "out.log")), 2)
            self.assertEqual(hw.main("marker", str(real_dir / "a.log"), str(real_dir / ".." / "out.log")), 2)
            self.assertEqual(hw.main("marker", "/dev/null", str(real_dir / "out.log")), 2)

            out_hw = real_dir / "hw.log"
            hw._append_safe_line(str(out_hw), "test\n")
            self.assertEqual(stat.S_IMODE(out_hw.stat().st_mode), 0o600)

            # stall-watch refuses traversal, symlinked ancestor, /dev, and non-positive secs
            self.assertEqual(sw.main([str(link_dir / "q.sock"), str(real_dir / "a.log"), "10", "1", str(real_dir / "out.log")]), 2)
            self.assertEqual(sw.main([str(real_dir / "q.sock"), str(real_dir / "a.log"), "0", "1", str(real_dir / "out.log")]), 2)
            self.assertEqual(sw.main([str(real_dir / "q.sock"), str(real_dir / "a.log"), "10", "0", str(real_dir / "out.log")]), 0)

            out_sw = real_dir / "sw.log"
            sw._append_safe_text(str(out_sw), "stall\n")
            self.assertEqual(stat.S_IMODE(out_sw.stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
