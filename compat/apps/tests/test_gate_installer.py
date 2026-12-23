#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host unit tests for the DN-0005 real-installer scan-on-open gate fixture."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / "compat/apps/gate_installer")]
import guest_installer_gate as guest  # noqa: E402
import installer_gate_test as host  # noqa: E402

EICAR_STD_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


class FakeGate:
    """In-memory stand-in for GateController during host unit tests."""

    def __init__(self, deny_reason: str = "malicious") -> None:
        self.modes: list[str] = []
        self.current_mode = "off"
        self.deny_reason = deny_reason

    def set_mode(self, mode: str) -> dict:
        self.modes.append(mode)
        self.current_mode = mode
        return {"mode": mode, "systemctl_rc": 0}

    def read_denials(self) -> list[dict]:
        if self.current_mode != "deny" or not self.deny_reason:
            return []
        return [
            {
                "ts": "2026-12-22T17:20:00Z",
                "action": "deny",
                "reason": self.deny_reason,
                "path": "/home/wcos-app/.wine/drive_c/wcos-inst-gate-deny/7z.dll",
                "pid": 4242,
            }
        ]


def make_fake_run_app(install_root: pathlib.Path, *, fail_gate_on: bool = False):
    """Simulate wcos-run for 7z2606-x64.exe (/S /D=...) and installed 7z.exe (a / x)."""

    def _run_app(launcher: str, exe_path: pathlib.Path, args: list[str], timeout_s: float):
        if exe_path.name == "7z2606-x64.exe":
            d_arg = next(a for a in args if a.startswith("/D="))
            folder = d_arg.split("\\")[-1]
            target = install_root / folder
            target.mkdir(parents=True, exist_ok=True)
            if folder == "wcos-inst-gate-deny":
                # Simulate installer getting access denied when overwriting blocked 7z.dll.
                return 2, 0.35, "", "Access denied writing 7z.dll\n", False
            if fail_gate_on and folder == "wcos-inst-gate-on":
                return 1, 0.50, "", "simulated failure\n", False
            (target / "7z.exe").write_bytes(b"MZ-fake-7z-exe")
            (target / "7z.dll").write_bytes(b"MZ-fake-7z-dll")
            elapsed = 1.0 if folder == "wcos-inst-baseline" else (1.15 if folder == "wcos-inst-gate-on" else 3.2)
            return 0, elapsed, "", "", False

        if exe_path.name == "7z.exe":
            if args[0] == "a":
                archive = pathlib.Path(args[1])
                src = pathlib.Path(args[2])
                archive.write_bytes(src.read_bytes())
                return 0, 0.05, "Everything is Ok\n", "", False
            if args[0] == "x":
                archive = pathlib.Path(args[1])
                out_dir = pathlib.Path(args[2][2:])
                out_dir.mkdir(parents=True, exist_ok=True)
                (out_dir / "payload.txt").write_bytes(archive.read_bytes())
                return 0, 0.05, "Everything is Ok\n", "", False
        raise AssertionError(f"unexpected call: {exe_path} {args}")

    return _run_app


class GateInstallerHostTests(unittest.TestCase):
    def test_pinned_installer_in_corpus(self) -> None:
        entry = host.load_pinned_installer()
        self.assertEqual(entry["id"], "7zip-x64-installer-26.06")
        self.assertEqual(entry["file"], "7z2606-x64.exe")
        self.assertEqual(entry["kind"], "installer")
        self.assertEqual(len(entry["sha256"]), 64)
        if host.DEFAULT_INSTALLER_CACHE.is_file():
            self.assertEqual(host.sha256_file(host.DEFAULT_INSTALLER_CACHE), entry["sha256"])

    def test_eicar_runtime_payload_has_mz_and_standard_eicar(self) -> None:
        blob = guest.make_eicar_mz_payload()
        self.assertTrue(blob.startswith(b"MZ"))
        eicar = blob[64:].rstrip(b"\n")
        self.assertEqual(len(eicar), 68)
        self.assertEqual(hashlib.sha256(eicar).hexdigest(), EICAR_STD_SHA256)

    def test_parse_gate_denials_supports_journal_and_jsonl(self) -> None:
        sample = "\n".join(
            [
                "irrelevant boot log line",
                'WCOS-GATE {"ts":"2026-12-22T17:00:00Z","action":"deny","reason":"malicious","path":"/tmp/x.dll","pid":12}',
                '{"ts":"2026-12-22T17:00:01Z","action":"deny","reason":"deadline_passed","path":"/tmp/y.exe","pid":13}',
                "WCOS-GATE {not valid json",
                '{"action":"allow","path":"/tmp/ok.exe"}',
            ]
        )
        denials = guest.parse_gate_denials(sample)
        self.assertEqual([d["reason"] for d in denials], ["malicious", "deadline_passed"])

    def test_stage_payload_verifies_sha_and_sets_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = pathlib.Path(tmp)
            fake_bin = td / "7z2606-x64.exe"
            fake_bin.write_bytes(b"MZ-stub-installer-bytes")
            fake_sha = host.sha256_file(fake_bin)
            corpus = td / "corpus.toml"
            corpus.write_text(
                f'[[app]]\nid = "7zip-x64-installer-26.06"\nname = "7-Zip"\nversion = "26.06"\n'
                f'url = "https://example.invalid/7z.exe"\nfile = "7z2606-x64.exe"\n'
                f'kind = "installer"\narch = "x64"\nsha256 = "{fake_sha}"\n',
                encoding="utf-8",
            )
            stage_dir = td / "stage"
            meta = host.stage_payload(
                stage_dir,
                installer_path=fake_bin,
                corpus_path=corpus,
                deadline_s=25.0,
                delay_s=3.0,
            )
            self.assertEqual(meta["sha256"], fake_sha)
            guest_bin = stage_dir / "usr/local/sbin/wcos-installer-gate"
            self.assertEqual(stat.S_IMODE(guest_bin.stat().st_mode), 0o755)
            inst_bin = stage_dir / "usr/local/share/wcos-installer-gate/7z2606-x64.exe"
            self.assertEqual(stat.S_IMODE(inst_bin.stat().st_mode), 0o644)
            unit_txt = (stage_dir / "etc/systemd/system/wcos-installer-gate.service").read_text(encoding="utf-8")
            self.assertIn("--deadline 25.0", unit_txt)
            self.assertIn("--delay 3.0", unit_txt)
            link = stage_dir / "etc/systemd/system/multi-user.target.wants/wcos-installer-gate.service"
            self.assertTrue(link.is_symlink())

            # Tampered binary must be rejected.
            fake_bin.write_bytes(b"MZ-tampered")
            with self.assertRaises(ValueError):
                host.stage_payload(td / "stage-bad", installer_path=fake_bin, corpus_path=corpus)

    def test_cli_skips_with_77_when_no_image_given(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "compat/apps/gate_installer/installer_gate_test.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 77)
        self.assertIn("SKIP", proc.stdout)

    def test_end_to_end_guest_suite_and_verdict_judge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = pathlib.Path(tmp)
            fixture_dir = td / "fixture"
            fixture_dir.mkdir()
            inst = fixture_dir / "7z2606-x64.exe"
            inst.write_bytes(b"MZ-fake-7z-installer")
            (fixture_dir / "expected.json").write_text(
                json.dumps(
                    {
                        "id": "7zip-x64-installer-26.06",
                        "file": "7z2606-x64.exe",
                        "sha256": host.sha256_file(inst),
                    }
                ),
                encoding="utf-8",
            )
            install_root = td / "drive_c"
            lines: list[str] = []
            gate = FakeGate(deny_reason="malicious")
            res = guest.run_suite(
                fixture_dir,
                install_root,
                gate=gate,
                run_app=make_fake_run_app(install_root),
                require_separate_partition=False,
                emit=lines.append,
            )
            self.assertTrue(res["all_ok"])
            self.assertEqual(gate.modes, ["off", "on", "delay", "deny", "off"])
            self.assertEqual(res["phases"]["gate-on"]["overhead_pct"], 15.0)
            self.assertEqual(res["phases"]["gate-deny"]["deny_reasons"], ["malicious"])

            log_text = "\n".join(lines) + "\n"
            problems, report = host.judge_log(log_text)
            self.assertEqual(problems, [])
            self.assertTrue(report["passed"])

            # Verify --verdict-only CLI on the generated log.
            out_dir = td / "out"
            out_dir.mkdir()
            (out_dir / "serial.log").write_text(log_text, encoding="utf-8")
            rc = host.main(["--verdict-only", str(out_dir)])
            self.assertEqual(rc, 0)
            self.assertTrue((out_dir / "verdict.json").is_file())

    def test_verdict_judge_rejects_missing_deny_reason_or_failed_phase(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = pathlib.Path(tmp)
            fixture_dir = td / "fixture"
            fixture_dir.mkdir()
            inst = fixture_dir / "7z2606-x64.exe"
            inst.write_bytes(b"MZ-fake-7z-installer")
            (fixture_dir / "expected.json").write_text(
                json.dumps(
                    {
                        "id": "7zip-x64-installer-26.06",
                        "file": "7z2606-x64.exe",
                        "sha256": host.sha256_file(inst),
                    }
                ),
                encoding="utf-8",
            )
            install_root = td / "drive_c"
            lines: list[str] = []
            # No deny reason logged + gate-on fails.
            res = guest.run_suite(
                fixture_dir,
                install_root,
                gate=FakeGate(deny_reason=""),
                run_app=make_fake_run_app(install_root, fail_gate_on=True),
                require_separate_partition=False,
                emit=lines.append,
            )
            self.assertFalse(res["all_ok"])
            problems, report = host.judge_log("\n".join(lines))
            self.assertFalse(report["passed"])
            joined = "\n".join(problems)
            self.assertIn("phase-gate-on", joined)
            self.assertIn("gate-deny", joined)



    def test_qemu_runner_exists_and_invocation_matches_run_uefi_qemu(self) -> None:
        self.assertTrue(
            host.RUN_UEFI_QEMU.is_file(),
            f"expected real runner at {host.RUN_UEFI_QEMU}",
        )
        cmd, env = host.build_qemu_invocation(
            pathlib.Path("/tmp/wcos-systemd-desktop-data.img"),
            pathlib.Path("/tmp/stage-extra"),
            pathlib.Path("/tmp/out/serial.log"),
            720,
            base_env={"PATH": "/usr/bin"},
        )
        self.assertEqual(
            cmd,
            [
                str(host.RUN_UEFI_QEMU),
                "--extra-units",
                "/tmp/stage-extra",
                "/tmp/wcos-systemd-desktop-data.img",
            ],
        )
        self.assertEqual(env["QEMU_LOG"], "/tmp/out/serial.log")
        self.assertEqual(env["QEMU_TIMEOUT"], "720")

    def test_stage_payload_unit_ordering_and_selftest_dropin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = pathlib.Path(tmp)
            fake_bin = td / "7z2606-x64.exe"
            fake_bin.write_bytes(b"MZ-stub-installer-bytes")
            fake_sha = host.sha256_file(fake_bin)
            corpus = td / "corpus.toml"
            corpus.write_text(
                f'[[app]]\nid = "7zip-x64-installer-26.06"\nname = "7-Zip"\nversion = "26.06"\n'
                f'url = "https://example.invalid/7z.exe"\nfile = "7z2606-x64.exe"\n'
                f'kind = "installer"\narch = "x64"\nsha256 = "{fake_sha}"\n',
                encoding="utf-8",
            )
            stage_dir = td / "stage"
            host.stage_payload(stage_dir, installer_path=fake_bin, corpus_path=corpus)
            unit_txt = (stage_dir / "etc/systemd/system/wcos-installer-gate.service").read_text(encoding="utf-8")
            self.assertIn("wcos-security-broker.service", unit_txt)
            self.assertNotIn("wcos-sec-broker.service", unit_txt)
            self.assertIn("Before=wcos-selftest.service", unit_txt)
            dropin = stage_dir / "etc/systemd/system/wcos-selftest.service.d/10-after-installer-gate.conf"
            self.assertTrue(dropin.is_file())
            self.assertIn("After=wcos-installer-gate.service", dropin.read_text(encoding="utf-8"))

    def test_guest_default_install_root_and_gate_dropin_rendering(self) -> None:
        self.assertEqual(
            guest.DEFAULT_INSTALL_ROOT,
            pathlib.Path("/var/lib/wcos-app/.wcos/prefix/drive_c"),
        )
        self.assertIsNone(guest.render_gate_dropin("off"))
        on_txt = guest.render_gate_dropin("on", deadline_s=15.0)
        assert on_txt is not None
        self.assertIn("ExecStart=\nExecStart=", on_txt)
        self.assertIn("--enable --deadline 15.0", on_txt)
        delay_txt = guest.render_gate_dropin("delay", delay_s=3.5)
        assert delay_txt is not None
        self.assertIn("--enable", delay_txt)
        self.assertIn("Environment=WCOS_GATE_TEST_DELAY_S=3.5", delay_txt)
        deny_txt = guest.render_gate_dropin("deny")
        assert deny_txt is not None
        self.assertIn("--enable", deny_txt)
        self.assertIn("Environment=WCOS_GATE_TEST_DENY=1", deny_txt)
        with self.assertRaises(ValueError):
            guest.render_gate_dropin("bogus")

    def test_dn0006_image_preflight_rejects_missing_or_non_data_image(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = pathlib.Path(tmp)
            ok, msg = host.check_dn0006_image(td / "missing.img")
            self.assertFalse(ok)
            self.assertIn("image not found", msg)

            bogus = td / "not-gpt.img"
            bogus.write_bytes(b"\x00" * 4096)
            ok, msg = host.check_dn0006_image(bogus)
            self.assertFalse(ok)
            self.assertIn("DN-0006 layout preflight", msg)

            # run_guest must fail fast before launching QEMU on a non-data image.
            rc = host.run_guest(bogus, td / "out")
            self.assertEqual(rc, 1)

    def test_verdict_only_and_cli_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = pathlib.Path(tmp)
            # Missing serial.log -> rc 1
            self.assertEqual(host.main(["--verdict-only", str(td)]), 1)

            # Malformed RESULT/SUMMARY JSON + failed app-data-partition -> rc 1
            (td / "serial.log").write_text(
                "INST-GATE: CHECK app-data-partition FAIL - separate_fs=False\n"
                "INST-GATE: RESULT {bad json}\n"
                "INST-GATE: SUMMARY {also bad}\n",
                encoding="utf-8",
            )
            self.assertEqual(host.main(["--verdict-only", str(td)]), 1)
            verdict = json.loads((td / "verdict.json").read_text(encoding="utf-8"))
            self.assertFalse(verdict["passed"])
            joined = "\n".join(verdict["problems"])
            self.assertIn("app-data-partition", joined)
            self.assertIn("malformed RESULT JSON", joined)
            self.assertIn("malformed SUMMARY JSON", joined)

            # Invalid numeric CLI args -> rc 2
            self.assertEqual(host.main(["--timeout", "0"]), 2)
            self.assertEqual(host.main(["--delay", "-1"]), 2)
            self.assertEqual(host.main(["--deadline", "0"]), 2)

    def test_systemd_unit_enables_unbuffered_python_output(self) -> None:
        unit_txt = (ROOT / "compat/apps/gate_installer/wcos-installer-gate.service").read_text(encoding="utf-8")
        self.assertIn("Environment=PYTHONUNBUFFERED=1", unit_txt)
        self.assertIn("ExecStart=/usr/bin/python3 -u -I -B /usr/local/sbin/wcos-installer-gate", unit_txt)

    def test_default_emit_flushes_stdout(self) -> None:
        class _Recorder:
            def __init__(self) -> None:
                self.buf: list[str] = []
                self.flushed = 0

            def write(self, s: str) -> int:
                self.buf.append(s)
                return len(s)

            def flush(self) -> None:
                self.flushed += 1

        rec = _Recorder()
        orig = sys.stdout
        try:
            sys.stdout = rec  # type: ignore[assignment]
            guest._default_emit("INST-GATE: STEP t=0.0s phase=init event=suite-start")
        finally:
            sys.stdout = orig
        self.assertGreaterEqual(rec.flushed, 1)
        self.assertIn("suite-start", "".join(rec.buf))

    def test_step_markers_and_gate_journal_tail_emitted_on_failure(self) -> None:
        class _GateWithJournal(FakeGate):
            def read_journal_tail(self, max_lines: int = 20) -> list[str]:
                return ["WCOS-GATE started", "WCOS-GATE mock diagnostic line"]

        with tempfile.TemporaryDirectory() as tmp:
            td = pathlib.Path(tmp)
            fixture_dir = td / "fixture"
            fixture_dir.mkdir()
            inst = fixture_dir / "7z2606-x64.exe"
            inst.write_bytes(b"MZ-fake-7z-installer")
            (fixture_dir / "expected.json").write_text(
                json.dumps(
                    {
                        "id": "7zip-x64-installer-26.06",
                        "file": "7z2606-x64.exe",
                        "sha256": host.sha256_file(inst),
                    }
                ),
                encoding="utf-8",
            )
            install_root = td / "drive_c"
            lines: list[str] = []
            res = guest.run_suite(
                fixture_dir,
                install_root,
                gate=_GateWithJournal(deny_reason="malicious"),
                run_app=make_fake_run_app(install_root, fail_gate_on=True),
                require_separate_partition=False,
                emit=lines.append,
            )
            self.assertFalse(res["all_ok"])
            step_lines = [ln for ln in lines if ln.startswith("INST-GATE: STEP ")]
            self.assertTrue(any("phase=init event=suite-start" in ln for ln in step_lines))
            self.assertTrue(any("phase=gate-on event=installer-done" in ln for ln in step_lines))
            self.assertTrue(any("phase=cleanup event=suite-done" in ln for ln in step_lines))
            gate_logs = [ln for ln in lines if ln.startswith("INST-GATE: GATE-LOG phase=gate-on ")]
            self.assertEqual(len(gate_logs), 2)
            self.assertIn("gate_journal_tail", res["phases"]["gate-on"])

            problems, report = host.judge_log("\n".join(lines) + "\n")
            self.assertTrue(problems)
            self.assertEqual(len(report["steps"]), len(step_lines))

    def test_default_run_app_timeout_kills_process_group_without_pipe_hang(self) -> None:
        # Spawn a child that forks a long-sleeping grandchild inheriting stdout/stderr;
        # file-backed capture + process-group SIGKILL must return rc=124 promptly.
        with tempfile.TemporaryDirectory() as tmp:
            td = pathlib.Path(tmp)
            launcher = td / "fake-launcher.sh"
            launcher.write_text(
                "#!/bin/sh\n"
                "echo started\n"
                "(sleep 60) &\n"
                "sleep 60\n",
                encoding="utf-8",
            )
            launcher.chmod(0o755)
            rc, elapsed, out, _err, timed_out = guest._default_run_app(
                str(launcher), td / "dummy.exe", [], timeout_s=0.3
            )
            self.assertTrue(timed_out)
            self.assertEqual(rc, 124)
            self.assertLess(elapsed, 3.0)
            self.assertIn("started", out)

    def test_judge_log_preserves_steps_from_partial_timed_out_log(self) -> None:
        partial = (
            "INST-GATE: STEP t=0.0s phase=init event=suite-start app=7zip-x64-installer-26.06\n"
            "INST-GATE: CHECK fixture-sha256 PASS - got=9b697f65ecc2 want=9b697f65ecc2\n"
            "INST-GATE: STEP t=200.1s phase=gate-on event=installer-start target=C:\\wcos-inst-gate-on\n"
        )
        problems, report = host.judge_log(partial)
        self.assertFalse(report["passed"])
        self.assertTrue(problems)
        self.assertEqual(len(report["steps"]), 2)
        self.assertIn("phase=gate-on event=installer-start", report["steps"][-1])




class _MockGateSocketServer:
    """Fast host-side AF_UNIX mock listener for gate.sock scan_fd protocol tests."""

    def __init__(self, sock_path: pathlib.Path, handler) -> None:
        self.sock_path = sock_path
        self.handler = handler
        self.calls: list[dict] = []
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(str(sock_path))
        self._srv.listen(16)
        self._srv.settimeout(0.05)
        self._workers: list[threading.Thread] = []
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            self._workers.append(t)
            t.start()

    def _handle(self, conn: socket.socket) -> None:
        sec_dir = str(ROOT / "security/scanner-proto")
        if sec_dir not in sys.path:
            sys.path.insert(0, sec_dir)
        import ipc  # noqa: E402

        fds: list[int] = []
        try:
            conn.settimeout(2.0)
            obj, fds = ipc.recv_msg(conn, expect_fds=1)
            data = os.pread(fds[0], 1 << 20, 0)
            self.calls.append({"op": obj.get("op"), "pid": obj.get("pid"), "size": len(data)})
            rep = self.handler(obj, data)
            if rep is not None:
                ipc.send_msg(conn, rep)
        except (OSError, ipc.IpcError):
            pass
        finally:
            for fd in fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)
        for t in self._workers:
            t.join(timeout=1.0)
        try:
            self.sock_path.unlink()
        except OSError:
            pass


class GateSocketMockListenerTests(unittest.TestCase):
    """Host-side integration tests between wcos_open_gate and installer_gate_test over gate.sock."""

    def setUp(self) -> None:
        sec_dir = str(ROOT / "security/scanner-proto")
        if sec_dir not in sys.path:
            sys.path.insert(0, sec_dir)
        import wcos_open_gate as og  # noqa: E402

        self.og = og
        self._td = tempfile.TemporaryDirectory(prefix="wcos-gate-sock-")
        self.addCleanup(self._td.cleanup)
        self.td = pathlib.Path(self._td.name)
        self.proc_root = self.td / "proc"
        (self.proc_root / "self" / "fdinfo").mkdir(parents=True)
        (self.proc_root / "self" / "fd").mkdir(parents=True)
        (self.proc_root / "4242").mkdir(parents=True)
        (self.proc_root / "4242" / "cgroup").write_text("0::/wcos.slice/app-7zip.scope\n", encoding="utf-8")
        self.sock_path = self.td / "gate.sock"
        self.deny_log = self.td / "gate-deny.jsonl"
        self.pending_file = self.td / "gate-pending.json"
        self.responses: list[tuple[int, int]] = []
        self.fan_r, self.fan_w = os.pipe()
        os.set_blocking(self.fan_r, False)
        self.addCleanup(lambda: og._close_quiet(self.fan_r))
        self.addCleanup(lambda: og._close_quiet(self.fan_w))

    def _record_resp(self, _fan_fd: int, payload: bytes) -> None:
        fd, resp = self.og.RESP_STRUCT.unpack(payload)
        self.responses.append((fd, resp))

    def _make_gate(self, *, deadline_s: float = 2.0):
        cfg = self.og.GateConfig(
            enabled=True,
            broker_socket=str(self.sock_path),
            deadline_s=deadline_s,
            pending_file=str(self.pending_file),
            deny_log=str(self.deny_log),
        )
        gate = self.og.OpenGate(
            cfg,
            self.fan_r,
            system_dev=-1,
            proc_root=str(self.proc_root),
            fs_type_fn=lambda _fd: 0xEF53,
            lease_fn=lambda _fd: True,
            write_response_fn=self._record_resp,
        )
        self.addCleanup(gate.close)
        return gate

    def _emit_open_perm(self, path: pathlib.Path, pid: int = 4242) -> int:
        fd = os.open(path, os.O_RDONLY)
        meta_len = self.og.EVENT_STRUCT.size
        ev = self.og.EVENT_STRUCT.pack(
            meta_len,
            self.og.FANOTIFY_METADATA_VERSION,
            0,
            meta_len,
            self.og.FAN_OPEN_PERM,
            fd,
            pid,
        )
        os.write(self.fan_w, ev)
        return fd

    def _pump(self, gate, want: int, timeout_s: float = 3.0) -> None:
        end = time.monotonic() + timeout_s
        while len(self.responses) < want and time.monotonic() < end:
            gate.step(timeout=0.02)

    def test_gate_sock_allow_path_clean_file(self) -> None:
        srv = _MockGateSocketServer(
            self.sock_path,
            lambda _obj, _data: {"v": 1, "verdict": "clean", "defs_version": "mock-1", "detections": []},
        )
        self.addCleanup(srv.close)
        target = self.td / "7z.exe"
        target.write_bytes(b"MZ-clean-7z-binary")

        gate = self._make_gate()
        self._emit_open_perm(target)
        self._pump(gate, 1)

        self.assertEqual(len(self.responses), 1)
        self.assertEqual(self.responses[0][1], self.og.FAN_ALLOW)
        self.assertEqual(len(srv.calls), 1)
        self.assertEqual(srv.calls[0]["op"], "scan_fd")
        denials = guest.parse_gate_denials(self.deny_log.read_text(encoding="utf-8") if self.deny_log.exists() else "")
        self.assertEqual(denials, [])

    def test_gate_sock_deny_path_malicious_payload(self) -> None:
        eicar_mz = guest.make_eicar_mz_payload()

        def _handler(_obj, data: bytes):
            if b"EICAR-STANDARD-" in data:
                return {"v": 1, "verdict": "malicious", "defs_version": "mock-1", "detections": ["eicar-test"]}
            return {"v": 1, "verdict": "clean", "defs_version": "mock-1", "detections": []}

        srv = _MockGateSocketServer(self.sock_path, _handler)
        self.addCleanup(srv.close)
        target = self.td / "7z.dll"
        target.write_bytes(eicar_mz)

        gate = self._make_gate()
        self._emit_open_perm(target)
        self._pump(gate, 1)

        self.assertEqual(len(self.responses), 1)
        self.assertEqual(self.responses[0][1], self.og.FAN_DENY)
        denials = guest.parse_gate_denials(self.deny_log.read_text(encoding="utf-8"))
        self.assertEqual([d["reason"] for d in denials], ["malicious"])

    def test_gate_sock_scanner_down_fails_closed_when_missing_or_eof(self) -> None:
        # Case 1: no listener on gate.sock (matches guest missing-listener bug).
        target = self.td / "7z.exe"
        target.write_bytes(b"MZ-7z-binary")
        gate = self._make_gate()
        self._emit_open_perm(target)
        self._pump(gate, 1)
        self.assertEqual(len(self.responses), 1)
        self.assertEqual(self.responses[0][1], self.og.FAN_DENY)
        denials = guest.parse_gate_denials(self.deny_log.read_text(encoding="utf-8"))
        self.assertEqual([d["reason"] for d in denials], ["scanner_down"])

        # Case 2: listener accepts then drops connection without replying -> also scanner_down.
        srv = _MockGateSocketServer(self.sock_path, lambda _obj, _data: None)
        self.addCleanup(srv.close)
        target2 = self.td / "7z2.exe"
        target2.write_bytes(b"MZ-7z-binary-2")
        self._emit_open_perm(target2)
        self._pump(gate, 2)
        self.assertEqual(len(self.responses), 2)
        self.assertEqual(self.responses[1][1], self.og.FAN_DENY)
        denials = guest.parse_gate_denials(self.deny_log.read_text(encoding="utf-8"))
        self.assertEqual([d["reason"] for d in denials], ["scanner_down", "scanner_down"])

    def test_gate_sock_deadline_passed_fails_closed(self) -> None:
        release = threading.Event()
        self.addCleanup(release.set)

        def _slow(_obj, _data: bytes):
            release.wait(timeout=2.0)
            return {"v": 1, "verdict": "clean", "defs_version": "mock-1", "detections": []}

        srv = _MockGateSocketServer(self.sock_path, _slow)
        self.addCleanup(srv.close)
        target = self.td / "slow.exe"
        target.write_bytes(b"MZ-slow-binary")

        gate = self._make_gate(deadline_s=0.15)
        self._emit_open_perm(target)
        self._pump(gate, 1, timeout_s=2.0)

        self.assertEqual(len(self.responses), 1)
        self.assertEqual(self.responses[0][1], self.og.FAN_DENY)
        denials = guest.parse_gate_denials(self.deny_log.read_text(encoding="utf-8"))
        self.assertEqual([d["reason"] for d in denials], ["deadline_passed"])

    def test_sha256_file_refuses_symlink_directory_and_fifo(self) -> None:
        real_f = self.td / "real.exe"
        real_f.write_bytes(b"MZ-real")
        link_f = self.td / "link.exe"
        link_f.symlink_to(real_f)
        sub_dir = self.td / "adir"
        sub_dir.mkdir()
        fifo_f = self.td / "pipe.exe"
        os.mkfifo(fifo_f)

        for fn in (host.sha256_file, guest.sha256_file):
            with self.assertRaises(OSError):
                fn(link_f)
            with self.assertRaises((OSError, ValueError)):
                fn(sub_dir)
            with self.assertRaises((OSError, ValueError)):
                fn(fifo_f)


if __name__ == "__main__":
    unittest.main()
