#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host unit tests for the DN-0005 real-installer scan-on-open gate fixture."""
from __future__ import annotations

import hashlib
import json
import pathlib
import stat
import subprocess
import sys
import tempfile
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


if __name__ == "__main__":
    unittest.main()
