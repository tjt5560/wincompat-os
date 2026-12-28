#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for the launcher's optional Wine attribution mapping."""

import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import pwd
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
HELPER = ROOT / "compat" / "launcher" / "wcos-run-helper"


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    loader.exec_module(mod)
    return mod


H = load("wcos_mapping_test_helper", HELPER)


def identity(pid):
    raw = Path("/proc/%d/stat" % pid).read_text()
    start = int(raw[raw.rfind(")") + 2:].split()[19])
    uid = next(int(line.split()[1]) for line in Path("/proc/%d/status" % pid).read_text().splitlines()
               if line.startswith("Uid:"))
    return start, uid


class Blocked(Exception):
    reason = "blocked"
    detail = ""


class Hook:
    def __init__(self, blocked=False):
        self.blocked = blocked

    def prescan(self):
        if self.blocked:
            raise Blocked()

    def confirm(self):
        pass

    def recheck(self):
        pass

    def close(self):
        pass


class WineMappingContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wcos-wine-map-")
        self.t = Path(os.path.realpath(self.tmp.name))
        self.cg = self.t / "cg"
        self.cg.mkdir()
        self.run = self.t / "run"
        self.run.mkdir(mode=0o700)
        self.private = self.t / "private"
        self.private.mkdir(mode=0o700)
        self.mapping = self.private / "wine-map.json"
        self.uid = os.getuid()
        self.pw = types.SimpleNamespace(pw_uid=self.uid, pw_gid=os.getgid(), pw_name=pwd.getpwuid(self.uid).pw_name,
                                        pw_dir=str(self.t))
        self.procs = []
        self.threads = []
        self.results = {}
        self.saved_signals = {s: signal.getsignal(s) for s in
                              (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT, signal.SIGUSR1, signal.SIGUSR2)}
        self.wine = self.script("wine", '''
import os, subprocess, sys, time
from pathlib import Path
t = Path(%r)
exe = sys.argv[1]
name = Path(exe).stem
cg = t / "cg" / "wcos.slice" / ("app-" + name + ".scope") / "cgroup.procs"
role = sys.argv[2] if len(sys.argv) > 2 else "root"
if role == "child":
    (t / (name + ".child")).write_text(str(os.getpid()))
else:
    (t / (name + ".root")).write_text(str(os.getpid()))
    child = subprocess.Popen([sys.argv[0], exe, "child"])
    with open(cg, "a") as f:
        f.write(str(child.pid) + "\\n")
deadline = time.time() + 30
while time.time() < deadline:
    command = t / (name + "." + role + ".command")
    if command.exists():
        value = command.read_text().strip()
        if value == "exec":
            command.unlink()
            os.execv("/bin/sleep", ["/bin/sleep", "30"])
        if value == "exit":
            sys.exit(7 if role == "root" else 0)
    time.sleep(0.02)
sys.exit(9)
''' % str(self.t))
        self.server_bin = self.t / "wineserver"
        # A native executable makes the fake server identifiable through /proc/<pid>/exe.
        self.server_bin.write_bytes(Path("/bin/sleep").read_bytes())
        self.server_bin.chmod(0o755)
        self.server = subprocess.Popen([str(self.server_bin), "60"])
        self.procs.append(self.server)
        self.ws_cg = "wcos.slice/wineserver-%d.scope" % self.uid
        (self.cg / self.ws_cg).mkdir(parents=True)
        (self.cg / self.ws_cg / "cgroup.procs").write_text(str(self.server.pid) + "\n")

        self.sysrun = self.script("systemd-run", '''
import os, sys
from pathlib import Path
args = sys.argv[1:]
unit = next(a.split("=", 1)[1] for a in args if a.startswith("--unit="))
cmd = args[args.index("--") + 1:]
d = Path(%r) / "wcos.slice" / (unit + ".scope")
d.mkdir(parents=True, exist_ok=True)
with open(d / "cgroup.procs", "a") as f:
    f.write(str(os.getpid()) + "\\n")
os.execv(cmd[0], cmd)
''' % str(self.cg))
        self.step = self.script("scan-step", '''
import os, sys, time
from pathlib import Path
t = Path(%r)
name = Path(sys.argv[2]).stem
(t / (name + ".scanning")).write_text(str(os.getpid()))
deadline = time.time() + 30
while not (t / (name + ".verdict")).exists() and time.time() < deadline:
    time.sleep(0.02)
verdict = t / (name + ".verdict")
if not verdict.exists() or verdict.read_text() != "clean":
    sys.exit(126)
cmd = sys.argv[4:]
os.execv(cmd[0], cmd)
''' % str(self.t))
        self.fw = self.script("fw.py", '''
import json
print(json.dumps({"skipped_apps": [], "wineserver_scopes": [%r]}))
''' % self.ws_cg)
        self.conf = dict(H.DEFAULTS)
        self.conf.update({
            "cgroup_root": str(self.cg), "run_dir": str(self.run), "wine": str(self.wine),
            "wineserver": str(self.server_bin), "systemd_run": str(self.sysrun),
            "gate": str(ROOT / "compat" / "launcher" / "wcos-gate"), "scan_step": str(self.step),
            "wcos_fw": str(self.fw), "wine_mapping": str(self.mapping),
        })
        self.S = types.SimpleNamespace(Blocked=Blocked, blocked_line=lambda path, reason: "blocked\n",
                                       printable=lambda s, n: s[:n],
                                       ScanHook=lambda *a: Hook(getattr(self, "preblocked", False)))

    def tearDown(self):
        for p in self.t.glob("*.root"):
            name = p.name[:-5]
            for role in ("root", "child"):
                (self.t / (name + "." + role + ".command")).write_text("exit")
        for p in self.t.glob("*.scanning"):
            verdict = self.t / (p.name[:-9] + ".verdict")
            if not verdict.exists():
                verdict.write_text("blocked")
        for th in self.threads:
            th.join(timeout=3)
        for p in self.t.iterdir():
            if p.suffix in (".root", ".child", ".scanning"):
                try:
                    pid = int(p.read_text())
                    # Only terminate processes that still refer to this temporary test directory.
                    cmd = Path("/proc/%d/cmdline" % pid).read_bytes()
                    env = Path("/proc/%d/environ" % pid).read_bytes()
                    marker = ("WCOS_MAPPING_TEST=" + str(self.t)).encode()
                    if str(self.t).encode() in cmd or marker in env.split(b"\0"):
                        os.kill(pid, signal.SIGKILL)
                except (OSError, ValueError):
                    pass
        for p in self.procs:
            if p.poll() is None:
                p.kill()
            p.wait()
        for th in self.threads:
            th.join(timeout=3)
        for s, handler in self.saved_signals.items():
            signal.signal(s, handler)
        self.tmp.cleanup()

    def script(self, name, body):
        p = self.t / name
        p.write_text("#!/usr/bin/python3\n" + body)
        p.chmod(0o755)
        return p

    def wait(self, predicate, timeout=8):
        deadline = time.time() + timeout
        while time.time() < deadline:
            value = predicate()
            if value:
                return value
            time.sleep(0.03)
        self.fail("timed out waiting for test condition")

    def plan(self, name="alpha", mode="new-scope"):
        exe = self.t / (name + ".exe")
        exe.write_bytes(b"MZ" + b"\0" * 126)
        exe.chmod(0o755)
        cg = "wcos.slice/app-%s.scope" % name
        fifo = self.run / ("gate-" + name)
        app = [str(self.wine), str(exe)]
        gated = self.conf["use_gate"]
        inner = ([str(self.step), name, str(exe), "--"] + app) if gated else app
        run = [str(self.sysrun), "--unit=app-" + name, "--"]
        if gated:
            run += [self.conf["gate"], str(fifo), "--"]
        run += inner
        return {
            "id": name, "exe": str(exe), "prefix": str(self.t / "prefix"), "uid": self.uid,
            "cgroup": cg, "_cg_dir": str(self.cg / cg), "wineserver_cgroup": self.ws_cg,
            "mode": mode, "scan_in_scope": gated, "_gate_fifo": str(fifo), "_app_cmd": app,
            "cwd": "/", "env": {"PATH": "/usr/bin:/bin", "WCOS_MAPPING_TEST": str(self.t)}, "home": str(self.t), "user": self.pw.pw_name,
            "steps": [{"argv": []}, {"argv": ["/usr/bin/python3", str(self.fw)]}, {"argv": run}],
        }

    def launch(self, name="alpha", mode="new-scope", conf=None):
        plan = self.plan(name, mode)
        conf = self.conf if conf is None else conf

        def join(plan, pw):
            def enter():
                with open(os.path.join(plan["_cg_dir"], "cgroup.procs"), "a") as f:
                    f.write(str(os.getpid()) + "\n")
            return enter

        def run():
            try:
                self.results[name] = H.run_real(plan, conf, self.pw, self.S, (None, None))
            except SystemExit as e:
                self.results[name] = e.code
            except BaseException as e:
                self.results[name] = e

        patches = [
            mock.patch.object(H, "ensure_wineserver", lambda *a: None),
            mock.patch.object(H, "join_and_drop", join),
            mock.patch.object(H, "scan_context", lambda *a: {}),
            mock.patch.object(H, "forward_signals", lambda child: None),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        th = threading.Thread(target=run, daemon=True)
        self.threads.append(th)
        th.start()
        return plan

    def entries(self):
        if not self.mapping.exists():
            return []
        return json.loads(self.mapping.read_text())["processes"]

    def active(self):
        return [e for e in self.entries() if "valid_until" not in e]

    def pid(self, name, role="root"):
        p = self.t / (name + "." + role)
        return int(p.read_text()) if p.exists() and p.read_text() else None

    def allow(self, name="alpha"):
        self.wait(lambda: (self.t / (name + ".scanning")).exists())
        (self.t / (name + ".verdict")).write_text("clean")

    def stop_app(self, name="alpha"):
        child = self.pid(name, "child")
        (self.t / (name + ".child.command")).write_text("exit")
        if child:
            self.wait(lambda: H._wm_basic(child) is None)
        (self.t / (name + ".root.command")).write_text("exit")
        self.wait(lambda: name in self.results)
        return self.results[name]

    def consumer(self):
        directory = str(ROOT / "security" / "scanner-proto")
        sys.path.insert(0, directory)
        try:
            return load("wcos_mapping_test_consumer", Path(directory) / "event_consumer.py")
        finally:
            sys.path.remove(directory)

    def test_disabled_by_default(self):
        self.assertEqual(H.DEFAULTS["wine_mapping"], "")
        conf = dict(self.conf)
        conf.pop("wine_mapping")
        with mock.patch.object(H, "WineMappingMonitor", side_effect=AssertionError("disabled writer started")):
            self.launch(conf=conf)
            self.allow()
            self.wait(lambda: self.pid("alpha", "child"))
            self.assertEqual(self.stop_app(), 7)
        self.assertEqual(list(self.private.iterdir()), [])

    def test_clean_launch_children_exec_and_exit(self):
        plan = self.launch()
        self.wait(lambda: (self.t / "alpha.scanning").exists())
        time.sleep(0.25)
        self.assertEqual(self.entries(), [], "a process still being scanned must not be attributed")
        (self.t / "alpha.verdict").write_text("clean")
        self.wait(lambda: len(self.active()) == 2)
        root, child = self.pid("alpha"), self.pid("alpha", "child")
        doc = json.loads(self.mapping.read_text())
        self.assertEqual(doc["schema"], "wcos.wine.mapping.v1")
        self.assertEqual(doc["boot_id"], Path("/proc/sys/kernel/random/boot_id").read_text().strip())
        self.assertEqual({e["pid"] for e in doc["processes"]}, {root, child})
        for e in doc["processes"]:
            start, uid = identity(e["pid"])
            self.assertEqual((e["process_start_time"], e["uid"]), (start, uid))
            self.assertEqual(e["wineserver_pid"], self.server.pid)
            self.assertEqual(e["prefix"], plan["prefix"])
            self.assertEqual(e["pe_path"], plan["exe"])
        self.assertEqual(stat.S_IMODE(self.mapping.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.private.stat().st_mode), 0o700)
        self.assertEqual(self.mapping.stat().st_nlink, 1)
        C = self.consumer()
        C.TrustedWineMapping(self.mapping)

        (self.t / "alpha.child.command").write_text("exec")
        self.wait(lambda: {e["pid"] for e in self.active()} == {root})
        os.kill(child, signal.SIGTERM)
        self.assertEqual(self.stop_app(), 7)
        self.assertEqual(self.active(), [])
        self.assertTrue(all("valid_until" in e for e in self.entries()))
        mapping = C.TrustedWineMapping(self.mapping)
        e = next(e for e in self.entries() if e["pid"] == root)
        raw = {"boot_id": doc["boot_id"], "process_start_time": e["process_start_time"], "uid": e["uid"]}
        self.assertIsNotNone(mapping.lookup(raw, {"uid": e["uid"], "pid": root, "ts": e["valid_from"]}))
        self.assertIsNone(mapping.lookup(raw, {"uid": e["uid"], "pid": root, "ts": e["valid_until"]}))

    def test_blocked_scan_never_maps(self):
        self.launch()
        self.wait(lambda: (self.t / "alpha.scanning").exists())
        (self.t / "alpha.verdict").write_text("blocked")
        self.wait(lambda: "alpha" in self.results)
        self.assertEqual(self.results["alpha"], 126)
        self.assertIsNone(self.pid("alpha"))
        self.assertEqual(self.entries(), [])

    def test_mapping_failures_preserve_scan_decisions(self):
        target = self.t / "target"
        target.write_text("unchanged")
        self.mapping.symlink_to(target)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.launch("blocked")
            self.wait(lambda: (self.t / "blocked.scanning").exists())
            (self.t / "blocked.verdict").write_text("blocked")
            self.wait(lambda: "blocked" in self.results)
            self.assertEqual(self.results["blocked"], 126)
            self.assertIsNone(self.pid("blocked"))

            self.launch("alpha")
            self.allow("alpha")
            self.wait(lambda: self.pid("alpha", "child"))
            self.wait(lambda: "wine mapping unavailable" in err.getvalue())
            self.assertEqual(self.stop_app("alpha"), 7)

            conf = dict(self.conf, wine_mapping=False)
            self.launch("beta", conf=conf)
            self.allow("beta")
            self.wait(lambda: self.pid("beta", "child"))
            self.assertEqual(self.stop_app("beta"), 7)

            self.preblocked = True
            conf = dict(self.conf, use_gate=False)
            self.launch("gamma", conf=conf)
            self.wait(lambda: "gamma" in self.results)
            self.assertEqual(self.results["gamma"], 126)
        self.assertEqual(target.read_text(), "unchanged")
        self.assertTrue(self.mapping.is_symlink())

    def test_concurrent_launches_share_scope(self):
        self.launch("alpha")
        self.allow("alpha")
        self.wait(lambda: len(self.active()) == 2)
        self.launch("beta")
        self.allow("beta")
        self.wait(lambda: len(self.active()) == 4)
        by_pid = {e["pid"]: e for e in self.active()}
        for name in ("alpha", "beta"):
            for role in ("root", "child"):
                self.assertEqual(by_pid[self.pid(name, role)]["pe_path"], str(self.t / (name + ".exe")))
        self.assertEqual(self.stop_app("alpha"), 7)
        self.assertEqual({e["pid"] for e in self.active()}, {self.pid("beta"), self.pid("beta", "child")})
        self.assertEqual(self.stop_app("beta"), 7)
        self.assertEqual(self.active(), [])

    def test_join_scope(self):
        plan = self.plan("alpha")
        d = Path(plan["_cg_dir"])
        d.mkdir(parents=True)
        unrelated = subprocess.Popen(["/bin/sleep", "30"])
        self.procs.append(unrelated)
        (d / "cgroup.procs").write_text(str(unrelated.pid) + "\n")
        self.launch("alpha", mode="join-scope")
        self.wait(lambda: len(self.active()) == 2)
        self.assertNotIn(unrelated.pid, {e["pid"] for e in self.entries()})
        self.assertEqual(self.stop_app("alpha"), 7)
        self.assertEqual(self.active(), [])

    def direct_monitor(self, name="alpha"):
        plan = self.plan(name)
        d = Path(plan["_cg_dir"])
        d.mkdir(parents=True, exist_ok=True)
        p = subprocess.Popen([str(self.wine), plan["exe"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(p)
        self.wait(lambda: self.pid(name, "child"))
        (d / "cgroup.procs").write_text("%d\n%d\n" % (p.pid, self.pid(name, "child")))
        return H.WineMappingMonitor(p, plan, self.conf), p

    def write_mapping(self, doc):
        self.mapping.write_text(json.dumps(doc))
        self.mapping.chmod(0o600)

    def test_stale_identity_and_previous_boot(self):
        monitor, p = self.direct_monitor()
        start, uid = identity(p.pid)
        stale = {"pid": p.pid, "process_start_time": start + 1, "uid": uid,
                 "wineserver_pid": self.server.pid, "prefix": monitor.prefix, "pe_path": monitor.pe}
        self.write_mapping({"schema": "wcos.wine.mapping.v1", "boot_id": monitor.boot, "processes": [stale]})
        monitor.update()
        entries = self.entries()
        old = next(e for e in entries if e["process_start_time"] == start + 1)
        self.assertIn("valid_until", old)
        self.assertIn(start, [e["process_start_time"] for e in self.active() if e["pid"] == p.pid])

        self.write_mapping({"schema": "wcos.wine.mapping.v1",
                            "boot_id": "00000000-0000-0000-0000-000000000000", "processes": [stale]})
        monitor.update()
        doc = json.loads(self.mapping.read_text())
        self.assertEqual(doc["boot_id"], monitor.boot)
        self.assertNotIn(stale, doc["processes"])

        # A process belonging to a different user is not attributed.
        self.mapping.unlink()
        monitor.plan["uid"] = self.uid + 1
        monitor.update()
        self.assertEqual(self.active(), [])

    def test_atomic_replacement_and_failed_write(self):
        monitor, _ = self.direct_monitor()
        monitor.update()
        before = self.mapping.read_bytes()
        old_inode = self.mapping.stat().st_ino
        with open(self.mapping, "rb") as old:
            with mock.patch.object(H.os, "replace", side_effect=OSError(5, "write failed")):
                with self.assertRaises(OSError):
                    monitor.update(final=True)
            self.assertEqual(self.mapping.read_bytes(), before)
            self.assertEqual([p.name for p in self.private.iterdir()], [self.mapping.name])
            monitor.update(final=True)
            self.assertEqual(old.read(), before)
        self.assertNotEqual(self.mapping.stat().st_ino, old_inode)
        self.assertNotEqual(self.mapping.read_bytes(), before)

    def test_unsafe_files_are_not_overwritten(self):
        monitor, _ = self.direct_monitor()
        monitor.update()
        original = self.mapping.read_bytes()

        self.mapping.chmod(0o644)
        with self.assertRaises(ValueError):
            monitor.update(final=True)
        self.assertEqual(self.mapping.read_bytes(), original)
        self.mapping.chmod(0o600)

        hard = self.t / "hardlink"
        os.link(self.mapping, hard)
        with self.assertRaises(ValueError):
            monitor.update(final=True)
        hard.unlink()
        self.assertEqual(self.mapping.read_bytes(), original)

        self.private.chmod(0o755)
        with self.assertRaises(ValueError):
            monitor.update(final=True)
        self.private.chmod(0o700)

        link = self.t / "linked-dir"
        link.symlink_to(self.private, target_is_directory=True)
        monitor.path = str(link / self.mapping.name)
        with self.assertRaises(OSError):
            monitor.update(final=True)
        monitor.path = str(self.mapping)
        self.assertEqual(self.mapping.read_bytes(), original)

        self.mapping.write_text("{broken")
        with self.assertRaises(ValueError):
            monitor.update()
        self.assertEqual(self.mapping.read_text(), "{broken")

    def test_separate_writer_processes(self):
        monitors = []
        for name in ("alpha", "beta", "gamma"):
            monitor, p = self.direct_monitor(name)
            monitors.append((monitor.plan, p.pid))
        code = '''
import importlib.machinery, importlib.util, json, sys, types
loader = importlib.machinery.SourceFileLoader("helper", sys.argv[1])
spec = importlib.util.spec_from_loader("helper", loader)
h = importlib.util.module_from_spec(spec)
loader.exec_module(h)
data = json.loads(sys.argv[2])
m = h.WineMappingMonitor(types.SimpleNamespace(pid=data["pid"]), data["plan"], data["conf"])
for _ in range(5):
    m.update()
'''
        workers = []
        for plan, pid in monitors:
            data = json.dumps({"plan": plan, "pid": pid, "conf": self.conf})
            workers.append(subprocess.Popen([sys.executable, "-B", "-c", code, str(HELPER), data],
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
        for w in workers:
            out, err = w.communicate(timeout=30)
            self.assertEqual(w.returncode, 0, out + err)
        expected = set()
        for name in ("alpha", "beta", "gamma"):
            expected.update((self.pid(name), self.pid(name, "child")))
        self.assertEqual({e["pid"] for e in self.active()}, expected)
        self.assertEqual(len(self.active()), 6)
        self.consumer().TrustedWineMapping(self.mapping)

    def test_configuration_and_new_private_directory(self):
        conf = self.t / "launcher.conf"
        conf.write_text("wine_mapping = %s\n" % json.dumps(str(self.mapping)))
        self.assertEqual(H.load_conf(str(conf), True)["wine_mapping"], str(self.mapping))
        conf.write_text("wine_mapping = 3\n")
        self.assertEqual(H.load_conf(str(conf), True)["wine_mapping"], 3)
        monitor, _ = self.direct_monitor()
        newdir = self.t / "new-private"
        monitor.path = str(newdir / "map.json")
        monitor.update()
        self.assertEqual(stat.S_IMODE(newdir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((newdir / "map.json").stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
