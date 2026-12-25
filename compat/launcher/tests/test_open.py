#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host tests for wcos-open: "Try anyway" and the notice after two crashes in 10 minutes.

A small script stands in for wcos-run, so no Windows app runs here. The last class uses the real wcos-run and helper
in --dry-run mode with Security's fake broker, to show that a blocked file stays blocked. It skips without dbus.
Run: python3 compat/launcher/tests/test_open.py     (last line "test_open: OK")
"""
import contextlib, hashlib, importlib.machinery, importlib.util, io, json, os, pathlib, re, shutil, signal, subprocess, sys
import tempfile, threading, time, unittest
from unittest import mock

LAUNCHER = pathlib.Path(__file__).resolve().parents[1]
ROOT = LAUNCHER.parents[1]
FAKE = ROOT / "security/scanner-proto/tests/fake_broker.py"
loader = importlib.machinery.SourceFileLoader("wcos_open", str(LAUNCHER / "wcos-open"))
sys.dont_write_bytecode = True
O = importlib.util.module_from_spec(importlib.util.spec_from_loader("wcos_open", loader))
loader.exec_module(O)

# The line Wine printed when DB Browser crashed in our own run (RUN_20261221-box-tcg-flac-x64-42of44), completed from Wine's source.
CRASH = "wine: Unhandled page fault on read access to 01E9FFF0 at address 771A9E19 (thread 0024), starting debugger..."


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="wcos-open-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.exe = self.tmp / "Shaky App.exe"
        self.exe.write_bytes(b"MZ shaky")
        self.entry = {"id": "shaky-1", "name": "Shaky", "exe": "Shaky App.exe", "status": "unstable", "label": "Unstable",
                      "sha256": hashlib.sha256(b"MZ shaky").hexdigest(), "summary": "It crashes.",
                      "alternative": {"id": "good-1", "name": "Good", "reason": "Same job."}}
        self.data([self.entry])
        self.now = 1000.0
        for p in (mock.patch.object(O, "WCOS_RUN", str(self.tmp / "run")), mock.patch.object(O, "DATA", str(self.tmp / "data.json")),
                  mock.patch.object(O, "HUNG", str(self.tmp / "hung.exe")),
                  mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(self.tmp / "state")}),
                  mock.patch.object(O.signal, "signal")):
            p.start()
            self.addCleanup(p.stop)
        self.runner("exit 0")

    def data(self, apps, fmt=1):
        (self.tmp / "data.json").write_text(json.dumps({"format": fmt, "apps": apps}))

    def runner(self, script):
        """Stand-in for wcos-run. It records how it was called."""
        (self.tmp / "run").write_text('#!/bin/sh\nfor a; do printf "[%%s]" "$a"; done >> "%s/calls"\necho >> "%s/calls"\n%s\n'
                                      % (self.tmp, self.tmp, script))
        (self.tmp / "run").chmod(0o755)

    def calls(self):
        f = self.tmp / "calls"
        return f.read_text().splitlines() if f.exists() else []

    def cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(O.start, "__defaults__", (lambda: self.now,)), \
                mock.patch.object(O.status, "__defaults__", (lambda: self.now,)):
            self.rc = O.main([str(a) for a in args])
        events = [json.loads(l) for l in out.getvalue().splitlines()]
        self.assertLessEqual(len(events), 1)
        return events[0] if events else None

    def crash(self, code=5):
        self.runner("echo '%s' >&2; exit %d" % (CRASH, code))


class Asking(Case):
    def test_known_problem_asks_and_starts_nothing(self):
        e = self.cli("start", self.exe)
        self.assertEqual((e["event"], e["app"]), ("ask", self.entry))
        self.assertEqual(self.calls(), [])

    def test_try_anyway_goes_through_wcos_run(self):
        self.assertEqual(self.cli("start", "--anyway", self.exe, "a b", "--anyway")["event"], "ended")
        self.assertEqual(self.calls(), ["[--][%s][a b][--anyway]" % self.exe])

    def test_asks_once_until_the_status_changes(self):
        for answer in (("start", "--anyway"), ("later",)):
            shutil.rmtree(self.tmp / "state", ignore_errors=True)
            self.data([self.entry])
            self.cli(*answer, self.exe)
            self.assertEqual(self.cli("start", self.exe)["event"], "ended")
            self.data([dict(self.entry, status="not_working")])
            self.assertEqual(self.cli("start", self.exe)["event"], "ask")

    def test_not_now_starts_nothing(self):
        self.cli("later", self.exe)
        self.assertEqual(self.calls(), [])

    def test_mute_and_unmute(self):
        self.cli("mute", self.exe)
        self.assertEqual(self.cli("start", self.exe)["event"], "ended")
        self.cli("unmute", self.exe)
        self.assertEqual(self.cli("start", self.exe)["event"], "ask")

    def test_other_statuses_just_start(self):
        for status in ("works", "works_with_issues", "unknown"):
            self.data([dict(self.entry, status=status)])
            self.assertEqual(self.cli("start", self.exe)["event"], "ended", status)

    def test_only_the_exact_tested_file_gets_the_label(self):
        self.exe.write_bytes(b"MZ another version")
        self.assertEqual(self.cli("start", self.exe)["app"]["label"], "Not tested yet")

    def test_no_labels_from_a_missing_broken_or_newer_file(self):
        for write in (lambda: self.data([self.entry], fmt=2), lambda: (self.tmp / "data.json").write_text("{"),
                      lambda: (self.tmp / "data.json").unlink()):
            write()
            self.assertEqual(self.cli("start", self.exe)["app"]["status"], "unknown")

    def test_not_working_asks_and_try_anyway_goes_through_wcos_run(self):
        self.data([dict(self.entry, status="not_working", label="Not working")])
        e = self.cli("start", self.exe)
        self.assertEqual((e["event"], e["app"]["status"]), ("ask", "not_working"))
        self.assertEqual(self.calls(), [])
        e2 = self.cli("start", "--anyway", self.exe)
        self.assertEqual((e2["event"], e2["code"]), ("ended", 0))
        self.assertEqual(len(self.calls()), 1)

    def test_case_insensitive_exe_match_and_symlink_resolution(self):
        self.data([dict(self.entry, exe="shaky app.exe")])
        link = self.tmp / "shortcut.exe"
        link.symlink_to(self.exe)
        e = self.cli("start", link)
        self.assertEqual((e["event"], e["app"]["id"]), ("ask", "shaky-1"))
        self.assertEqual(self.calls(), [])

    def test_cli_usage_and_missing_file_exit_2(self):
        for bad in ((), ("bogus", self.exe), ("later", self.exe, "extra"), ("mute", self.exe, "extra"),
                    ("start", self.tmp / "missing.exe")):
            with contextlib.redirect_stderr(io.StringIO()):
                e = self.cli(*bad)
            self.assertIsNone(e, bad)
            self.assertEqual(self.rc, 2, bad)
        self.assertEqual(self.calls(), [])


class Crashes(Case):
    def setUp(self):
        super().setUp()
        self.cli("later", self.exe)
        self.crash()

    def start(self, at):
        self.now = at
        return self.cli("start", self.exe)

    def test_notice_on_the_second_crash_only_once(self):
        first, second = self.start(1000), self.start(1600)
        self.assertEqual((first["crashed"], first["notice"]), (True, None))
        self.assertEqual(second["notice"], {"crashes": 2, "text": "Shaky stopped 2 times in the last few minutes."})
        self.assertEqual(second["app"]["alternative"]["name"], "Good")
        self.assertIsNone(self.start(1601)["notice"])
        self.data([dict(self.entry, status="works", alternative=None)])
        self.assertIsNotNone(self.start(1602)["notice"])

    def test_no_notice_after_more_than_ten_minutes(self):
        self.start(1000)
        self.assertIsNone(self.start(1601)["notice"])

    def test_clock_set_back(self):
        self.start(5000)
        self.assertIsNone(self.start(1000)["notice"])

    def test_unmute_reenables_crash_notice_on_fresh_burst(self):
        self.cli("mute", self.exe)
        self.assertIsNone(self.start(1000)["notice"])
        self.assertIsNone(self.start(1010)["notice"])
        self.cli("unmute", self.exe)
        self.assertIsNone(self.start(2000)["notice"])
        self.assertIsNotNone(self.start(2010)["notice"])

    def test_third_crash_and_later_window_do_not_renag_same_entry(self):
        self.assertIsNone(self.start(1000)["notice"])
        self.assertIsNotNone(self.start(1010)["notice"])
        self.assertIsNone(self.start(1020)["notice"])
        # Even after the 10-minute window rolls over, the same entry does not re-nag.
        self.assertIsNone(self.start(2000)["notice"])
        self.assertIsNone(self.start(2010)["notice"])

    def test_muted_app_gives_no_notice(self):
        self.cli("mute", self.exe)
        self.start(1000)
        self.assertIsNone(self.start(1001)["notice"])

    def test_apps_are_counted_separately(self):
        self.start(1000)
        other = self.tmp / "other.exe"
        other.write_bytes(b"MZ")
        self.assertIsNone(self.cli("start", other)["notice"])
        self.assertIsNotNone(self.cli("start", other)["notice"])

    def test_what_counts_as_a_crash(self):
        for script, crashed in (("exit 0", False), ("exit 1", False), ("exit 5", False), ("exit 255", False), ("kill -SEGV $$", True),
                                ("exit 134", True), ("exit 143", False), ("exit 137", False), ("kill -TERM $$", False),
                                ("echo '%s' >&2; exit 0" % CRASH, False), ("printf '%s' >&2; exit 5" % CRASH, True),
                                ("echo 'x %s' >&2; exit 5" % CRASH, False)):
            self.runner(script)
            self.assertEqual(self.start(1000)["crashed"], crashed, script)

    def test_no_notice_while_another_copy_is_open(self):
        self.start(1000)
        self.runner('if [ ! -e "%s/first" ]; then touch "%s/first"; while [ ! -e "%s/go" ]; do sleep 0.05; done; exit 0; fi\n'
                    "echo '%s' >&2; exit 5" % (self.tmp, self.tmp, self.tmp, CRASH))
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        code = ("import importlib.machinery as m, importlib.util as u\nl = m.SourceFileLoader('o', %r)\no = u.module_from_spec("
                "u.spec_from_loader('o', l)); l.exec_module(o)\no.WCOS_RUN, o.DATA = %r, %r\no.start(%r, [], False, lambda: 1002)"
                % (str(LAUNCHER / "wcos-open"), O.WCOS_RUN, O.DATA, str(self.exe)))
        other = subprocess.Popen([sys.executable, "-c", code], env=env, stdout=subprocess.PIPE, text=True)
        while not (self.tmp / "first").exists():
            self.assertIsNone(other.poll())
            time.sleep(0.02)
        self.assertIsNone(self.start(1001)["notice"])
        (self.tmp / "go").touch()
        self.assertEqual(json.loads(other.communicate(timeout=60)[0])["notice"]["crashes"], 2)

    def test_background_process_holding_the_pipe_does_not_hang(self):
        self.runner("sleep 30 & echo $! > '%s/pid'; echo '%s' >&2; exit 5" % (self.tmp, CRASH))
        t = time.monotonic()
        self.assertTrue(self.start(1000)["crashed"])
        self.assertLess(time.monotonic() - t, 10)
        os.kill(int((self.tmp / "pid").read_text()), 9)

    def test_state_is_private_and_holds_no_paths(self):
        self.start(1000)
        other = self.tmp / "secret-name.exe"
        other.write_bytes(b"MZ")
        self.cli("start", other)
        d = self.tmp / "state/wcos/apps"
        self.assertEqual((d.stat().st_mode & 0o777, (d / "state.json").stat().st_mode & 0o777), (0o700, 0o600))
        self.assertNotIn("secret-name", (d / "state.json").read_text() + " ".join(os.listdir(d)))

    def test_damaged_or_unusable_state_never_stops_an_app(self):
        f = self.tmp / "state/wcos/apps/state.json"
        for bad in ("{", "[]", '{"shaky-1": 3}', '{"shaky-1": {"crashes": 7, "asked": "unstable"}}'):
            f.write_text(bad)
            self.assertEqual(self.cli("start", "--anyway", self.exe)["event"], "ended", bad)
        shutil.rmtree(self.tmp / "state")
        (self.tmp / "state").write_text("a file, not a folder")
        self.assertEqual(self.cli("start", self.exe)["event"], "ended")

    def test_try_anyway_crashes_still_trigger_repeated_crash_notice(self):
        shutil.rmtree(self.tmp / "state", ignore_errors=True)
        self.now = 1000.0
        first = self.cli("start", "--anyway", self.exe)
        self.assertEqual((first["event"], first["crashed"], first["notice"]), ("ended", True, None))
        self.now = 1030.0
        second = self.cli("start", "--anyway", self.exe)
        self.assertEqual(second["event"], "ended")
        self.assertEqual(second["notice"]["crashes"], 2)
        self.assertEqual(second["app"]["alternative"]["name"], "Good")

    def test_blocked_run_between_crashes_does_not_count_or_clear_window(self):
        self.assertIsNone(self.start(1000)["notice"])
        self.runner("echo 'wcos-run: blocked: /x/a: b.exe: detected' >&2; exit 126")
        b = self.start(1010)
        self.assertEqual((b["event"], self.rc), ("blocked", 126))
        self.crash()
        second = self.start(1020)
        self.assertEqual(second["notice"]["crashes"], 2)

    def test_launcher_refusal_between_crashes_does_not_count(self):
        self.assertIsNone(self.start(1000)["notice"])
        self.runner("echo 'wcos-run-helper: not-mz: no' >&2; exit 2")
        r = self.start(1010)
        self.assertEqual((r["event"], r["code"]), ("not-started", 2))
        self.crash()
        second = self.start(1020)
        self.assertEqual(second["notice"]["crashes"], 2)


class Hangs(Case):
    """wcos-open runs as its own process here, and gets real signals."""
    def setUp(self):
        super().setUp()
        self.cli("later", self.exe)
        (self.tmp / "hung.exe").write_bytes(b"MZ")
        self.app("exec sleep 30")
        self.answer("echo 'wcos-hung: hung'")

    def app(self, script):
        self.app_script = script

    def answer(self, script):
        self.answer_script = script

    def begin(self, wait=15):
        self.runner('if [ "$2" = "%s/hung.exe" ]; then %s; exit; fi\ntouch "%s/up"\n%s'
                    % (self.tmp, self.answer_script, self.tmp, self.app_script))
        (self.tmp / "up").unlink(missing_ok=True)
        code = ("import importlib.machinery as m, importlib.util as u, sys\nl = m.SourceFileLoader('o', %r)\no = u.module_from_spec("
                "u.spec_from_loader('o', l)); l.exec_module(o)\no.WCOS_RUN, o.DATA, o.HUNG, o.HUNG_WAIT = %r, %r, %r, %r\n"
                "sys.exit(o.main(['start', %r]))" % (str(LAUNCHER / "wcos-open"), O.WCOS_RUN, O.DATA, O.HUNG, wait, str(self.exe)))
        p = subprocess.Popen([sys.executable, "-c", code], env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
                             stdout=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (p.poll() is None and p.kill(), p.wait(), p.stdout.close()))
        end = time.monotonic() + 60
        while not (self.tmp / "up").exists():
            self.assertLess(time.monotonic(), end)
            time.sleep(0.02)
        return p

    def finish(self, p):
        return json.loads(p.communicate(timeout=60)[0].splitlines()[-1])

    def end(self, **kw):
        p = self.begin(**kw)
        p.send_signal(signal.SIGUSR2)
        return self.finish(p)

    def test_two_stuck_apps_ended_by_the_user_give_the_notice(self):
        first, second = self.end(), self.end()
        self.assertEqual((first["code"], first["crashed"], first["ended_by_user"], first["hung"], first["notice"]),
                         (143, False, True, True, None))
        self.assertEqual(second["notice"]["crashes"], 2)
        self.assertIn("[--][%s/hung.exe][Shaky App.exe]" % self.tmp, self.calls())

    def test_a_hang_and_a_crash_add_up(self):
        self.end()
        self.crash()
        self.now = time.time()
        self.assertEqual(self.cli("start", self.exe)["notice"]["crashes"], 2)

    def test_ending_a_working_app_never_counts(self):
        self.answer("echo 'wcos-hung: responding'")
        for i in range(3):
            e = self.end()
            self.assertEqual((e["ended_by_user"], e["hung"], e["notice"]), (True, False, None))

    def test_no_clear_answer_never_counts_but_still_ends_the_app(self):
        for answer in ("echo 'wcos-hung: unknown'", "exit 0", "echo 'wcos-hung: hung'; exit 1", "echo 'x wcos-hung: hung'",
                       "echo 'wcos-run: blocked: a: scan failed' >&2; exit 126"):
            self.answer(answer)
            e = self.end()
            self.assertEqual((e["ended_by_user"], e["hung"], e["notice"]), (True, False, None), answer)
        self.answer("exec sleep 30")
        self.assertFalse(self.end(wait=0.5)["hung"])
        (self.tmp / "hung.exe").unlink()
        self.assertFalse(self.end()["hung"])

    def test_sign_out_never_counts(self):
        for sig in (signal.SIGTERM, signal.SIGHUP):
            for i in range(2):
                p = self.begin()
                p.send_signal(sig)
                e = self.finish(p)
                self.assertEqual((e["ended_by_user"], e["hung"], e["notice"]), (False, False, None))

    def test_app_that_closes_by_itself_first_never_counts(self):
        self.app("sleep 1")
        self.answer("sleep 3; echo 'wcos-hung: hung'")
        for i in range(2):
            e = self.end()
            self.assertEqual((e["code"], e["ended_by_user"], e["hung"], e["notice"]), (0, False, False, None))

    def test_checking_leaves_the_app_running_and_the_last_check_decides(self):
        self.answer("if [ -e '%s/better' ]; then echo 'wcos-hung: responding'; else echo 'wcos-hung: hung'; fi" % self.tmp)
        p = self.begin()
        p.send_signal(signal.SIGUSR1)
        self.assertEqual(json.loads(p.stdout.readline()), {"event": "responding", "responding": False})
        self.assertIsNone(p.poll())
        (self.tmp / "better").touch()
        p.send_signal(signal.SIGUSR2)
        e = self.finish(p)
        self.assertEqual((e["ended_by_user"], e["hung"]), (True, False))


class Probe(unittest.TestCase):
    def test_builds_and_asks_wine(self):
        cc = "x86_64-w64-mingw32-gcc"
        if not shutil.which(cc):
            self.skipTest("mingw-w64 not installed")
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["make", "-s", "-C", str(LAUNCHER / "hung"), "OUT=" + d], check=True)
            data = pathlib.Path(d, "wcos-hung.exe").read_bytes()
        self.assertEqual(data[:2], b"MZ")
        self.assertIn(b"IsHungAppWindow", data)
        self.assertNotIn(b"TerminateProcess", data)

    def test_pe_imports_are_read_only_and_reproducible(self):
        cc, objdump = "x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-objdump"
        if not (shutil.which(cc) and shutil.which(objdump)):
            self.skipTest("mingw-w64 toolchain not installed")
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            subprocess.run(["make", "-s", "-C", str(LAUNCHER / "hung"), "OUT=" + d1], check=True)
            subprocess.run(["make", "-s", "-C", str(LAUNCHER / "hung"), "OUT=" + d2], check=True)
            b1 = pathlib.Path(d1, "wcos-hung.exe").read_bytes()
            b2 = pathlib.Path(d2, "wcos-hung.exe").read_bytes()
            self.assertEqual(b1, b2, "two builds should produce identical bytes")
            out = subprocess.check_output([objdump, "-p", str(pathlib.Path(d1, "wcos-hung.exe"))], text=True)
        by_dll = {}
        cur = None
        for line in out.splitlines():
            s = line.strip()
            if s.startswith("DLL Name:"):
                cur = s.split(":", 1)[1].strip()
                by_dll[cur] = set()
            elif cur and s and s[0] in "0123456789abcdef":
                parts = s.split()
                if len(parts) >= 4:
                    by_dll[cur].add(parts[3])
            elif not s:
                cur = None
        self.assertEqual(by_dll.get("USER32.dll"),
                         {"EnumWindows", "GetWindowThreadProcessId", "IsHungAppWindow", "IsWindowVisible"})
        for sym in ("OpenProcess", "QueryFullProcessImageNameW", "CloseHandle", "CompareStringOrdinal"):
            self.assertIn(sym, by_dll.get("KERNEL32.dll", set()))
        all_syms = set().union(*by_dll.values())
        for forbidden in ("TerminateProcess", "SendMessageA", "SendMessageW", "PostMessageA", "PostMessageW",
                          "DestroyWindow", "EndTask"):
            self.assertNotIn(forbidden, all_syms)

    def test_c_decision_logic_with_win32_stubs(self):
        if not shutil.which("gcc"):
            self.skipTest("host gcc not installed")
        stub_h = r"""
#ifndef STUB_WINDOWS_H
#define STUB_WINDOWS_H
#include <wchar.h>
#include <wctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int BOOL;
typedef unsigned int DWORD;
typedef intptr_t LPARAM;
typedef void *HANDLE;
typedef void *HWND;
typedef BOOL (*WNDENUMPROC)(HWND, LPARAM);
#define CALLBACK
#define TRUE 1
#define FALSE 0
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#define CSTR_EQUAL 2

struct fake_win { int visible, pid, open_ok, query_ok, hung; wchar_t path[1024]; };
static struct fake_win g_wins[32];
static int g_nwins = 0, g_enum_ok = 1, g_open_handles = 0;

static BOOL IsWindowVisible(HWND w) { return g_wins[(intptr_t)w - 1].visible; }
static DWORD GetWindowThreadProcessId(HWND w, DWORD *pid) {
    int p = g_wins[(intptr_t)w - 1].pid;
    if (pid) *pid = (DWORD)p;
    return p ? 1 : 0;
}
static HANDLE OpenProcess(DWORD access, BOOL inherit, DWORD pid) {
    (void)access; (void)inherit;
    for (int i = 0; i < g_nwins; i++)
        if ((DWORD)g_wins[i].pid == pid && g_wins[i].open_ok) { g_open_handles++; return (HANDLE)(intptr_t)(i + 1); }
    return NULL;
}
static BOOL QueryFullProcessImageNameW(HANDLE h, DWORD flags, wchar_t *buf, DWORD *size) {
    (void)flags;
    struct fake_win *w = &g_wins[(intptr_t)h - 1];
    if (!w->query_ok) return FALSE;
    wcsncpy(buf, w->path, *size - 1);
    buf[*size - 1] = 0;
    *size = (DWORD)wcslen(buf);
    return TRUE;
}
static BOOL CloseHandle(HANDLE h) { (void)h; g_open_handles--; return TRUE; }
static int CompareStringOrdinal(const wchar_t *a, int ca, const wchar_t *b, int cb, BOOL ignore_case) {
    (void)ca; (void)cb;
    while (*a && *b) {
        wint_t xa = ignore_case ? towlower((wint_t)*a) : (wint_t)*a;
        wint_t xb = ignore_case ? towlower((wint_t)*b) : (wint_t)*b;
        if (xa != xb) return xa < xb ? 1 : 3;
        a++; b++;
    }
    return *a == *b ? CSTR_EQUAL : (*a < *b ? 1 : 3);
}
static BOOL IsHungAppWindow(HWND w) { return g_wins[(intptr_t)w - 1].hung; }
static BOOL EnumWindows(WNDENUMPROC fn, LPARAM lp) {
    if (!g_enum_ok) return FALSE;
    for (int i = 0; i < g_nwins; i++)
        if (!fn((HWND)(intptr_t)(i + 1), lp)) break;
    return TRUE;
}
#endif
"""
        driver_c = r"""
#include "wcos-hung.c"
int main(int argc, char **argv) {
    const char *spec = getenv("STUB_WINS");
    if (spec && strcmp(spec, "FAIL_ENUM") == 0) {
        g_enum_ok = 0;
    } else if (spec && *spec) {
        char buf[8192];
        strncpy(buf, spec, sizeof(buf) - 1);
        buf[sizeof(buf) - 1] = 0;
        for (char *tok = strtok(buf, "\n"); tok && g_nwins < 32; tok = strtok(NULL, "\n")) {
            struct fake_win *w = &g_wins[g_nwins++];
            char pbuf[1024] = "";
            sscanf(tok, "%d,%d,%d,%d,%d,%1023[^\n]", &w->visible, &w->pid, &w->open_ok, &w->query_ok, &w->hung, pbuf);
            mbstowcs(w->path, pbuf, 1023);
            w->path[1023] = 0;
        }
    }
    wchar_t *wargv[8];
    wchar_t storage[8][256];
    for (int i = 0; i < argc && i < 8; i++) {
        mbstowcs(storage[i], argv[i], 255);
        storage[i][255] = 0;
        wargv[i] = storage[i];
    }
    int rc = wmain(argc, wargv);
    if (g_open_handles != 0) { fprintf(stderr, "leaked handles: %d\n", g_open_handles); return 99; }
    return rc;
}
"""
        with tempfile.TemporaryDirectory() as d:
            td = pathlib.Path(d)
            (td / "windows.h").write_text(stub_h)
            (td / "driver.c").write_text(driver_c)
            bin_path = td / "wcos-hung-host"
            subprocess.run(["gcc", "-O2", "-Wall", "-Wextra", "-Werror",
                            "-I", str(td), "-I", str(LAUNCHER / "hung"),
                            str(td / "driver.c"), "-o", str(bin_path)], check=True)
            def run_case(args, spec=""):
                env = dict(os.environ, STUB_WINS=spec)
                return subprocess.run([str(bin_path), *args], env=env, capture_output=True, text=True)

            # 1) wrong argc -> exit 2
            for bad in ([], ["a.exe", "b.exe"]):
                r = run_case(bad)
                self.assertEqual((r.returncode, r.stdout, r.stderr), (2, "", ""), bad)
            # 2) EnumWindows failure -> exit 1
            r = run_case(["notepad++.exe"], "FAIL_ENUM")
            self.assertEqual((r.returncode, r.stdout, r.stderr), (1, "", ""))
            # 3) no windows -> unknown
            r = run_case(["notepad++.exe"], "")
            self.assertEqual((r.returncode, r.stdout.strip(), r.stderr), (0, "wcos-hung: unknown", ""))
            # 4) only hidden windows -> unknown
            r = run_case(["notepad++.exe"], "0,10,1,1,1,C:\\Apps\\notepad++.exe")
            self.assertEqual((r.returncode, r.stdout.strip(), r.stderr), (0, "wcos-hung: unknown", ""))
            # 5) visible hung (case-insensitive full path + bare name) -> hung
            for path in ("C:\\Program Files\\Notepad++\\NOTEPAD++.EXE", "notepad++.exe"):
                r = run_case(["notepad++.exe"], f"1,10,1,1,1,{path}")
                self.assertEqual((r.returncode, r.stdout.strip(), r.stderr), (0, "wcos-hung: hung", ""), path)
            # 6) visible responding -> responding
            r = run_case(["notepad++.exe"], "1,10,1,1,0,C:\\Apps\\notepad++.exe")
            self.assertEqual((r.returncode, r.stdout.strip(), r.stderr), (0, "wcos-hung: responding", ""))
            # 7) mixed hung + responding for same exe -> unknown
            r = run_case(["notepad++.exe"], "1,10,1,1,1,C:\\Apps\\notepad++.exe\n1,11,1,1,0,C:\\Apps\\notepad++.exe")
            self.assertEqual((r.returncode, r.stdout.strip(), r.stderr), (0, "wcos-hung: unknown", ""))
            # 8) unrelated exe hung + target responding -> responding
            r = run_case(["notepad++.exe"], "1,10,1,1,1,C:\\Apps\\other.exe\n1,11,1,1,0,C:\\Apps\\notepad++.exe")
            self.assertEqual((r.returncode, r.stdout.strip(), r.stderr), (0, "wcos-hung: responding", ""))
            # 9) OpenProcess/QueryFullProcessImageNameW failures skipped, handles closed
            r = run_case(["notepad++.exe"],
                         "1,10,0,1,1,C:\\Apps\\notepad++.exe\n1,11,1,0,1,C:\\Apps\\notepad++.exe\n1,12,1,1,1,C:\\Apps\\notepad++.exe")
            self.assertEqual((r.returncode, r.stdout.strip(), r.stderr), (0, "wcos-hung: hung", ""))
            # 10) hidden hung + visible responding -> responding
            r = run_case(["notepad++.exe"], "0,10,1,1,1,C:\\Apps\\notepad++.exe\n1,11,1,1,0,C:\\Apps\\notepad++.exe")
            self.assertEqual((r.returncode, r.stdout.strip(), r.stderr), (0, "wcos-hung: responding", ""))


class Blocked(Case):
    def test_blocked_file_gets_no_compatibility_prompt(self):
        self.runner("echo 'wcos-run: blocked: /x/a: b.exe: detected (Test)' >&2; exit 126")
        for i in range(4):
            e = self.cli("start", "--anyway", self.exe)
            self.assertEqual((e, self.rc), ({"event": "blocked", "file": "Shaky App.exe", "reason": "detected (Test)"}, 126))
        self.assertEqual(len(self.calls()), 4)

    def test_block_after_two_crashes_shows_no_notice(self):
        self.runner("echo '%s' >&2; echo 'wcos-run: blocked: a: scan failed' >&2; exit 126" % CRASH)
        for i in range(3):
            self.assertEqual(set(self.cli("start", "--anyway", self.exe)), {"event", "file", "reason"})
        self.runner("exit 0")
        self.assertIsNone(self.cli("start", "--anyway", self.exe)["notice"])

    def test_launcher_refusal_is_not_a_crash(self):
        for line, code in (("wcos-run-helper: firewall: no", 1), ("wcos-run-helper: not-mz: no", 2), ("sudo: a password is required", 1)):
            self.runner("echo '%s' >&2; exit %d" % (line, code))
            self.assertEqual(self.cli("start", "--anyway", self.exe), {"event": "not-started", "file": "Shaky App.exe", "code": code})

    def test_the_code_starts_only_wcos_run(self):
        src = (LAUNCHER / "wcos-open").read_text()
        self.assertEqual(re.findall(r"Popen\(\[(\w+)", src), ["WCOS_RUN", "WCOS_RUN"])
        self.assertEqual(len(re.findall(r"subprocess\.(?!Popen|PIPE|DEVNULL)|os\.(?:exec|spawn|posix_spawn|system|popen)", src)), 0)
        self.assertNotRegex(src, r"/wine|WINE\b|environ\[|get\(\"WCOS")

    def test_tested_alternative_preserved_in_ask_and_crash_notice_never_on_blocked(self):
        alt = {"id": "alt-1", "name": "Alt Tool", "exe": "alt.exe", "note": "Tested clean"}
        self.data([dict(self.entry, status="unstable", alternative=alt)])
        ask = self.cli("start", self.exe)
        self.assertEqual(ask["event"], "ask")
        self.assertEqual(ask["app"]["alternative"], alt)
        # Blocked launch must never emit a compatibility notice.
        self.runner("exit 126")
        blk = self.cli("start", "--anyway", self.exe)
        self.assertEqual(blk["event"], "blocked")
        self.assertNotIn("notice", blk)
        # Two crashes preserve the exact tested alternative on the ended event.
        self.crash(139)
        self.now = 1000
        self.cli("start", "--anyway", self.exe)
        self.now = 1010
        end2 = self.cli("start", "--anyway", self.exe)
        self.assertIsNotNone(end2["notice"])
        self.assertEqual(end2["app"]["alternative"], alt)

    def test_explorer_plumbing_desktop_unavailable_blocked_reason(self):
        # shell/native/src/events.rs checks reason == "desktop unavailable" for no_display=true.
        self.runner('echo "wcos-run: blocked: %s: desktop unavailable" >&2; exit 126' % self.exe)
        ev = self.cli("start", "--anyway", self.exe)
        self.assertEqual(self.rc, 126)
        self.assertEqual(ev["event"], "blocked")
        self.assertEqual(ev.get("reason"), "desktop unavailable")
        self.assertTrue(isinstance(ev.get("file"), str) and len(ev["file"]) <= 100)

    def test_explorer_plumbing_stdout_is_clean_single_json_line_under_limit(self):
        # wcos-explorer reads STDOUT_PIPE only and drops lines > 64 KiB (events::MAX_LINE_BYTES).
        self.runner('echo "noisy wine stderr line" >&2; echo "wcos-run-helper: not-mz: no" >&2; exit 2')
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(O.start, "__defaults__", (lambda: self.now,)):
            rc = O.main(["start", "--anyway", str(self.exe)])
        raw = out.getvalue()
        lines = raw.splitlines()
        self.assertEqual(len(lines), 1)
        self.assertLess(len(lines[0].encode("utf-8")), 64 * 1024)
        ev = json.loads(lines[0])
        self.assertEqual(ev["event"], "not-started")
        self.assertTrue(isinstance(ev.get("file"), str) and ev["file"])
        self.assertNotEqual(rc, 0)

    def test_dn0006_appdata_errors_emit_not_started_without_crash_count(self):
        # Missing, read-only, unwritable, or full app-data must report not-started cleanly (no crash count),
        # even if wcos-open's own state folder is simultaneously unwritable.
        for tag, msg in (
            ("app-data-missing", "app data folder /var/lib/wcos-app is missing or not mounted"),
            ("app-data-readonly", "app data folder /var/lib/wcos-app/.wcos/prefix is read-only"),
            ("app-data-unwritable", "app data folder /var/lib/wcos-app/.wcos/prefix is not writable"),
            ("disk-full", "not enough disk space to set up Windows apps for this account"),
        ):
            self.runner('echo "wcos-run-helper: %s: %s" >&2; exit 1' % (tag, msg))
            ev = self.cli("start", "--anyway", self.exe)
            self.assertEqual(self.rc, 1)
            self.assertEqual(ev, {"event": "not-started", "file": "Shaky App.exe", "code": 1})
        # Also verify when XDG_STATE_HOME itself is unwritable (same broken app-data partition).
        if os.geteuid() != 0:
            ro_state = self.tmp / "ro-state"
            ro_state.mkdir()
            ro_state.chmod(0o555)
            try:
                with mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(ro_state)}):
                    self.runner('echo "wcos-run-helper: app-data-readonly: app data folder is read-only" >&2; exit 1')
                    ev = self.cli("start", "--anyway", self.exe)
                    self.assertEqual(self.rc, 1)
                    self.assertEqual(ev, {"event": "not-started", "file": "Shaky App.exe", "code": 1})
            finally:
                ro_state.chmod(0o700)

    def test_file_name_is_cleaned(self):
        odd = self.tmp / "a\u202egpj.exe"
        odd.write_bytes(b"MZ")
        self.runner("exit 126")
        self.assertEqual(self.cli("start", odd)["file"], "a gpj.exe")
        ctrl = self.tmp / "a\u202egpj\n.exe"
        ctrl.write_bytes(b"MZ")
        self.assertIsNone(self.cli("start", ctrl))
        self.assertEqual(self.rc, 2)


class RealScan(Case):
    """Real wcos-run and helper (plan only, nothing is started) against Security's fake broker."""
    def test_malicious_file_stays_blocked_with_try_anyway(self):
        try:
            import dbus_next  # noqa: F401
        except ImportError:
            self.skipTest("dbus-next not installed")
        if not shutil.which("dbus-daemon"):
            self.skipTest("dbus-daemon not installed")
        self.tmp.chmod(0o700)
        self.exe.write_bytes(b"MZ" + bytes(126))
        self.exe.chmod(0o755)
        conf = self.tmp / "relaxed.toml"
        conf.write_text('run_as = "invoker"\nallow_world_writable_dirs = true\n')
        broker = subprocess.Popen([sys.executable, str(FAKE), "--spawn-bus", "--mode", "malicious", "--state", "ok", "--log",
                                   str(self.tmp / "log")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.addCleanup(lambda: (broker.terminate(), broker.wait(10), broker.stdin.close(), broker.stdout.close()))
        watchdog = threading.Timer(20, broker.kill)
        watchdog.start()
        self.addCleanup(watchdog.cancel)
        address = broker.stdout.readline().strip().split("=", 1)[1]
        self.assertEqual(broker.stdout.readline().strip(), "READY")
        self.runner('shift; exec "%s" "%s" --dry-run "$@"' % (sys.executable, LAUNCHER / "wcos-run"))
        env = {"WCOS_TEST_MODE": "1", "WCOS_RUN_CONFIG": str(conf), "WCOS_SECURITY_BUS_ADDRESS": address, "WCOS_SCAN_TEST_TIMEOUT": "5"}
        with mock.patch.dict(os.environ, env):
            for i in range(2):
                self.assertEqual(self.cli("start", "--anyway", self.exe)["event"], "blocked")
            self.assertEqual(self.rc, 126)
            broker.stdin.write("mode clean\n")
            broker.stdin.flush()
            broker.stdout.readline()
            self.assertEqual(self.cli("start", "--anyway", self.exe)["event"], "ended")    # so it was the scan that blocked it

    def test_fail_closed_verdicts_block_try_anyway_against_real_broker(self):
        try:
            import dbus_next  # noqa: F401
        except ImportError:
            self.skipTest("dbus-next not installed")
        if not shutil.which("dbus-daemon"):
            self.skipTest("dbus-daemon not installed")
        self.tmp.chmod(0o700)
        self.exe.write_bytes(b"MZ" + bytes(126))
        self.exe.chmod(0o755)
        conf = self.tmp / "relaxed.toml"
        conf.write_text('run_as = "invoker"\nallow_world_writable_dirs = true\n')
        broker = subprocess.Popen([sys.executable, str(FAKE), "--spawn-bus", "--mode", "unscannable", "--state", "ok", "--log",
                                   str(self.tmp / "log2")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.addCleanup(lambda: (broker.terminate(), broker.wait(10), broker.stdin.close(), broker.stdout.close()))
        watchdog = threading.Timer(20, broker.kill)
        watchdog.start()
        self.addCleanup(watchdog.cancel)
        address = broker.stdout.readline().strip().split("=", 1)[1]
        self.assertEqual(broker.stdout.readline().strip(), "READY")
        self.runner('shift; exec "%s" "%s" --dry-run "$@"' % (sys.executable, LAUNCHER / "wcos-run"))
        env = {"WCOS_TEST_MODE": "1", "WCOS_RUN_CONFIG": str(conf), "WCOS_SECURITY_BUS_ADDRESS": address, "WCOS_SCAN_TEST_TIMEOUT": "5"}
        with mock.patch.dict(os.environ, env):
            for cmd in ("mode unscannable", "mode error", "state degraded"):
                broker.stdin.write(cmd + "\n")
                broker.stdin.flush()
                broker.stdout.readline()
                ev = self.cli("start", "--anyway", self.exe)
                self.assertEqual(ev["event"], "blocked", f"expected blocked for {cmd}, got {ev}")
                self.assertEqual(self.rc, 126)
            broker.stdin.write("state ok\n")
            broker.stdin.flush()
            broker.stdout.readline()
            broker.stdin.write("mode clean\n")
            broker.stdin.flush()
            broker.stdout.readline()
            self.assertEqual(self.cli("start", "--anyway", self.exe)["event"], "ended")


class StatusContract(Case):
    """Read-only JSON contract (`wcos-open status EXE`) for Start search and Compatibility Center."""
    def test_status_is_readonly_and_never_starts_wcos_run(self):
        e = self.cli("status", self.exe)
        self.assertEqual(self.rc, 0)
        self.assertEqual(e["event"], "status")
        self.assertEqual(e["app"], self.entry)
        self.assertEqual(e["prompt"], {
            "will_ask": True, "muted": False, "asked_status": None, "noticed_status": None,
            "recent_crashes": 0, "crash_window_sec": O.WINDOW, "crash_limit": O.LIMIT,
        })
        self.assertFalse((self.tmp / "state").exists(), "status must not create state directories")
        self.assertEqual(self.calls(), [])

    def test_status_reflects_later_mute_unmute_and_status_change(self):
        self.cli("later", self.exe)
        p1 = self.cli("status", self.exe)["prompt"]
        self.assertEqual((p1["will_ask"], p1["asked_status"], p1["muted"]), (False, "unstable", False))

        self.data([dict(self.entry, status="not_working", label="Not working")])
        p2 = self.cli("status", self.exe)["prompt"]
        self.assertEqual((p2["will_ask"], p2["asked_status"]), (True, "unstable"))

        self.cli("mute", self.exe)
        p3 = self.cli("status", self.exe)["prompt"]
        self.assertEqual((p3["will_ask"], p3["muted"]), (False, True))

        self.cli("unmute", self.exe)
        p4 = self.cli("status", self.exe)["prompt"]
        self.assertEqual((p4["will_ask"], p4["muted"]), (True, False))
        self.assertEqual(self.calls(), [])

    def test_status_counts_only_in_window_crashes_and_handles_corrupt_state(self):
        self.cli("later", self.exe)
        self.crash()
        self.now = 1000.0
        self.cli("start", self.exe)
        p1 = self.cli("status", self.exe)["prompt"]
        self.assertEqual((p1["recent_crashes"], p1["noticed_status"]), (1, None))

        self.now = 1050.0
        self.cli("start", self.exe)
        p2 = self.cli("status", self.exe)["prompt"]
        self.assertEqual((p2["recent_crashes"], p2["noticed_status"]), (2, "unstable"))

        # After the 10-minute window expires, recent_crashes drops to 0 while noticed_status stays recorded.
        self.now = 2000.0
        p3 = self.cli("status", self.exe)["prompt"]
        self.assertEqual((p3["recent_crashes"], p3["noticed_status"]), (0, "unstable"))

        # Corrupt state.json degrades cleanly without crashing or failing closed.
        (self.tmp / "state/wcos/apps/state.json").write_text("{corrupt")
        p4 = self.cli("status", self.exe)["prompt"]
        self.assertEqual((p4["recent_crashes"], p4["will_ask"], p4["muted"]), (0, True, False))

    def test_status_against_committed_compat_center_json_and_unknown_exe(self):
        real_data = ROOT / "compat/apps/compat_center.json"
        with mock.patch.object(O, "DATA", str(real_data)):
            e = self.cli("status", self.exe)
        self.assertEqual((self.rc, e["event"], e["app"]["status"], e["app"]["label"], e["prompt"]["will_ask"]),
                         (0, "status", "unknown", "Not tested yet", False))
        self.assertEqual(self.calls(), [])

    def test_status_rejects_extra_args_with_exit_2(self):
        with contextlib.redirect_stderr(io.StringIO()):
            e = self.cli("status", self.exe, "extra")
        self.assertIsNone(e)
        self.assertEqual(self.rc, 2)
        self.assertEqual(self.calls(), [])

    def test_status_matches_committed_entries_and_rejects_name_spoofing(self):
        real_data = json.loads((ROOT / "compat/apps/compat_center.json").read_text(encoding="utf-8"))
        exe_works = self.tmp / "7zr.exe"
        exe_works.write_bytes(b"MZ-works")
        exe_unstable = self.tmp / "DB Browser for SQLite.exe"
        exe_unstable.write_bytes(b"MZ-unstable")

        # Wrong SHA-256 with a known filename must NEVER inherit a "Works" or "Unstable" badge.
        with mock.patch.object(O, "DATA", str(ROOT / "compat/apps/compat_center.json")):
            spoof = self.cli("status", str(exe_works))
        self.assertEqual((spoof["app"]["id"], spoof["app"]["status"], spoof["app"]["label"], spoof["prompt"]["will_ask"]),
                         (None, "unknown", "Not tested yet", False))

        # Matching SHA-256 against the exact committed entries emits Shell-bounded status events.
        apps = []
        for a in real_data["apps"]:
            a = dict(a)
            if a["id"] == "7zip-7zr-26.06":
                a["sha256"] = hashlib.sha256(exe_works.read_bytes()).hexdigest()
            elif a["id"] == "sqlitebrowser-3.13.1-x86":
                a["sha256"] = hashlib.sha256(exe_unstable.read_bytes()).hexdigest()
            apps.append(a)
        self.data(apps)
        ew = self.cli("status", str(exe_works))
        eu = self.cli("status", str(exe_unstable))
        self.assertEqual((ew["event"], ew["app"]["id"], ew["app"]["status"], ew["app"]["label"], ew["prompt"]["will_ask"]),
                         ("status", "7zip-7zr-26.06", "works", "Works", False))
        self.assertIsNone(ew["app"]["alternative"])
        self.assertEqual((eu["event"], eu["app"]["id"], eu["app"]["status"], eu["app"]["label"], eu["prompt"]["will_ask"]),
                         ("status", "sqlitebrowser-3.13.1-x86", "unstable", "Unstable", True))
        self.assertEqual(eu["app"]["alternative"]["id"], "sqlite-tools-3.55.0")
        for ev in (ew, eu):
            raw = json.dumps(ev, separators=(",", ":"))
            self.assertLess(len(raw.encode("utf-8")), 64 * 1024)
            self.assertNotIn("\n", raw)
            self.assertLessEqual(len(ev["app"]["name"]), 100)
            self.assertLessEqual(len(ev["app"]["label"]), 40)
            self.assertLessEqual(len(ev["app"]["summary"]), 240)
        self.assertEqual(self.calls(), [])

    def test_status_resolves_symlinks_to_known_app(self):
        target = self.tmp / "Shaky App.exe"
        link = self.tmp / "shaky-link.exe"
        link.symlink_to(target)
        e = self.cli("status", str(link))
        self.assertEqual((self.rc, e["app"]["id"], e["app"]["status"], e["prompt"]["will_ask"]),
                         (0, self.entry["id"], "unstable", True))
        self.assertEqual(self.calls(), [])

    def test_status_degrades_cleanly_on_missing_or_corrupt_compat_center_json(self):
        missing = self.tmp / "no-such-compat-center.json"
        with mock.patch.object(O, "DATA", str(missing)):
            e1 = self.cli("status", self.exe)
        self.assertEqual((self.rc, e1["app"]["status"], e1["app"]["label"], e1["prompt"]["will_ask"]),
                         (0, "unknown", "Not tested yet", False))

        corrupt = self.tmp / "corrupt.json"
        corrupt.write_text("{not-json", encoding="utf-8")
        with mock.patch.object(O, "DATA", str(corrupt)):
            e2 = self.cli("status", self.exe)
        self.assertEqual((self.rc, e2["app"]["status"], e2["app"]["label"], e2["prompt"]["will_ask"]),
                         (0, "unknown", "Not tested yet", False))

    def test_status_succeeds_under_unwritable_state_dir_and_missing_exe_exits_2(self):
        ro = self.tmp / "ro-state"
        ro.mkdir()
        ro.chmod(0o500)
        try:
            with mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(ro)}):
                e = self.cli("status", self.exe)
            self.assertEqual((self.rc, e["event"], e["prompt"]["will_ask"]), (0, "status", True))
        finally:
            ro.chmod(0o700)

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            e2 = self.cli("status", str(self.tmp / "missing.exe"))
        self.assertIsNone(e2)
        self.assertEqual(self.rc, 2)
        self.assertIn("no such file:", err.getvalue())

    def test_status_ignores_future_and_non_numeric_crash_timestamps(self):
        state_dir = self.tmp / "state/wcos/apps"
        state_dir.mkdir(parents=True, exist_ok=True)
        (state_dir / "state.json").write_text(json.dumps({
            self.entry["id"]: {
                "crashes": [self.now - 30.0, self.now + 300.0, "bad", None, self.now - O.WINDOW - 5.0],
                "muted": False,
                "asked": None,
                "noticed": None,
            }
        }), encoding="utf-8")
        p = self.cli("status", self.exe)["prompt"]
        self.assertEqual(p["recent_crashes"], 1)

    def test_all_committed_compat_center_apps_satisfy_shell_ui_contract(self):
        data = json.loads((ROOT / "compat/apps/compat_center.json").read_text(encoding="utf-8"))
        apps = data["apps"]
        self.assertGreaterEqual(len(apps), 1)
        by_id = {a["id"]: a for a in apps}
        for app in apps:
            self.assertLessEqual(len(app["id"]), 100)
            self.assertLessEqual(len(app["name"]), 100)
            self.assertLessEqual(len(app["label"]), 40)
            self.assertLessEqual(len(app["summary"]), 240)
            self.assertIn(app["status"], ("works", "unstable", "not_working", "unknown"))
            alt = app["alternative"]
            if alt is not None:
                self.assertIn(alt["id"], by_id)
                self.assertEqual(by_id[alt["id"]]["status"], "works")
                self.assertTrue(alt["name"] and alt["reason"])



class RegisterContract(unittest.TestCase):
    """Host contract tests for wcos-open register / unregister (.desktop + MIME associations)."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="wcos-open-reg-"))
        self.data_home = self.tmp / "xdg-data"
        self.npp_exe = self.tmp / "notepad++.exe"
        self.npp_exe.write_bytes(b"MZ-fake-npp-x64")
        self.npp_sha = hashlib.sha256(self.npp_exe.read_bytes()).hexdigest()

        self.cli_exe = self.tmp / "7zr.exe"
        self.cli_exe.write_bytes(b"MZ-fake-7zr")
        self.cli_sha = hashlib.sha256(self.cli_exe.read_bytes()).hexdigest()

        self.unknown_exe = self.tmp / "mystery.exe"
        self.unknown_exe.write_bytes(b"MZ-unknown")

        self.data = self.tmp / "compat_center.json"
        self.data.write_text(json.dumps({
            "format": 1,
            "apps": [
                {
                    "id": "notepadpp-x64-8.9.9.1",
                    "name": "Notepad++",
                    "exe": "notepad++.exe",
                    "sha256": self.npp_sha,
                    "kind": "gui",
                    "status": "works",
                    "label": "Works",
                    "summary": "Tested and works.",
                    "alternative": None,
                },
                {
                    "id": "7zip-7zr-26.06",
                    "name": "7-Zip Console",
                    "exe": "7zr.exe",
                    "sha256": self.cli_sha,
                    "kind": "console",
                    "status": "works",
                    "label": "Works",
                    "summary": "Tested and works.",
                    "alternative": None,
                },
            ],
        }), encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, *args, env_extra=None):
        env = {"XDG_DATA_HOME": str(self.data_home)}
        if env_extra:
            env.update(env_extra)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(O, "DATA", str(self.data)),              mock.patch.dict(os.environ, env),              contextlib.redirect_stdout(out),              contextlib.redirect_stderr(err):
            rc = O.main(list(args))
        raw = out.getvalue().strip()
        ev = json.loads(raw) if raw else None
        return rc, ev, err.getvalue()

    def test_register_and_unregister_gui_app_updates_xdg_data_home_and_mimeapps(self):
        rc, ev, err = self.run_cli("register", "--json", str(self.npp_exe))
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual(ev["event"], "registered")
        self.assertEqual(ev["app_id"], "notepadpp-x64-8.9.9.1")
        self.assertEqual(ev["startup_wm_class"], "notepad++.exe")
        self.assertFalse(ev["no_display"])
        self.assertIn("text/plain", ev["mime_types"])

        desktop_file = pathlib.Path(ev["desktop_file"])
        mimeapps = pathlib.Path(ev["mimeapps"])
        self.assertTrue(desktop_file.is_file())
        self.assertEqual(desktop_file.parent, self.data_home / "applications")
        self.assertIn("X-WCOS-App=notepadpp-x64-8.9.9.1", desktop_file.read_text(encoding="utf-8"))
        self.assertIn("wcos-notepadpp-x64-8.9.9.1.desktop", mimeapps.read_text(encoding="utf-8"))

        rc2, ev2, err2 = self.run_cli("unregister", "--json", "notepadpp-x64-8.9.9.1")
        self.assertEqual((rc2, err2), (0, ""))
        self.assertEqual((ev2["event"], ev2["removed"]), ("unregistered", True))
        self.assertFalse(desktop_file.exists())
        self.assertNotIn("wcos-notepadpp-x64-8.9.9.1.desktop", mimeapps.read_text(encoding="utf-8"))

        rc3, ev3, _ = self.run_cli("unregister", "notepadpp-x64-8.9.9.1")
        self.assertEqual((rc3, ev3["removed"]), (0, False))

    def test_register_with_explicit_id_verifies_sha_and_name(self):
        rc, ev, _ = self.run_cli("register", "--id", "notepadpp-x64-8.9.9.1", str(self.npp_exe))
        self.assertEqual((rc, ev["app_id"]), (0, "notepadpp-x64-8.9.9.1"))

        tampered = self.tmp / "sub" / "notepad++.exe"
        tampered.parent.mkdir()
        tampered.write_bytes(b"MZ-tampered")
        rc2, ev2, err2 = self.run_cli("register", "--id", "notepadpp-x64-8.9.9.1", str(tampered))
        self.assertEqual((rc2, ev2), (2, None))
        self.assertIn("sha256", err2)

        rc3, ev3, err3 = self.run_cli("register", "--id", "no-such-id", str(self.npp_exe))
        self.assertEqual((rc3, ev3), (2, None))
        self.assertIn("unknown app id", err3)

    def test_register_refuses_symlinks_relative_xdg_data_home_and_untested_exe(self):
        link = self.tmp / "npp-link.exe"
        link.symlink_to(self.npp_exe)
        rc, ev, err = self.run_cli("register", str(link))
        self.assertEqual((rc, ev), (2, None))
        self.assertIn("symlinked executable", err)

        rc2, ev2, err2 = self.run_cli("register", str(self.unknown_exe))
        self.assertEqual((rc2, ev2), (2, None))
        self.assertIn("untested or unverified", err2)

        rc3, ev3, err3 = self.run_cli("register", str(self.npp_exe), env_extra={"XDG_DATA_HOME": "relative/path"})
        self.assertEqual((rc3, ev3), (2, None))
        self.assertIn("absolute path", err3)

        victim = self.tmp / "victim"
        victim.mkdir()
        sym_home = self.tmp / "sym-home"
        sym_home.symlink_to(victim)
        rc4, ev4, err4 = self.run_cli("register", str(self.npp_exe), env_extra={"XDG_DATA_HOME": str(sym_home)})
        self.assertEqual((rc4, ev4), (2, None))
        self.assertIn("symlinked XDG_DATA_HOME", err4)

        apps_dir = self.data_home / "applications"
        apps_dir.mkdir(parents=True)
        secret = self.tmp / "secret.txt"
        secret.write_text("keep", encoding="utf-8")
        (apps_dir / "mimeapps.list").symlink_to(secret)
        rc5, ev5, err5 = self.run_cli("register", str(self.npp_exe))
        self.assertEqual((rc5, ev5), (2, None))
        self.assertIn("symlinked mimeapps.list", err5)
        self.assertEqual(secret.read_text(encoding="utf-8"), "keep")

    def test_unregister_refuses_path_traversal_and_symlink_target(self):
        rc, ev, _ = self.run_cli("unregister", "../evil")
        self.assertEqual((rc, ev), (2, None))

        apps_dir = self.data_home / "applications"
        apps_dir.mkdir(parents=True)
        secret = self.tmp / "secret.txt"
        secret.write_text("keep", encoding="utf-8")
        (apps_dir / "wcos-notepadpp-x64-8.9.9.1.desktop").symlink_to(secret)
        rc2, ev2, err2 = self.run_cli("unregister", "notepadpp-x64-8.9.9.1")
        self.assertEqual((rc2, ev2), (2, None))
        self.assertIn("symlink", err2.lower())
        self.assertEqual(secret.read_text(encoding="utf-8"), "keep")

    def test_register_console_app_sets_terminal_and_no_mime_types(self):
        rc, ev, err = self.run_cli("register", "--json", str(self.cli_exe))
        self.assertEqual((rc, err), (0, ""))
        self.assertTrue(ev["terminal"])
        self.assertFalse(ev["no_display"])
        self.assertEqual(ev["mime_types"], [])
        self.assertIn("Terminal=true", pathlib.Path(ev["desktop_file"]).read_text(encoding="utf-8"))

if __name__ == "__main__":
    r = unittest.main(exit=False).result
    print("test_open: " + ("OK" if r.wasSuccessful() else "FAILED"))
    sys.exit(not r.wasSuccessful())
