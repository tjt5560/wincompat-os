#!/usr/bin/env python3
"""host-watch.py against a stand-in process named qemu-system-test. No QEMU, no root."""
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import time
import unittest

IMG = pathlib.Path(__file__).resolve().parents[1]


def watch(body, act=None, secs=4.0):
    """Runs a fake QEMU with the given Python body; returns what the recorder wrote."""
    with tempfile.TemporaryDirectory() as t:
        log, out = pathlib.Path(t, "serial.log"), pathlib.Path(t, "host")
        log.write_text("start\n")
        q = subprocess.Popen(["qemu-system-test", "-c", body, f"file={t}/overlay", str(log)], executable=sys.executable)
        env = dict(os.environ, HOST_WATCH_QUIET="1", HOST_WATCH_STEP="0.2")
        w = subprocess.Popen([sys.executable, IMG / "host-watch.py", t + "/overlay", str(log), str(out)], env=env)
        try:
            time.sleep(1)
            if act:
                act(w)
            time.sleep(secs - 1)
        finally:
            q.kill()
            q.wait()
        code = w.wait(timeout=10)
        return code, out.read_text() if out.exists() else ""


class Watch(unittest.TestCase):
    def test_blocked_process_shows_no_cpu_use(self):
        code, text = watch("import time; time.sleep(60)")
        self.assertEqual(code, 0)
        self.assertRegex(text, r"QUIET \d+s at byte 6, QEMU CPU 0\.[01]s since the last output, load ")
        self.assertIn("=S,", text)
        self.assertRegex(text, r"memory-wait \d+\.\ds io-wait \d+\.\ds|no pressure data")

    def test_spinning_process_shows_cpu_use(self):
        _, text = watch("while True: pass")
        self.assertRegex(text, r"QEMU CPU (0\.[3-9]|[1-9]\d*\.\d)s since the last output")

    def test_growing_log_writes_nothing(self):
        _, text = watch("import sys, time\nwhile True:\n open(sys.argv[2], 'a').write('x'); time.sleep(0.2)")
        self.assertNotIn("QUIET", text)
        self.assertNotIn("GAP", text)

    def test_paused_recorder_is_a_gap(self):
        def pause(w):
            w.send_signal(signal.SIGSTOP)
            time.sleep(3)
            w.send_signal(signal.SIGCONT)
        _, text = watch("import time; time.sleep(60)", pause)
        self.assertRegex(text, r"GAP expected 0\.2s: wall \+[23]\.\ds, monotonic \+[23]\.\ds")


class Wiring(unittest.TestCase):
    def test_every_run_is_recorded(self):
        run = (IMG / "run-uefi-qemu.sh").read_text()
        self.assertIn('python3 "$HERE/host-watch.py" "$RUN/overlay.qcow2" "$LOG" "$LOG.host"', run)
        self.assertLess(run.index("host-watch.py\""), run.index('timeout "${QEMU_TIMEOUT'))


if __name__ == "__main__":
    unittest.main()
