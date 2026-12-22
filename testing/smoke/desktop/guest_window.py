#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""Guest side of testing/smoke/desktop_window.py. The Notepad++ steps are Compat's (compat/apps/desktop/guest_npp.py):
this only runs them in step with the host, which works the keyboard and mouse from outside the guest. Nothing here starts
Notepad++: the host opens it from Start."""
import importlib.machinery
import importlib.util
import sys

loader = importlib.machinery.SourceFileLoader("guest_npp", "/usr/local/sbin/wcos-npp")
npp = importlib.util.module_from_spec(importlib.util.spec_from_loader("guest_npp", loader))
loader.exec_module(npp)


def opened():
    text, rc = npp.wintext("window", npp.TITLE, "600")
    ok = npp.tried("window", lambda: npp.judge_window(text, rc))
    return npp.tried("text", lambda: npp.judge_text(text)) and ok


def main():
    host = npp.Host()
    host.wait("begin")
    ok = [npp.tried("files", npp.files)]
    ok.append(npp.tried("clean-start", lambda: [f"already running: {p['name']}" for p in npp.app_processes()]))
    host.wait("opened")
    ok += [opened(), npp.prove()]
    host.wait("moved")          # the same app, still on the restricted socket, after the window was moved and restored
    ok.append(npp.tried("after-move", lambda: npp.judge_wayland(npp.app_processes())
                        + npp.judge_compositor(npp.desktop_windows())))
    host.wait("closed")
    # An app that was never open is "gone" too, so that must not count.
    ok.append(npp.gone() if all(ok) else npp.report("close", ["not judged: an earlier check failed"]))
    print("NPP-GUEST: done", flush=True)
    return 0 if all(ok) else 1


if __name__ == "__main__":
    sys.exit(main())
