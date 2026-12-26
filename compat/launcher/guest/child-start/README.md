<!-- SPDX-License-Identifier: MPL-2.0 -->
# child-start

A small Windows program for one question: when a Windows program starts another one or loads a DLL inside Wine, which
checks see the file?

`parent.exe` loads `childstart.dll`, then starts `child.exe` with `CreateProcessW`. A good run prints `CHILDSTART OK` and
exits 0.

## Result on the test PC (Dec 22, 2026)

Run in Debian with Wine 10.0~repack-6, the version in our image, on that PC's own kernel (6.18), with `wine` started
directly and no launcher. `watch_opens.py` counted the opens. All 3 runs gave the same numbers:

| File | Ordinary opens | Execute opens |
|---|---|---|
| `parent.exe` | 4 | 0 |
| `child.exe` | 2 | 0 |
| `childstart.dll` | 1 | 0 |
| control: a Linux program | 1 | 1 |

So the kernel never executes these files; Wine opens them. `wcos-run` can't see the child, and `FAN_OPEN_EXEC_PERM` can't
either. This used the notify-only events, so it says nothing about the cost or behaviour of blocking on every open.
The kernel can merge repeated events, so read the open counts as "at least".

## Result in the guest (Dec 22, 2026)

One boot on the test PC with hardware virtualization (KVM): our kernel 7.3.9-wcos, Wine 10.0~repack-6, preview image
`12fe644e`, and the launcher and scan broker already in that image. All four starts passed. Three used `wcos-run` by
name. In the fourth the kernel executed `parent.exe` itself, as the control for execute opens.

| Start | Broker scans | `parent.exe` opens / execute | `child.exe` | `childstart.dll` |
|---|---|---|---|---|
| `wcos-run`, 3 times, same each time | 1, for `parent.exe` | 6 / 0 | 2 / 0 | 1 / 0 |
| executed by the kernel (binfmt) | 1, for `parent.exe` | 7 / 1 | 2 / 0 | 1 / 0 |

- **The second program and the DLL are not scanned.** An execute-only kernel check wouldn't see them either.
- **The second program stays in the first one's scope**, `app-parent-exe-2b2cfcf70e740d4a.scope`, so it is under the
  same firewall scope.
- **Not tested:** blocking, the slowdown from checking every open, and other ways to start a program.

An earlier boot stalled in the first start and gave no result. The check read the output through a pipe, and Wine's
background processes most likely kept it open. Writing to a file instead fixed it.

Run it with `compat/launcher/tests/child-start-guest-test.sh IMAGE BOOT_SCRIPT OUTDIR`, with `QEMU_ACCEL=kvm` where
available. The image isn't changed. Log SHA-256: `da02af43ca99fb7e5c9cc8b21801a65ce3e6120ca5a10bb5fe705ce48b214931`
(serial log, kept on the test PC, not in git).

Build with `make` here. The output goes to `compat/launcher/work/child-start/`, which git ignores.
